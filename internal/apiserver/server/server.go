/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

// Package server runs vexplain's aggregated API server, one binary in two modes: the spoke's serves
// cluster.vexplain.bedag.ch, and the hub's fleet.vexplain.bedag.ch, each over a store of its own.
package server

import (
	"context"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"time"

	"github.com/spf13/pflag"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/runtime/serializer"
	"k8s.io/apimachinery/pkg/types"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/apiserver/pkg/admission/plugin/namespace/lifecycle"
	"k8s.io/apiserver/pkg/endpoints/handlers/responsewriters"
	openapinamer "k8s.io/apiserver/pkg/endpoints/openapi"
	genericapirequest "k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/apiserver/pkg/registry/rest"
	genericapiserver "k8s.io/apiserver/pkg/server"
	"k8s.io/apiserver/pkg/server/healthz"
	genericoptions "k8s.io/apiserver/pkg/server/options"
	"k8s.io/apiserver/pkg/util/compatibility"

	clusterv1alpha1 "github.com/bedag/vexplain/api/cluster/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/apiserver/cluster"
	"github.com/bedag/vexplain/internal/apiserver/fleet"
	"github.com/bedag/vexplain/internal/apiserver/fleet/rows"
	"github.com/bedag/vexplain/internal/apiserver/openapi"
	"github.com/bedag/vexplain/internal/apiserver/registry"
	"github.com/bedag/vexplain/internal/apiserver/sqlstore"
	"github.com/bedag/vexplain/internal/apiserver/storage"
	"github.com/bedag/vexplain/internal/apiserver/store"
)

// What delegated authentication and the admission plugin NamespaceLifecycle read of the cluster: the namespaces, and the
// ConfigMap in kube-system that says how to trust the requests that kube-apiserver passes on. A ClusterRole reads that
// ConfigMap by its name, in place of the Role extension-apiserver-authentication-reader: kustomize moves each namespaced
// object of an install into the install's namespace, a RoleBinding in kube-system included.
// +kubebuilder:rbac:groups="",resources=namespaces,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=configmaps,resourceNames=extension-apiserver-authentication,verbs=get;list;watch

// Mode is the group that a server serves.
type Mode string

const (
	// ModeSpoke serves cluster.vexplain.bedag.ch.
	ModeSpoke Mode = "spoke"
	// ModeHub serves fleet.vexplain.bedag.ch.
	ModeHub Mode = "hub"
)

// StoreOptions size what a server keeps for its watches. A thousand changes, of at most 64 MiB, cover a watch that
// bookmarks keep current and that reconnects. Of bulky data, one update of a large record fills those bytes alone,
// since it holds the record before and after: a watch behind it then gets 410, and its client lists again. Sixteen
// events, within 64 MiB unless one alone is larger, bound what a client that falls behind holds before its watch is
// closed and it watches again: sixteen updates of a 48 MiB record would otherwise keep seventeen of its versions alive,
// about 800 MiB.
var StoreOptions = store.Options{History: 1000, HistoryBytes: 64 << 20, Buffer: 16, BufferBytes: 64 << 20}

var (
	// Scheme holds both groups, and what every generic server needs.
	Scheme = runtime.NewScheme()
	// Codecs encodes and decodes the objects of Scheme.
	Codecs = serializer.NewCodecFactory(Scheme)
)

func init() {
	utilruntime.Must(cluster.Install(Scheme))
	utilruntime.Must(fleet.Install(Scheme))
	// The options of a request, which the generic server decodes as v1 of the empty group. This also registers the
	// unversioned Status and discovery types.
	metav1.AddToGroupVersion(Scheme, schema.GroupVersion{Version: "v1"})
}

// Options are the options of a server.
type Options struct {
	// Mode is the group that the server serves.
	Mode Mode
	// SQLitePath is the SQLite database that holds the server's objects.
	SQLitePath string
	// KeptSQLitePath is the SQLite database that holds the hub's objects of the kinds that are kept, which can't be
	// rebuilt; the hub needs it once a kind is kept, and the spoke takes none.
	KeptSQLitePath string
	// RowsSQLitePath is the SQLite file that holds the hub's evidence as rows, which the hub makes again whenever it is
	// missing or broken; the hub needs it, and the spoke takes none.
	RowsSQLitePath string
	// RowsMaxBytes is the most that the rows' file may grow to.
	RowsMaxBytes int64
	// RowsWait is how long a list may wait for rows that are behind before it needs a place: half of
	// MaxRequestsInFlight may wait for longer.
	RowsWait time.Duration
	// MaxRequestBytes is the most that the body of a request may carry, and that a JSON patch may copy.
	MaxRequestBytes int64
	// MaxListBytes is the most bytes of stored objects, or of rows, that one answer to a list holds.
	MaxListBytes int64
	// MaxRequestsInFlight is the most reads of objects that the server serves at once, and MaxMutatingRequestsInFlight
	// the most writes, watches aside; 0 sets no bound. On the hub, at most three eighths of the reads, but at least
	// one, may be lists that count or search by a part.
	MaxRequestsInFlight, MaxMutatingRequestsInFlight int
	// MaxMutatingBytesInFlight is the most bytes of body that the large writes in flight carry together; 0 sets no
	// bound. The count of writes in flight bounds memory only for writes of one size.
	MaxMutatingBytesInFlight int64
	// InflightWait is how long a read beyond MaxRequestsInFlight, or a large write beyond MaxMutatingBytesInFlight,
	// waits for room before it gets 429; 0 answers 429 at once. A list that counts or searches by a part waits as long
	// for its place.
	InflightWait time.Duration
	// Recommended are the generic server's options.
	Recommended *genericoptions.RecommendedOptions
}

// NewOptions returns the options of a server in a cluster, which serves on port 8443.
func NewOptions() *Options {
	r := genericoptions.NewRecommendedOptions("", nil)
	// The server keeps its objects in a store of its own.
	r.Etcd = nil
	// kube-apiserver applies priority and fairness before it passes a request on, and the server then needs no RBAC on
	// their configuration.
	r.Features.EnablePriorityAndFairness = false
	// Admission runs NamespaceLifecycle alone, so that no report is created in a namespace that is gone or going. The
	// webhook and policy plugins would read their configurations from the cluster, which the server's role doesn't grant.
	r.Admission.DefaultOffPlugins = sets.New(r.Admission.Plugins.Registered()...).Delete(lifecycle.PluginName)
	r.SecureServing.BindPort = 8443
	// The SBOM of a large image passes tens of MiB as JSON, far above the generic server's 3 MiB. A watch event of that
	// size passes the 16 MiB that client-go decodes, so clients of bulky evidence watch its metadata alone and get each
	// body. The installs set lower limits, as each server's memory allows.
	defaults := genericapiserver.NewConfig(serializer.CodecFactory{})
	return &Options{RowsMaxBytes: 2 << 30, RowsWait: time.Second, MaxRequestBytes: 64 << 20, MaxListBytes: 4 << 20,
		MaxRequestsInFlight:         defaults.MaxRequestsInFlight,
		MaxMutatingRequestsInFlight: defaults.MaxMutatingRequestsInFlight, InflightWait: 5 * time.Second,
		Recommended: r}
}

// AddFlags adds the flags of the options to fs: --mode, --sqlite-path, --kept-sqlite-path, --rows-sqlite-path,
// --rows-max-bytes, --rows-wait, --max-request-bytes, --max-list-bytes, --max-requests-inflight,
// --max-mutating-requests-inflight, --max-mutating-bytes-inflight, --inflight-wait, and the generic server's.
func (o *Options) AddFlags(fs *pflag.FlagSet) {
	fs.StringVar((*string)(&o.Mode), "mode", string(o.Mode),
		`The group that the server serves: "spoke" for cluster.vexplain.bedag.ch, "hub" for fleet.vexplain.bedag.ch.`)
	fs.StringVar(&o.SQLitePath, "sqlite-path", o.SQLitePath,
		"The SQLite database that holds the server's objects, which the server creates when it is missing.")
	fs.StringVar(&o.KeptSQLitePath, "kept-sqlite-path", o.KeptSQLitePath,
		"The hub's SQLite database that holds the objects that can't be rebuilt, which the server creates when it is "+
			"missing. A wipe of --sqlite-path leaves it alone.")
	fs.StringVar(&o.RowsSQLitePath, "rows-sqlite-path", o.RowsSQLitePath,
		"The hub's SQLite file that holds its evidence as rows, which the server makes again whenever it is missing or "+
			"broken. It needs no backup.")
	fs.Int64Var(&o.RowsMaxBytes, "rows-max-bytes", o.RowsMaxBytes,
		"The most bytes that the rows' file may grow to; past it, lists of rows that are behind fail, and evidence and "+
			"results go on.")
	fs.DurationVar(&o.RowsWait, "rows-wait", o.RowsWait,
		fmt.Sprintf("How long any number of lists may wait for rows that are behind, above 0 and at most %s. Then at "+
			"most half of --max-requests-inflight wait on, and one more gets 429 with Retry-After. A longer wait "+
			"refuses fewer lists, and lets those that wait hold up the other reads for longer.", rows.Patience))
	fs.Int64Var(&o.MaxRequestBytes, "max-request-bytes", o.MaxRequestBytes,
		"The most bytes that the body of a request may carry, and that a JSON patch may copy.")
	fs.Int64Var(&o.MaxListBytes, "max-list-bytes", o.MaxListBytes,
		"The most bytes of stored objects, or of rows, that one answer to a list holds, a page or a whole list; an "+
			"object that is larger comes alone. A list without a limit that needs more gets 410. While the server "+
			"answers, each read in flight holds about 6 to 9 times as much: 16 reads of 4 MiB, about 400 to 600 MiB.")
	fs.IntVar(&o.MaxRequestsInFlight, "max-requests-inflight", o.MaxRequestsInFlight,
		"The most reads of objects that the server serves at once, watches aside; one more waits up to "+
			"--inflight-wait for room, then gets 429. On the hub, at most three eighths of them, but at least one, "+
			"may count or search by a part. 0 for no bound.")
	fs.IntVar(&o.MaxMutatingRequestsInFlight, "max-mutating-requests-inflight", o.MaxMutatingRequestsInFlight,
		"The most requests that write that the server serves at once; 0 for no bound.")
	fs.Int64Var(&o.MaxMutatingBytesInFlight, "max-mutating-bytes-inflight", o.MaxMutatingBytesInFlight,
		"The most bytes of body that the writes above 1 MiB that the server serves at once carry together; one more "+
			"waits up to --inflight-wait for room, then gets 429. 0 for no bound.")
	fs.DurationVar(&o.InflightWait, "inflight-wait", o.InflightWait,
		"How long a read beyond --max-requests-inflight, or a write above 1 MiB beyond --max-mutating-bytes-inflight, "+
			"waits for room before it gets 429 with Retry-After; 0 answers 429 at once. A list that counts or "+
			"searches by a part waits as long for its place.")
	o.Recommended.AddFlags(fs)
}

// Validate returns what is wrong with the options.
func (o *Options) Validate() []error {
	var errs []error
	if o.Mode != ModeSpoke && o.Mode != ModeHub {
		errs = append(errs, fmt.Errorf("--mode must be %q or %q, not %q", ModeSpoke, ModeHub, o.Mode))
	}
	if o.SQLitePath == "" {
		errs = append(errs, errors.New("--sqlite-path is required"))
	}
	if o.Mode == ModeSpoke && o.KeptSQLitePath != "" {
		errs = append(errs, errSpokeKeeps)
	}
	switch {
	case o.Mode == ModeSpoke && o.RowsSQLitePath != "":
		errs = append(errs, errSpokeRows)
	case o.Mode == ModeHub && o.RowsSQLitePath == "":
		errs = append(errs, errHubRows)
	}
	// A wipe of the one database would take the kept objects with it.
	if o.KeptSQLitePath != "" && o.KeptSQLitePath == o.SQLitePath {
		errs = append(errs, errors.New("--kept-sqlite-path must be another database than --sqlite-path"))
	}
	// The rows' file is deleted whenever it is broken or another build made it.
	if o.RowsSQLitePath != "" && (o.RowsSQLitePath == o.SQLitePath || o.RowsSQLitePath == o.KeptSQLitePath) {
		errs = append(errs, errors.New("--rows-sqlite-path must be another file than --sqlite-path and --kept-sqlite-path"))
	}
	if o.RowsMaxBytes <= 0 {
		errs = append(errs, fmt.Errorf("--rows-max-bytes must be above 0, not %d", o.RowsMaxBytes))
	}
	// Without any wait, a list of rows that are up to date would need a place too, while it asks whether they are.
	if o.RowsWait <= 0 || o.RowsWait > rows.Patience {
		errs = append(errs, fmt.Errorf("--rows-wait must be above 0 and at most %s, not %s", rows.Patience, o.RowsWait))
	}
	// The generic server and the storage read a limit of 0 as none, on bodies and on stored objects alike.
	if o.MaxRequestBytes <= 0 {
		errs = append(errs, fmt.Errorf("--max-request-bytes must be above 0, not %d", o.MaxRequestBytes))
	}
	// A bound of 0 would be none, and a list without a limit would take the server past its memory.
	if o.MaxListBytes <= 0 {
		errs = append(errs, fmt.Errorf("--max-list-bytes must be above 0, not %d", o.MaxListBytes))
	}
	// The generic server's bound on requests in flight fails at its start on a negative one.
	if o.MaxRequestsInFlight < 0 {
		errs = append(errs, fmt.Errorf("--max-requests-inflight must be 0 or more, not %d", o.MaxRequestsInFlight))
	}
	if o.MaxMutatingRequestsInFlight < 0 {
		errs = append(errs, fmt.Errorf("--max-mutating-requests-inflight must be 0 or more, not %d", o.MaxMutatingRequestsInFlight))
	}
	if o.MaxMutatingBytesInFlight < 0 {
		errs = append(errs, fmt.Errorf("--max-mutating-bytes-inflight must be 0 or more, not %d", o.MaxMutatingBytesInFlight))
	}
	if o.InflightWait < 0 {
		errs = append(errs, fmt.Errorf("--inflight-wait must be 0 or more, not %s", o.InflightWait))
	}
	return append(errs, o.Recommended.Validate()...)
}

// Config returns the configuration of the generic server that the options describe.
func (o *Options) Config() (*genericapiserver.RecommendedConfig, error) {
	config := genericapiserver.NewRecommendedConfig(Codecs)
	config.EffectiveVersion = compatibility.DefaultBuildEffectiveVersion()
	// The OpenAPI comes before the options, since delegated authentication adds its security definitions to it.
	namer := openapinamer.NewDefinitionNamer(Scheme)
	config.OpenAPIConfig = genericapiserver.DefaultOpenAPIConfig(openapi.GetOpenAPIDefinitions, namer)
	config.OpenAPIConfig.Info.Title = "vexplain"
	config.OpenAPIV3Config = genericapiserver.DefaultOpenAPIV3Config(openapi.GetOpenAPIDefinitions, namer)
	config.OpenAPIV3Config.Info.Title = "vexplain"
	if err := o.Recommended.ApplyTo(config); err != nil {
		return nil, err
	}
	config.MaxRequestBodyBytes = o.MaxRequestBytes
	config.JSONPatchMaxCopyBytes = o.MaxRequestBytes
	// With priority and fairness off, the generic server bounds the writes in flight, and the read budget the reads,
	// which wait for room where the generic server would answer 429 at once.
	config.MaxRequestsInFlight = 0
	config.MaxMutatingRequestsInFlight = o.MaxMutatingRequestsInFlight
	_, counting := places(o.MaxRequestsInFlight)
	// The budgets run after authentication and the bound on writes, and before any body is read.
	config.BuildHandlerChainFunc = func(h http.Handler, c *genericapiserver.Config) http.Handler {
		return genericapiserver.DefaultBuildHandlerChain(readBudget(writeBudget(h, o.MaxMutatingBytesInFlight,
			o.InflightWait), int64(o.MaxRequestsInFlight), int64(counting), o.InflightWait), c)
	}
	return config, nil
}

// The store check of New finds the SQL store's Err by its signature, so a change of it would drop the check silently.
var _ interface{ Err() error } = (*sqlstore.Store)(nil)

// errSpokeKeeps refuses a kept store to the spoke.
var errSpokeKeeps = errors.New("--kept-sqlite-path is the hub's: the spoke keeps nothing that can't be rebuilt")

// errSpokeRows refuses rows to the spoke, and errHubRows asks the hub for them.
var (
	errSpokeRows = errors.New("--rows-sqlite-path is the hub's: the spoke serves no rows")
	errHubRows   = errors.New("--rows-sqlite-path is required: the hub serves its evidence as rows")
)

// Rows returns the rows of the hub's store s, in the file at RowsSQLitePath; nil without it. Half of the reads that
// the server lets in may wait for them for longer than RowsWait, so that the engine's reads find room while lists
// wait. Close them after the server has stopped, and before s.
func (o *Options) Rows(s store.Store) *rows.Rows {
	if o.RowsSQLitePath == "" {
		return nil
	}
	waiting, _ := places(o.MaxRequestsInFlight)
	return rows.New(s, rows.Options{Path: o.RowsSQLitePath, MaxBytes: o.RowsMaxBytes, MaxWaiting: waiting,
		Grace: o.RowsWait, MaxAnswerBytes: o.MaxListBytes})
}

// New returns a server of mode's group over s, and over kept for the kinds that are kept, as config configures it.
// The hub needs kept once one of its kinds is kept, and the spoke takes none; kept may be nil otherwise. The hub serves
// r, the rows of s, which it runs from a post-start hook, so that readiness never waits for them; the spoke takes none.
// It stores no object whose encoding passes the request limit, config's MaxRequestBodyBytes, and ends every answer to a
// list at maxListBytes. A store with an Err method, as the SQL store has, fails the server's readiness and liveness
// while Err reports an error: a store that refuses writes after a commit that it couldn't settle does so until it is
// opened again, so its pod is restarted, and its clients list again.
func New(mode Mode, config *genericapiserver.RecommendedConfig, maxListBytes int64, s, kept store.Store, r *rows.Rows) (
	*genericapiserver.GenericAPIServer, error) {
	var gv schema.GroupVersion
	var kinds []registry.Kind
	var evidence schema.GroupResource
	switch mode {
	case ModeSpoke:
		gv, kinds = clusterv1alpha1.SchemeGroupVersion, cluster.Kinds()
		evidence = schema.GroupResource{Group: gv.Group, Resource: "spokeevidences"}
	case ModeHub:
		gv, kinds = fleetv1alpha1.SchemeGroupVersion, fleet.Kinds()
		evidence = schema.GroupResource{Group: gv.Group, Resource: "hubevidences"}
	default:
		return nil, fmt.Errorf("unknown mode %q", mode)
	}
	keptResources := map[schema.GroupResource]bool{}
	for _, k := range kinds {
		if k.Kept {
			keptResources[k.Resource] = true
		}
	}
	switch {
	case mode == ModeSpoke && kept != nil:
		return nil, errSpokeKeeps
	case len(keptResources) > 0 && kept == nil:
		return nil, errors.New("--kept-sqlite-path is required: the hub keeps objects that can't be rebuilt")
	case mode == ModeSpoke && r != nil:
		return nil, errSpokeRows
	case mode == ModeHub && r == nil:
		return nil, errHubRows
	}
	for name, st := range map[string]store.Store{"store": s, "kept-store": kept} {
		if e, ok := st.(interface{ Err() error }); ok {
			config.AddHealthChecks(healthz.NamedCheck(name, func(*http.Request) error { return e.Err() }))
		}
	}
	// The chain of the config, the options' with their write budget or the generic server's, takes the refusal inside.
	chain := config.BuildHandlerChainFunc
	config.BuildHandlerChainFunc = func(h http.Handler, c *genericapiserver.Config) http.Handler {
		return chain(explainSelector(refuseEvidenceApply(h, evidence)), c)
	}
	srv, err := config.Complete().New("vexplain-apiserver", genericapiserver.NewEmptyDelegate())
	if err != nil {
		return nil, err
	}
	var others map[string]rest.Storage
	if r != nil {
		others = map[string]rest.Storage{"evidencerows": r.REST(config.Authorization.Authorizer)}
		// The rows stop at their Close, once the server has stopped and every list has rolled its snapshot back.
		srv.AddPostStartHookOrDie("evidence-rows", func(hook genericapiserver.PostStartHookContext) error {
			go r.Run(context.WithoutCancel(hook))
			return nil
		})
	}
	info, err := registry.APIGroupInfo(gv, kinds, others, Scheme, Codecs,
		storage.RESTOptionsGetter{Store: s, Kept: kept, KeptResources: keptResources, Codec: Codecs.LegacyCodec(gv),
			MaxObjectBytes: config.MaxRequestBodyBytes, MaxListBytes: maxListBytes})
	if err != nil {
		return nil, err
	}
	if err := srv.InstallAPIGroup(info); err != nil {
		return nil, err
	}
	return srv, nil
}

// refuseEvidenceApply answers a server-side apply of the evidence resource with 415 and leaves every other request to
// next. Apply would track every field of a record that can be tens of MiB, and the field manager runs before the
// registry's strategy, so only the handler chain can refuse it before the patch is processed. The chain sets the
// request info before it reaches next's wrapper.
func refuseEvidenceApply(next http.Handler, evidence schema.GroupResource) http.Handler {
	refusal := apierrors.NewGenericServerResponse(http.StatusUnsupportedMediaType, "patch", evidence, "",
		"Evidence takes create or update: server-side apply would track every field of a record that can be tens of MiB",
		0, false)
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if info, ok := genericapirequest.RequestInfoFrom(req.Context()); ok && info.IsResourceRequest &&
			info.Verb == "patch" && info.APIGroup == evidence.Group && info.Resource == evidence.Resource {
			// The content type may carry parameters.
			if media, _, err := mime.ParseMediaType(req.Header.Get("Content-Type")); err == nil &&
				(types.PatchType(media) == types.ApplyYAMLPatchType || types.PatchType(media) == types.ApplyCBORPatchType) {
				responsewriters.ErrorNegotiated(refusal, Codecs, schema.GroupVersion{Group: evidence.Group, Version: info.APIVersion}, w, req)
				return
			}
		}
		next.ServeHTTP(w, req)
	})
}

// explainSelector answers a list of evidence rows whose field selector doesn't parse with the parser's error and how a
// value is escaped: a search by value is the one place where a person writes a value into a selector, and the parser
// only says that a character is unescaped. The chain sets the request info before it reaches next's wrapper.
func explainSelector(next http.Handler) http.Handler {
	evidenceRows := schema.GroupResource{Group: fleetv1alpha1.SchemeGroupVersion.Group, Resource: "evidencerows"}
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if info, ok := genericapirequest.RequestInfoFrom(req.Context()); ok && info.IsResourceRequest &&
			req.Method == http.MethodGet && info.APIGroup == evidenceRows.Group && info.Resource == evidenceRows.Resource {
			if _, err := fields.ParseSelector(req.URL.Query().Get("fieldSelector")); err != nil {
				refusal := apierrors.NewBadRequest(fmt.Sprintf("invalid field selector: %v: a comma, an equals sign and a "+
					"backslash in a value take a backslash before them, as in data.packages.purl="+
					`pkg:deb/debian/openssl@3.0.13?arch\=amd64`, err))
				responsewriters.ErrorNegotiated(refusal, Codecs, schema.GroupVersion{Group: evidenceRows.Group,
					Version: info.APIVersion}, w, req)
				return
			}
		}
		next.ServeHTTP(w, req)
	})
}

// Run opens the store at SQLitePath, and the kept store at KeptSQLitePath when it is set, with StoreOptions, serves
// from them and from the rows until ctx ends, and closes them.
func (o *Options) Run(ctx context.Context) (err error) {
	config, err := o.Config()
	if err != nil {
		return err
	}
	s, err := sqlstore.OpenSQLite(ctx, o.SQLitePath, StoreOptions)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, s.Close()) }()
	var kept store.Store
	if o.KeptSQLitePath != "" {
		k, err := sqlstore.OpenSQLite(ctx, o.KeptSQLitePath, StoreOptions)
		if err != nil {
			return err
		}
		defer func() { err = errors.Join(err, k.Close()) }()
		kept = k
	}
	r := o.Rows(s)
	if r != nil {
		defer func() { err = errors.Join(err, r.Close()) }()
	}
	srv, err := New(o.Mode, config, o.MaxListBytes, s, kept, r)
	if err != nil {
		return err
	}
	return srv.PrepareRun().RunWithContext(ctx)
}
