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

package mcpserver_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/require"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/yaml"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/evidence"
	"github.com/bedag/vexplain/internal/agent/identity"
	"github.com/bedag/vexplain/internal/agent/ledger"
	"github.com/bedag/vexplain/internal/agent/mcpserver"
	"github.com/bedag/vexplain/internal/agent/mcpserver/mcpservertest"
)

// The tools of the people's view, and the API groups whose resources they read.
const (
	findCases       = "find_cases"
	getAssessment   = "get_assessment"
	listAssessments = "list_assessments"
	listVerdicts    = "list_verdicts"
	getLedger       = "get_ledger"
	getEvidence     = "get_evidence"

	fleetGroup  = "fleet.vexplain.bedag.ch"
	triageGroup = "triage.vexplain.bedag.ch"

	argLimit      = "limit"
	argSearch     = "search"
	argPlaybook   = "playbook"
	argSelector   = "selector"
	argSubject    = "subject"
	argAssessment = "assessment"
	argName       = "name"
	argAttempt    = "attempt"

	verbList = "list"
	verbGet  = "get"

	resResults       = "results"
	resAssessments   = "assessments"
	resVerdicts      = "verdicts"
	resLedgerEntries = "ledgerentries"
	resEvidences     = "hubevidences"

	imageGroup = "vexplain.bedag.ch"
	imageKind  = "Image"
)

// teamA selects the Assessments that manyAssessments and judged add.
const (
	teamKey         = "team"
	teamA           = teamKey + "=a"
	vulnerabilityID = "vulnerabilityID"
)

// maxAnswer is what a client shows of an answer.
const maxAnswer = 40000

// libssl is what the searches of the tests look for.
const libssl = "libssl"

var peopleTools = []string{findCases, getAssessment, listAssessments, listVerdicts, getLedger, getEvidence,
	startInvestigation, getInvestigation, stopInvestigation, recordVerdict, withdrawVerdict}

// cluster is the API server that answers the SubjectAccessReviews, as the people's tools ask it, and that holds the
// Investigations that they write, with the author's policy, the people's roles and an audit log. vexplain-mcp is a
// user of its own there, mcp, which the component binds, and bare, which it doesn't: the admin is in system:masters,
// which the plain impersonation of older clusters lets act for anybody, so a write as the admin would pass without
// the component. It starts when the first test needs it, and TestMain stops it.
var cluster struct {
	once      sync.Once
	env       *envtest.Environment
	api       client.Client
	mcp, bare *rest.Config
	mapper    meta.RESTMapper
	auditLog  string
	dir       string
	err       error
}

func TestMain(m *testing.M) {
	code := m.Run()
	if cluster.env != nil {
		if err := cluster.env.Stop(); err != nil {
			fmt.Fprintln(os.Stderr, "stopping the API server:", err)
			code = 1
		}
	}
	if cluster.dir != "" {
		_ = os.RemoveAll(cluster.dir)
	}
	os.Exit(code)
}

// assetsDirectory is where the binaries of the API server are when KUBEBUILDER_ASSETS, which `make test` sets, is not.
func assetsDirectory() string {
	if os.Getenv("KUBEBUILDER_ASSETS") != "" {
		return ""
	}
	root := filepath.Join("..", "..", "..", "bin", "k8s")
	entries, err := os.ReadDir(root)
	if err != nil {
		return ""
	}
	for _, entry := range entries {
		if entry.IsDir() {
			return filepath.Join(root, entry.Name())
		}
	}
	return ""
}

// The users that vexplain-mcp is in the API server of the tests: mcpUser as the component's binding names its account.
const (
	mcpUser  = "system:serviceaccount:vexplain-hub:vexplain-mcp"
	bareUser = "system:serviceaccount:vexplain-hub:vexplain-mcp-bare"
)

// auditPolicy records who wrote what of the triage plane's kinds, and nothing else.
const auditPolicy = `apiVersion: audit.k8s.io/v1
kind: Policy
rules:
- level: Metadata
  resources:
  - group: triage.vexplain.bedag.ch
- level: None
`

// apiServer returns a client of the API server, which it starts once.
func apiServer(t *testing.T) client.Client {
	t.Helper()
	cluster.once.Do(func() { cluster.err = startAPIServer() })
	require.NoError(t, cluster.err,
		"start the API server: KUBEBUILDER_ASSETS names its binaries, which `make setup-envtest` fetches")
	return cluster.api
}

// startAPIServer starts the API server, with the triage plane's CRDs and the audit log, binds the component's role to
// mcpUser, applies the author's policy and the people's roles, and waits until the policy writes the author.
func startAPIServer() error {
	var err error
	if cluster.dir, err = os.MkdirTemp("", "mcpserver-audit-"); err != nil {
		return err
	}
	policy := filepath.Join(cluster.dir, "policy.yaml")
	cluster.auditLog = filepath.Join(cluster.dir, "audit.log")
	if err := os.WriteFile(policy, []byte(auditPolicy), 0o600); err != nil {
		return err
	}
	cluster.env = &envtest.Environment{
		BinaryAssetsDirectory: assetsDirectory(),
		CRDDirectoryPaths:     []string{filepath.Join("..", "..", "..", "config", "crd", "bases")},
		ErrorIfCRDPathMissing: true,
	}
	cluster.env.ControlPlane.GetAPIServer().Configure().
		Set("audit-policy-file", policy).Set("audit-log-path", cluster.auditLog)
	cfg, err := cluster.env.Start()
	if err != nil {
		return err
	}
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		return err
	}
	if err := triagev1alpha1.AddToScheme(scheme); err != nil {
		return err
	}
	httpClient, err := rest.HTTPClientFor(cfg)
	if err != nil {
		return err
	}
	if cluster.mapper, err = apiutil.NewDynamicRESTMapper(cfg, httpClient); err != nil {
		return err
	}
	if cluster.api, err = client.New(cfg, client.Options{Scheme: scheme, Mapper: cluster.mapper}); err != nil {
		return err
	}
	for name, config := range map[string]**rest.Config{mcpUser: &cluster.mcp, bareUser: &cluster.bare} {
		user, err := cluster.env.AddUser(envtest.User{Name: name}, nil)
		if err != nil {
			return err
		}
		*config = user.Config()
	}
	for _, file := range []string{"components/mcp-acts-for-people/clusterrole.yaml",
		"components/mcp-acts-for-people/clusterrolebinding.yaml", "apiserver/hub/roles.yaml", "mcp/people-roles.yaml",
		"mcp/author.yaml"} {
		if err := applyFile(cluster.api, file); err != nil {
			return err
		}
	}
	// The API server takes a moment to load the policy: a dry run says when it has.
	deadline := time.Now().Add(30 * time.Second)
	for {
		probe := &triagev1alpha1.Investigation{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "probe"},
			Spec: triagev1alpha1.InvestigationSpec{PlaybookRef: triagev1alpha1.PlaybookReference{Name: "probe"}, MaxCases: 1}}
		if err := cluster.api.Create(context.Background(), probe, client.DryRunAll); err == nil &&
			probe.Annotations[authorKey] != "" {
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("the author's policy wrote no author within 30 seconds")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// applyFile creates the objects of a YAML file of config, relative to it.
func applyFile(c client.Client, file string) error {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "config", file))
	if err != nil {
		return err
	}
	for doc := range strings.SplitSeq(string(raw), "\n---") {
		object := &unstructured.Unstructured{}
		if err := yaml.Unmarshal([]byte(doc), &object.Object); err != nil {
			return fmt.Errorf("%s: %w", file, err)
		}
		if len(object.Object) == 0 {
			continue
		}
		if err := c.Create(context.Background(), object); err != nil {
			return fmt.Errorf("%s: %w", file, err)
		}
	}
	return nil
}

// persons serves the case of Default, and lets the people's tools ask the API server what a caller may read.
func persons(t *testing.T, prepare ...func(*mcpservertest.Setup)) *mcpservertest.Served {
	t.Helper()
	api := apiServer(t)
	return mcpservertest.Serve(t, append([]func(*mcpservertest.Setup){authorizedBy(api)}, prepare...)...)
}

// authorizedBy makes the server ask the client its SubjectAccessReviews.
func authorizedBy(c client.Client) func(*mcpservertest.Setup) {
	return func(setup *mcpservertest.Setup) {
		previous := setup.Options
		setup.Options = func(o *mcpserver.Options) {
			if previous != nil {
				previous(o)
			}
			o.Authorizer = c
		}
	}
}

// clusterRole is the kind of a role that a binding grants.
const clusterRole = "ClusterRole"

// right is one thing that a person may do.
type right struct{ verb, group, resource string }

const (
	// wait bounds how long a test waits for the API server to answer by a new binding, and tick is how often it asks.
	wait = 20 * time.Second
	tick = 20 * time.Millisecond
)

// flat returns a name of the API server's objects that names the test.
func flat(t *testing.T) string {
	return strings.ToLower(strings.NewReplacer("/", "-", "_", "-").Replace(t.Name()))
}

// userOf returns a user that no other test shares.
func userOf(t *testing.T) string { return "person-" + flat(t) }

// user returns the subject of a binding for the test's user.
func user(t *testing.T) rbacv1.Subject {
	return rbacv1.Subject{Kind: rbacv1.UserKind, APIGroup: rbacv1.GroupName, Name: userOf(t)}
}

// grant binds the subject to the rights, and waits until the API server answers by them.
func grant(t *testing.T, subject rbacv1.Subject, rights ...right) {
	t.Helper()
	api := apiServer(t)
	name := "grant-" + flat(t) + "-" + strings.ToLower(subject.Kind)
	role := &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: name}}
	for _, r := range rights {
		role.Rules = append(role.Rules, rbacv1.PolicyRule{APIGroups: []string{r.group}, Resources: []string{r.resource},
			Verbs: []string{r.verb}})
	}
	require.NoError(t, api.Create(t.Context(), role))
	require.NoError(t, api.Create(t.Context(), &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: name},
		RoleRef:  rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: clusterRole, Name: name},
		Subjects: []rbacv1.Subject{subject}}))
	who := identity.Caller{Name: subject.Name}
	if subject.Kind == rbacv1.GroupKind {
		who = identity.Caller{Name: "someone", Groups: []string{subject.Name}}
	}
	require.Eventually(t, func() bool {
		for _, r := range rights {
			if ok, err := identity.Allowed(t.Context(), api, who, r.verb, r.group, r.resource, "", ""); err != nil || !ok {
				return false
			}
		}
		return true
	}, wait, tick)
}

// reading is what each of the people's tools needs of its caller, and arguments that it takes.
var reading = map[string]struct {
	needs right
	args  map[string]any
}{
	findCases:       {right{verbList, fleetGroup, resResults}, map[string]any{argValue: defaultCVE}},
	getAssessment:   {right{verbGet, triageGroup, resAssessments}, map[string]any{argName: "any"}},
	listAssessments: {right{verbList, triageGroup, resAssessments}, map[string]any{}},
	listVerdicts:    {right{verbList, triageGroup, resVerdicts}, map[string]any{}},
	getLedger:       {right{verbList, fleetGroup, resLedgerEntries}, map[string]any{argAssessment: "any", argAttempt: 1}},
	getEvidence: {right{verbList, fleetGroup, resEvidences}, map[string]any{argType: mcpservertest.SBOMType,
		argSubject: image("sha256:aa11")}},
}

// allRights returns what the people's tools need together.
func allRights() []right {
	rights := make([]right, 0, len(reading))
	for _, r := range reading {
		rights = append(rights, r.needs)
	}
	return rights
}

// image returns the subject argument for an image.
func image(name string) map[string]any {
	return map[string]any{"group": imageGroup, "kind": imageKind, argName: name}
}

// toolNames returns the names of the tools that the session is listed.
func toolNames(t *testing.T, session *mcp.ClientSession) []string {
	t.Helper()
	listed, err := session.ListTools(t.Context(), nil)
	require.NoError(t, err)
	names := make([]string, 0, len(listed.Tools))
	for _, tool := range listed.Tools {
		names = append(names, tool.Name)
	}
	return names
}

func TestAPersonGetsTheViewAndNoCaseTool(t *testing.T) {
	s := persons(t, func(c *mcpservertest.Setup) { c.Objects = append(c.Objects, external("foreign")) })

	person := s.Session(t, userOf(t))
	require.ElementsMatch(t, peopleTools, toolNames(t, person))
	listed, err := person.ListTools(t.Context(), nil)
	require.NoError(t, err)
	for _, tool := range listed.Tools {
		require.NotContains(t, tool.InputSchema.(map[string]any)["properties"], argCase, "%s takes no case", tool.Name)
	}
	for _, runner := range []string{mcpservertest.BuiltinRunner, foreignRunner} {
		require.ElementsMatch(t, caseTools, toolNames(t, s.Session(t, runner)), "a runner keeps the case tools alone")
	}

	// A person who may read everything is still given no case tool.
	grant(t, user(t), allRights()...)
	for _, tool := range []string{getCase, searchEvidence, readEvidence, submitProposal, submitNoVerdict} {
		_, err := person.CallTool(t.Context(), &mcp.CallToolParams{Name: tool, Arguments: arguments(s.Handle)[tool]})
		require.Error(t, err, tool)
	}
	// The runner's query_evidence takes its own arguments; a person's get_evidence refuses a case.
	require.Contains(t, refused(t, person, getEvidence, arguments(s.Handle)[queryEvidence]), "schema")
	require.Empty(t, entries(t, s))
}

func TestEachToolChecksTheCallersOwnRight(t *testing.T) {
	s := persons(t)
	grant(t, user(t), right{verbGet, triageGroup, resAssessments})
	person := s.Session(t, userOf(t))

	got := answer(t, person, getAssessment, map[string]any{argName: s.Assessment.Name})
	require.Equal(t, s.Assessment.Name, got["metadata"].(map[string]any)["name"])

	for tool, r := range reading {
		if tool == getAssessment {
			continue
		}
		require.Contains(t, refused(t, person, tool, r.args), r.needs.verb+" "+r.needs.resource, tool)
	}
	require.Contains(t, refused(t, person, getLedger, reading[getLedger].args), "list ledgerentries")

	// Another user holds nothing, and a right of the Assessment's name is no right to every name.
	require.Contains(t, refused(t, s.Session(t, "nobody-"+flat(t)), getAssessment,
		map[string]any{argName: s.Assessment.Name}), "get assessments")
}

// The name that a tool reads is the one that its SubjectAccessReview names: a right to one Assessment by its name is no
// right to another.
func TestARightByNameIsARightToThatNameAlone(t *testing.T) {
	other := &triagev1alpha1.Assessment{ObjectMeta: metav1.ObjectMeta{Name: "container-cves-other"}}
	s := persons(t, func(c *mcpservertest.Setup) { c.Objects = append(c.Objects, other) })
	api := apiServer(t)
	name := "grant-" + flat(t)
	require.NoError(t, api.Create(t.Context(), &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: name},
		Rules: []rbacv1.PolicyRule{{APIGroups: []string{triageGroup}, Resources: []string{resAssessments},
			ResourceNames: []string{s.Assessment.Name}, Verbs: []string{verbGet}}}}))
	require.NoError(t, api.Create(t.Context(), &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: name},
		RoleRef:  rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: clusterRole, Name: name},
		Subjects: []rbacv1.Subject{user(t)}}))
	require.Eventually(t, func() bool {
		ok, err := identity.Allowed(t.Context(), api, identity.Caller{Name: userOf(t)}, verbGet, triageGroup,
			resAssessments, "", s.Assessment.Name)
		return err == nil && ok
	}, wait, tick)
	person := s.Session(t, userOf(t))

	got := answer(t, person, getAssessment, map[string]any{argName: s.Assessment.Name})
	require.Equal(t, s.Assessment.Name, got["metadata"].(map[string]any)["name"])
	require.Contains(t, refused(t, person, getAssessment, map[string]any{argName: other.Name}), "get assessments")
}

// A caller is a runner or a person, which only the AgentProfiles tell: while they can't be listed, a caller gets no
// tool at all, since a runner could otherwise be given a person's.
func TestACallerGetsNoToolWhileTheProfilesCantBeListed(t *testing.T) {
	s := persons(t, func(c *mcpservertest.Setup) {
		previous := c.Options
		c.Options = func(o *mcpserver.Options) {
			if previous != nil {
				previous(o)
			}
			o.Client = unlistedProfiles{o.Client}
		}
	})
	grant(t, user(t), allRights()...)
	require.Empty(t, toolNames(t, s.Session(t, userOf(t))))
	require.Empty(t, toolNames(t, s.Session(t, foreignRunner)))
}

// unlistedProfiles is a Kubernetes API whose list of AgentProfiles fails.
type unlistedProfiles struct{ client.Client }

func (u unlistedProfiles) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	if _, isProfiles := list.(*configv1alpha1.AgentProfileList); isProfiles {
		return errors.New("the AgentProfiles can't be listed")
	}
	return u.Client.List(ctx, list, opts...)
}

func TestAGroupsRightIsTheCallersRight(t *testing.T) {
	s := persons(t)
	group := "readers-" + flat(t)
	grant(t, rbacv1.Subject{Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: group},
		right{verbList, triageGroup, resVerdicts})

	require.Contains(t, refused(t, s.Session(t, userOf(t)), listVerdicts, nil), "list verdicts")
	answer(t, s.Session(t, userOf(t), group), listVerdicts, nil)
}

func TestAReviewThatCantBeAskedIsAnErrorAndReadsNothing(t *testing.T) {
	reads := &countingReader{}
	s := mcpservertest.Serve(t, authorizedBy(failingReviews{apiServer(t)}), func(c *mcpservertest.Setup) {
		previous := c.Options
		c.Options = func(o *mcpserver.Options) {
			previous(o)
			reads.Reader = o.Reader // the fixture's one client is the hub as well
			o.Reader, o.Hub = reads, reads
		}
	})
	person := s.Session(t, userOf(t))
	for tool, r := range reading {
		text := refused(t, person, tool, r.args)
		require.NotContains(t, text, apiText, tool)
		require.Contains(t, text, "try again", tool)
	}
	require.Zero(t, reads.count(), "nothing was read before the right was known")
}

// apiText is what a failing API server says, which no caller may read.
const apiText = "the API server failed in a way that only its log may say"

// failingReviews is a client whose creates fail, as an API server that can't answer a SubjectAccessReview.
type failingReviews struct{ client.Client }

func (failingReviews) Create(context.Context, client.Object, ...client.CreateOption) error {
	return errors.New(apiText)
}

// countingReader counts the reads that reach it.
type countingReader struct {
	client.Reader
	mu sync.Mutex
	n  int
}

func (c *countingReader) hit() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.n++
}

func (c *countingReader) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.n
}

func (c *countingReader) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	c.hit()
	return c.Reader.Get(ctx, key, obj, opts...)
}

func (c *countingReader) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	c.hit()
	return c.Reader.List(ctx, list, opts...)
}

func TestAPersonNeverReachesAnMCPServersTool(t *testing.T) {
	f := fetching()
	s := persons(t, forwarding(f))
	grant(t, user(t), allRights()...)
	person := s.Session(t, userOf(t))

	for _, args := range []map[string]any{fetch(s.Handle, source), {argURL: source}} {
		result, err := person.CallTool(t.Context(), &mcp.CallToolParams{Name: fetchTool, Arguments: args})
		require.True(t, err != nil || result.IsError, "the call of %s was answered", fetchTool)
	}
	require.NotContains(t, toolNames(t, person), fetchTool)
	require.Empty(t, f.called(), "the upstream saw no request")
	require.Zero(t, f.listed(), "and was not asked for its tools")
	require.Empty(t, entries(t, s))
}

// The people's view shows a record as the agent is shown it: a type's withheld fields stay in the hub, where kubectl
// reads them with the caller's own rights.
const (
	ownerContact = "a@example.org"
	ownerTeam    = "team-a"
)

const (
	ownedPresence = `{"workloads":[{"namespace":"shop","name":"web","labels":{"owner":"team-a"},` +
		`"namespaceLabels":{"team":"team-a"},"namespaceAnnotations":{"contact":"a@example.org"},"replicas":2}]}`
	nothingWithheld = `{"packages":[{"name":"libc6","version":"2.36-9"}]}`
)

func withOwnerFields(c *mcpservertest.Setup) {
	c.Types[mcpservertest.PresenceType] = evidence.Type{Subjects: c.Types[mcpservertest.PresenceType].Subjects,
		Withheld: []string{"/workloads/*/labels", "/workloads/*/namespaceLabels", "/workloads/*/namespaceAnnotations"}}
	for i := range c.Records {
		switch c.Records[i].Type {
		case mcpservertest.PresenceType:
			c.Records[i].Data = json.RawMessage(ownedPresence)
		case mcpservertest.SBOMType:
			c.Records[i].Data = json.RawMessage(nothingWithheld)
		}
	}
}

func TestAPersonsEvidenceHoldsNoOwnerValues(t *testing.T) {
	s := persons(t, withOwnerFields)
	grant(t, user(t), right{verbList, fleetGroup, resEvidences})
	person := s.Session(t, userOf(t))

	text, isError := call(t, person, getEvidence, map[string]any{argType: mcpservertest.PresenceType, argSubject: image("sha256:aa11")})
	require.False(t, isError, text)
	// The answer names what it withholds, in withheld, and nothing else of it.
	var got struct {
		Records  json.RawMessage `json:"records"`
		Withheld []string        `json:"withheld"`
	}
	require.NoError(t, json.Unmarshal([]byte(text), &got))
	require.Len(t, got.Withheld, 3)
	for _, withheld := range []string{ownerTeam, ownerContact, "labels", "Labels", "namespaceAnnotations"} {
		require.NotContains(t, string(got.Records), withheld)
	}
	for _, owner := range []string{ownerTeam, ownerContact} {
		require.NotContains(t, text, owner, "the whole answer holds no owner value")
	}
	require.Contains(t, text, `"name":"web"`)
	require.Contains(t, text, `"replicas":2`)
	require.Contains(t, text, "cluster-a")

	// A type that withholds nothing is returned byte for byte as the hub holds it.
	text, isError = call(t, person, getEvidence, map[string]any{argType: mcpservertest.SBOMType, argSubject: image("sha256:aa11")})
	require.False(t, isError, text)
	require.Contains(t, text, nothingWithheld)

	// A type that nothing serves is an error, and no empty answer.
	require.Contains(t, refused(t, person, getEvidence, map[string]any{argType: "ch.example.unknown.v1", argSubject: image("x")}),
		"nothing serves")
	// Reading evidence writes no entry.
	require.Empty(t, entries(t, s))
}

// A person reads a record as a run does, without the details of its type.
func TestAPersonsEvidenceHoldsNoDetails(t *testing.T) {
	const withDocument = `{"packages":[{"name":"libc6","version":"2.36-9"}],` +
		`"platforms":[{"platform":"linux/amd64","document":{"format":"syft-json","content":{}}}]}`
	s := persons(t, func(c *mcpservertest.Setup) {
		served := c.Types[mcpservertest.SBOMType]
		served.Details = []string{"/platforms/*/document"}
		c.Types[mcpservertest.SBOMType] = served
		for i := range c.Records {
			if c.Records[i].Type == mcpservertest.SBOMType {
				c.Records[i].Data = json.RawMessage(withDocument)
			}
		}
	})
	grant(t, user(t), right{verbList, fleetGroup, resEvidences})

	text, isError := call(t, s.Session(t, userOf(t)), getEvidence,
		map[string]any{argType: mcpservertest.SBOMType, argSubject: image("sha256:aa11")})
	require.False(t, isError, text)
	require.NotContains(t, text, "syft-json")
	require.Contains(t, text,
		`{"packages":[{"name":"libc6","version":"2.36-9"}],"platforms":[{"platform":"linux/amd64"}]}`)
}

func TestAPersonsLedgerHoldsNoOwnerValuesAndNoOutputThatCantBeShown(t *testing.T) {
	s := persons(t, withOwnerFields)
	grant(t, user(t), right{verbList, fleetGroup, resLedgerEntries})
	name := s.Assessment.Name
	record := func(evidenceType string) *evidence.Record {
		return &evidence.Record{Type: evidenceType, Source: "workloads", Subject: fleetv1alpha1.ObjectRef{
			Group: ptr.To(imageGroup), Kind: imageKind, Name: "sha256:aa11"}, Time: mcpservertest.Start}
	}
	for _, e := range []ledger.Entry{
		{Kind: fleetv1alpha1.LedgerEntryEvidence, Record: record(mcpservertest.PresenceType), Output: []byte(ownedPresence)},
		{Kind: fleetv1alpha1.LedgerEntryEvidence, Record: record("ch.example.unknown.v1"), Output: []byte(ownedPresence)},
		{Kind: fleetv1alpha1.LedgerEntryEvidence, Output: []byte(ownedPresence)},
		{Kind: fleetv1alpha1.LedgerEntryToolResult, Tool: "t", OK: true, Output: []byte("team-a answered")},
	} {
		e.Time = mcpservertest.Start
		_, err := s.Ledger.Append(t.Context(), name, 1, e)
		require.NoError(t, err)
	}

	got := answer(t, s.Session(t, userOf(t)), getLedger, map[string]any{argAssessment: name, argAttempt: 1})["entries"].([]any)
	require.Len(t, got, 4)
	shown := got[0].(map[string]any)["output"].(map[string]any)["quoted"].(string)
	require.Contains(t, shown, `"name": "web"`)
	for _, withheld := range []string{ownerTeam, ownerContact, "labels", "Labels", "namespaceAnnotations"} {
		require.NotContains(t, shown, withheld)
	}
	for _, e := range got[1:3] {
		entry := e.(map[string]any)
		require.Empty(t, entry["output"].(map[string]any)["quoted"], "fails closed: never the raw output")
		require.Contains(t, entry["note"], "nothing of")
	}
	require.Equal(t, map[string]any{"quoted": "team-a answered"}, got[3].(map[string]any)["output"],
		"other entries show their output as they are, quoted")
}

// manyAssessments adds n Assessments labelled team=a to the setup.
func manyAssessments(n int) func(*mcpservertest.Setup) {
	return func(c *mcpservertest.Setup) {
		for i := range n {
			c.Objects = append(c.Objects, &triagev1alpha1.Assessment{
				ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("extra-%03d", i), Labels: map[string]string{teamKey: "a"}},
				Spec:       c.Assessment.Spec})
		}
	}
}

func TestALimitAboveTwoHundredIsTwoHundred(t *testing.T) {
	s := persons(t, manyAssessments(250))
	grant(t, user(t), right{verbList, triageGroup, resAssessments})
	person := s.Session(t, userOf(t))

	count := func(args map[string]any) (int, bool) {
		got := answer(t, person, listAssessments, args)
		// What doesn't fit an answer is counted in left: the rows that were read are the limit.
		return len(got["assessments"].([]any)) + int(got["left"].(float64)), got["truncated"].(bool)
	}
	n, truncated := count(map[string]any{argLimit: 1000})
	require.Equal(t, 200, n)
	require.True(t, truncated)
	n, truncated = count(map[string]any{})
	require.Equal(t, 50, n, "no limit is 50")
	require.True(t, truncated)
	n, truncated = count(map[string]any{argLimit: 7, argSelector: teamA})
	require.Equal(t, 7, n)
	require.True(t, truncated)
	n, truncated = count(map[string]any{argLimit: 200, argSelector: "team=b"})
	require.Zero(t, n)
	require.False(t, truncated)

	require.Contains(t, refused(t, person, listAssessments, map[string]any{argLimit: 0}), "schema")
	require.Contains(t, refused(t, person, listAssessments, map[string]any{argLimit: -3}), "schema")
	require.Contains(t, refused(t, person, listAssessments, map[string]any{argSelector: "team in ("}), "selector")
}

func TestAnAssessmentIsReadByName(t *testing.T) {
	s := persons(t)
	grant(t, user(t), right{verbGet, triageGroup, resAssessments})
	require.Contains(t, refused(t, s.Session(t, userOf(t)), getAssessment, map[string]any{argName: "no-such-case"}), "no-such-case")
}

func TestVerdictsAreListedWithTheirStatus(t *testing.T) {
	verdict := &triagev1alpha1.Verdict{ObjectMeta: metav1.ObjectMeta{Name: "accepted"},
		Spec:   triagev1alpha1.VerdictSpec{Message: "Accepted by team-a."},
		Status: triagev1alpha1.VerdictStatus{Assessments: &triagev1alpha1.VerdictAssessments{Selected: ptr.To(int32(3))}}}
	s := persons(t, func(c *mcpservertest.Setup) { c.Objects = append(c.Objects, verdict) })
	grant(t, user(t), right{verbList, triageGroup, resVerdicts})

	got := answer(t, s.Session(t, userOf(t)), listVerdicts, nil)["verdicts"].([]any)
	require.Len(t, got, 1)
	require.Equal(t, float64(3), got[0].(map[string]any)["status"].(map[string]any)["assessments"].(map[string]any)["selected"])
}

func TestALedgerIsReadInTheOrderOfItsIDsAndEachOutputIsCut(t *testing.T) {
	s := persons(t)
	grant(t, user(t), right{verbList, fleetGroup, resLedgerEntries})
	name, attempt := s.Assessment.Name, int32(1)
	long := strings.Repeat("€", 2000) // 6000 bytes, three to a character
	for i := 1; i <= 12; i++ {
		output := fmt.Sprintf("output %d", i)
		if i == 3 {
			output = long
		}
		_, err := s.Ledger.Append(t.Context(), name, attempt, ledger.Entry{Kind: fleetv1alpha1.LedgerEntryToolResult,
			Tool: "t", OK: true, Output: []byte(output), Time: mcpservertest.Start})
		require.NoError(t, err)
	}

	got := answer(t, s.Session(t, userOf(t)), getLedger, map[string]any{argAssessment: name, argAttempt: 1})
	var ids []string
	for _, e := range got["entries"].([]any) {
		entry := e.(map[string]any)
		ids = append(ids, entry["id"].(string))
		output, isCut := entry["output"].(map[string]any)["quoted"].(string), entry["cut"].(bool)
		if entry["id"] != "ev-3" {
			require.False(t, isCut, entry["id"])
			continue
		}
		require.True(t, isCut)
		require.True(t, utf8.ValidString(output))
		require.Len(t, output, 3999, "cut at the last character that fits in 4000 bytes")
		require.Equal(t, float64(6000), entry["outputBytes"])
	}
	want := make([]string, 12)
	for i := range want {
		want[i] = fmt.Sprintf("ev-%d", i+1)
	}
	require.Equal(t, want, ids, "by ID, so ev-10 follows ev-9")

	// A run without entries is an empty answer.
	empty := answer(t, s.Session(t, userOf(t)), getLedger, map[string]any{argAssessment: name, argAttempt: 2})
	require.Empty(t, empty["entries"])
}

// longMessage is a proposal's message at its longest, with characters that a person never sees.
var longMessage = "\u202e" + strings.Repeat("m", 250) + "\u200b"

// judged adds n Assessments labelled team=a, each with a proposal of a long message; every third waits for a Verdict.
func judged(n int) func(*mcpservertest.Setup) {
	return func(c *mcpservertest.Setup) {
		for i := range n {
			a := &triagev1alpha1.Assessment{
				ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("judged-%04d", i), Labels: map[string]string{teamKey: "a"}},
				Spec:       c.Assessment.Spec}
			a.Status.Proposal = &triagev1alpha1.Proposal{Outcome: triagev1alpha1.OutcomeWarn, Message: longMessage,
				Summary: "summary", Claims: make([]triagev1alpha1.Claim, 30)}
			for j := range a.Status.Proposal.Claims {
				a.Status.Proposal.Claims[j] = triagev1alpha1.Claim{Text: "claim \u202e" + strings.Repeat("c", 100)}
			}
			inForce := metav1.Condition{Type: triagev1alpha1.ConditionInForce, Status: metav1.ConditionTrue,
				Reason: triagev1alpha1.ReasonVerdict, LastTransitionTime: metav1.NewTime(mcpservertest.Start)}
			if i%3 == 0 {
				inForce.Status, inForce.Reason = metav1.ConditionFalse, triagev1alpha1.ReasonAwaitingVerdict
			}
			a.Status.Conditions = []metav1.Condition{inForce}
			c.Objects = append(c.Objects, a)
		}
	}
}

func TestListAssessmentsGivesShortRows(t *testing.T) {
	s := persons(t, judged(2000))
	grant(t, user(t), right{verbList, triageGroup, resAssessments}, right{verbGet, triageGroup, resAssessments},
		right{verbList, fleetGroup, resResults})
	person := s.Session(t, userOf(t))

	got := answer(t, person, listAssessments, map[string]any{argLimit: 200, argSelector: teamA})
	rows := got["assessments"].([]any)
	require.NotEmpty(t, rows)
	require.Positive(t, got["left"], "200 long rows don't fit")
	require.Equal(t, 200, len(rows)+int(got["left"].(float64)), "left counts the rows that were read and didn't fit")
	text, _ := call(t, person, listAssessments, map[string]any{argLimit: 200, argSelector: teamA})
	require.Less(t, len(text), 40000)
	row := rows[0].(map[string]any)
	require.NotContains(t, row, "claims")
	require.Equal(t, "AwaitingVerdict", row["state"], "the case has two warns, and its proposal waits")
	require.Contains(t, row["finding"], "quoted", "a finding's values are a collector's data")
	require.Equal(t, "AwaitingVerdict", row["inForce"], "the first of them waits")
	require.Equal(t, map[string]any{"quoted": strings.Repeat("m", 250)}, row["message"],
		"quoted, without invisible characters")

	// get_assessment gives the claims, quoted.
	full := answer(t, person, getAssessment, map[string]any{argName: "judged-0001"})
	claims := full["status"].(map[string]any)["proposal"].(map[string]any)["claims"].(map[string]any)["quoted"].([]any)
	require.Len(t, claims, 30)
	require.Equal(t, "claim "+strings.Repeat("c", 100), claims[0].(map[string]any)["text"])
}

func TestARowWhoseResultsCantBeReadHasNoState(t *testing.T) {
	s := persons(t, judged(3), func(c *mcpservertest.Setup) {
		previous := c.Options
		c.Options = func(o *mcpserver.Options) {
			previous(o)
			o.Hub = deadHub{o.Hub}
		}
	})
	grant(t, user(t), right{verbList, triageGroup, resAssessments}, right{verbList, fleetGroup, resResults})
	rows := answer(t, s.Session(t, userOf(t)), listAssessments, map[string]any{argSelector: teamA})["assessments"].([]any)
	require.Len(t, rows, 3)
	for _, r := range rows {
		require.NotContains(t, r, "state", "never a guess: a case without results would read as settled")
		require.Contains(t, r, "inForce")
	}
}

func TestRowsHaveStateOnlyForACallerWhoMayListResults(t *testing.T) {
	s := persons(t, judged(2))
	only := rbacv1.Subject{Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: "only-" + flat(t)}
	grant(t, only, right{verbList, triageGroup, resAssessments})
	grant(t, user(t), right{verbList, triageGroup, resAssessments}, right{verbList, fleetGroup, resResults})

	for _, session := range []struct {
		who  *mcp.ClientSession
		want bool
	}{{s.Session(t, "reader-"+flat(t), only.Name), false}, {s.Session(t, userOf(t)), true}} {
		rows := answer(t, session.who, listAssessments, map[string]any{argSelector: teamA})["assessments"].([]any)
		require.Len(t, rows, 2)
		for _, r := range rows {
			require.Equal(t, session.want, r.(map[string]any)["state"] != nil)
			require.Contains(t, r, "inForce")
		}
	}
}

func TestARowWhoseCaseHasNoResultHasNoState(t *testing.T) {
	s := persons(t, func(c *mcpservertest.Setup) {
		a := c.Assessment.DeepCopy()
		a.Name, a.UID, a.Labels = "no-result", "", map[string]string{teamKey: "a"}
		a.Spec.FindingKey = map[string]string{vulnerabilityID: "CVE-2026-9999"}
		c.Objects = append(c.Objects, a)
	})
	grant(t, user(t), right{verbList, triageGroup, resAssessments}, right{verbList, fleetGroup, resResults})
	rows := answer(t, s.Session(t, userOf(t)), listAssessments, map[string]any{argSelector: teamA})["assessments"].([]any)
	require.Len(t, rows, 1)
	require.NotContains(t, rows[0], "state")
}

func TestListAssessmentsKeepsThoseAwaitingAVerdict(t *testing.T) {
	s := persons(t, judged(9))
	grant(t, user(t), right{verbList, triageGroup, resAssessments})
	got := answer(t, s.Session(t, userOf(t)), listAssessments, map[string]any{"awaitingVerdict": true})
	rows := got["assessments"].([]any)
	require.Len(t, rows, 3)
	for _, r := range rows {
		require.Equal(t, "AwaitingVerdict", r.(map[string]any)["inForce"])
	}
}

func TestALedgerReadsOnFromAnEntry(t *testing.T) {
	s := persons(t)
	grant(t, user(t), right{verbList, fleetGroup, resLedgerEntries})
	name := s.Assessment.Name
	big := strings.Repeat("o", 3000)
	for range 30 {
		_, err := s.Ledger.Append(t.Context(), name, 1, ledger.Entry{Kind: fleetv1alpha1.LedgerEntryToolResult,
			Tool: "t", OK: true, Output: []byte(big), Time: mcpservertest.Start})
		require.NoError(t, err)
	}
	person := s.Session(t, userOf(t))

	first := answer(t, person, getLedger, map[string]any{argAssessment: name, argAttempt: 1})
	kept, left := len(first["entries"].([]any)), int(first["left"].(float64))
	require.Positive(t, left)
	require.Equal(t, 30, kept+left)
	require.Equal(t, fmt.Sprintf("ev-%d", kept+1), first["next"])

	onward := answer(t, person, getLedger, map[string]any{argAssessment: name, argAttempt: 1, "from": first["next"]})
	require.Equal(t, first["next"], onward["entries"].([]any)[0].(map[string]any)["id"])
	require.Contains(t, refused(t, person, getLedger,
		map[string]any{argAssessment: name, argAttempt: 1, "from": "ev-99"}), "ev-99")
}

func TestALedgerCanBeReadPastAnEntryThatCantFit(t *testing.T) {
	s := persons(t)
	grant(t, user(t), right{verbList, fleetGroup, resLedgerEntries})
	name := s.Assessment.Name
	// "<" is six bytes escaped: this entry's output, arguments and error can't fit an answer together.
	hostile := strings.Repeat("<", 4000)
	add := func(e ledger.Entry) {
		e.Kind, e.Tool, e.OK, e.Time = fleetv1alpha1.LedgerEntryToolResult, "t", true, mcpservertest.Start
		_, err := s.Ledger.Append(t.Context(), name, 1, e)
		require.NoError(t, err)
	}
	add(ledger.Entry{Output: []byte("first")})
	add(ledger.Entry{Output: []byte(hostile), Error: hostile,
		Arguments: json.RawMessage(`{"q":"` + strings.Repeat("<", 60000) + `"}`)})
	add(ledger.Entry{Output: []byte("third")})
	add(ledger.Entry{Output: []byte("submission")})
	person := s.Session(t, userOf(t))

	var ids []string
	from := ""
	for range 10 {
		args := map[string]any{argAssessment: name, argAttempt: 1}
		if from != "" {
			args["from"] = from
		}
		text, _ := call(t, person, getLedger, args)
		require.Less(t, len(text), 40000)
		got := answer(t, person, getLedger, args)
		entries := got["entries"].([]any)
		require.NotEmpty(t, entries, "an answer always moves on")
		for _, e := range entries {
			ids = append(ids, e.(map[string]any)["id"].(string))
		}
		next, more := got["next"].(string)
		if !more {
			break
		}
		from = next
	}
	require.Equal(t, []string{ev1, ev2, "ev-3", fmt.Sprintf("ev-%d", 4)}, ids)
}

// manyClaims names the Assessment with more claims than an answer holds.
const manyClaims = "many-claims"

func TestAnAssessmentsClaimsFitTheAnswer(t *testing.T) {
	s := persons(t, func(c *mcpservertest.Setup) {
		a := c.Assessment.DeepCopy()
		a.Name = manyClaims
		a.Status.Proposal = &triagev1alpha1.Proposal{Outcome: triagev1alpha1.OutcomeWarn, Message: "m", Summary: "s"}
		for range 32 { // "<" is six bytes escaped, so that 1,024 characters are 6 KiB
			a.Status.Proposal.Claims = append(a.Status.Proposal.Claims,
				triagev1alpha1.Claim{Text: strings.Repeat("<", 1024)})
		}
		c.Objects = append(c.Objects, a)
	})
	grant(t, user(t), right{verbGet, triageGroup, resAssessments})
	person := s.Session(t, userOf(t))

	text, _ := call(t, person, getAssessment, map[string]any{argName: manyClaims})
	require.Less(t, len(text), 40000)
	status := answer(t, person, getAssessment, map[string]any{argName: manyClaims})["status"].(map[string]any)
	proposal := status["proposal"].(map[string]any)
	kept := len(proposal["claims"].(map[string]any)["quoted"].([]any))
	require.Positive(t, proposal["claimsLeft"])
	require.Equal(t, 32, kept+int(proposal["claimsLeft"].(float64)))
}

// sbomOf returns the data of an SBOM with n packages, whose 7th and 2,001st hold libssl.
func sbomOf(n int) json.RawMessage {
	var b strings.Builder
	b.WriteString(`{"distribution":"debian-12","packages":[`)
	for i := range n {
		name := fmt.Sprintf("pkg-%04d", i)
		switch i {
		case 6:
			name = "libssl3"
		case 2000:
			name = "libssl-dev"
		}
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"name":%q,"version":"1.0"}`, name)
	}
	b.WriteString(`]}`)
	return json.RawMessage(b.String())
}

func TestGetEvidenceSearchesARecordsLists(t *testing.T) {
	s := persons(t, func(c *mcpservertest.Setup) {
		for i := range c.Records {
			if c.Records[i].Type == mcpservertest.SBOMType {
				c.Records[i].Data = sbomOf(3000)
			}
		}
	})
	grant(t, user(t), right{verbList, fleetGroup, resEvidences})
	person := s.Session(t, userOf(t))

	got := answer(t, person, getEvidence, map[string]any{argType: mcpservertest.SBOMType,
		argSubject: image("sha256:aa11"), argSearch: "LIBSSL"})
	records := got["records"].([]any)
	require.Len(t, records, 1)
	record := records[0].(map[string]any)
	require.NotContains(t, record, "data", "a search gives matches in place of data")
	require.Equal(t, map[string]any{"packages": float64(3000)}, record["of"])
	matches := record["matches"].(map[string]any)["packages"].([]any)
	require.Len(t, matches, 2)
	require.Equal(t, "libssl3", matches[0].(map[string]any)["quoted"].(map[string]any)["name"])
	require.Equal(t, "libssl-dev", matches[1].(map[string]any)["quoted"].(map[string]any)["name"])
	require.Zero(t, got["left"])

	require.Contains(t, refused(t, person, getEvidence, map[string]any{argType: mcpservertest.SBOMType,
		argSubject: image("sha256:aa11"), argSearch: ""}), "schema")
	require.Contains(t, refused(t, person, getEvidence, map[string]any{argType: mcpservertest.SBOMType,
		argSubject: image("sha256:aa11"), argSearch: strings.Repeat("a", 257)}), "schema")
}

func TestASearchFitsItsMatchesAndCountsWhatItLeavesOut(t *testing.T) {
	long := strings.Repeat("x", 2000)
	packages := make([]string, 0, 100)
	for i := range 100 {
		packages = append(packages, fmt.Sprintf(`{"name":"libssl%d","note":%q}`, i, long))
	}
	s := persons(t, func(c *mcpservertest.Setup) {
		for i := range c.Records {
			if c.Records[i].Type == mcpservertest.SBOMType {
				c.Records[i].Data = json.RawMessage(`{"packages":[` + strings.Join(packages, ",") + `]}`)
			}
		}
	})
	grant(t, user(t), right{verbList, fleetGroup, resEvidences})

	text, isError := call(t, s.Session(t, userOf(t)), getEvidence, map[string]any{argType: mcpservertest.SBOMType,
		argSubject: image("sha256:aa11"), argSearch: libssl})
	require.False(t, isError)
	require.LessOrEqual(t, len(text), 40000)
	var got struct {
		Left    int `json:"left"`
		Records []struct {
			Matches map[string][]any `json:"matches"`
		} `json:"records"`
	}
	require.NoError(t, json.Unmarshal([]byte(text), &got))
	require.Positive(t, got.Left)
	require.Equal(t, 100, got.Left+len(got.Records[0].Matches["packages"]))
}

func TestASearchSkipsWithheldFields(t *testing.T) {
	const data = `{"contacts":[{"name":"on-call","email":"alice@artifacts.example"}]}`
	s := persons(t, func(c *mcpservertest.Setup) {
		c.Types[mcpservertest.SBOMType] = evidence.Type{Subjects: c.Types[mcpservertest.SBOMType].Subjects,
			Withheld: []string{"/contacts/*/email"}}
		for i := range c.Records {
			if c.Records[i].Type == mcpservertest.SBOMType {
				c.Records[i].Data = json.RawMessage(data)
			}
		}
	})
	grant(t, user(t), right{verbList, fleetGroup, resEvidences})
	person := s.Session(t, userOf(t))

	text, isError := call(t, person, getEvidence, map[string]any{argType: mcpservertest.SBOMType,
		argSubject: image("sha256:aa11"), argSearch: "alice"})
	require.False(t, isError, text)
	require.NotContains(t, text, "alice", "a match would tell that the withheld value holds the text")
	got := answer(t, person, getEvidence, map[string]any{argType: mcpservertest.SBOMType,
		argSubject: image("sha256:aa11"), argSearch: "alice"})
	require.Empty(t, got["records"], "a record without a match is counted and not shown")
	require.Equal(t, float64(1), got["withoutMatch"])
	require.Equal(t, []any{"/contacts/*/email"}, got["withheld"], "the answer names what it withholds, and counts nothing")
	require.Equal(t, "The fleet view shows them to those who may read them.", got["note"])
}

func TestAnAnswerOfATypeWithholdingNothingHasNoNote(t *testing.T) {
	s := persons(t)
	grant(t, user(t), right{verbList, fleetGroup, resEvidences})
	got := answer(t, s.Session(t, userOf(t)), getEvidence,
		map[string]any{argType: mcpservertest.FindingsType, argSubject: image("sha256:aa11")})
	require.NotContains(t, got, "withheld")
	require.NotContains(t, got, "note")
}

func TestThePeoplesQueryEvidenceIsGone(t *testing.T) {
	s := persons(t)
	require.Contains(t, toolNames(t, s.Session(t, userOf(t))), getEvidence)
	require.NotContains(t, toolNames(t, s.Session(t, userOf(t))), queryEvidence)
	require.Contains(t, toolNames(t, s.Session(t, mcpservertest.BuiltinRunner)), queryEvidence)
	require.NotContains(t, toolNames(t, s.Session(t, mcpservertest.BuiltinRunner)), getEvidence)
}

func TestTheInstructionsAreShort(t *testing.T) {
	s := persons(t)
	for _, who := range []string{userOf(t), mcpservertest.BuiltinRunner} {
		instructions := s.Session(t, who).InitializeResult().Instructions
		require.NotEmpty(t, instructions, who)
		require.LessOrEqual(t, len([]rune(instructions)), 4000, who)
	}
}

func TestASearchOverManyRecordsStaysWithinAnAnswerAndCountsWhatItLeavesOut(t *testing.T) {
	note := strings.Repeat("y", 300)
	s := persons(t, func(c *mcpservertest.Setup) {
		base := c.Records[0]
		c.Records = nil
		for i := range 60 {
			r := base
			r.Type = mcpservertest.SBOMType
			r.Cluster = ptr.To(fmt.Sprintf("cluster-%02d", i))
			r.Resources = nil
			packages := make([]string, 0, 10)
			for j := range 10 {
				packages = append(packages, fmt.Sprintf(`{"name":"libssl%d","note":%q}`, j, note))
			}
			r.Data = json.RawMessage(`{"packages":[` + strings.Join(packages, ",") + `]}`)
			c.Records = append(c.Records, r)
		}
		// One more record, which holds no match, is counted.
		quiet := base
		quiet.Type = mcpservertest.SBOMType
		quiet.Cluster = ptr.To("cluster-quiet")
		quiet.Data = json.RawMessage(`{"packages":[{"name":"zlib1g"}]}`)
		c.Records = append(c.Records, quiet)
	})
	grant(t, user(t), right{verbList, fleetGroup, resEvidences})

	text, isError := call(t, s.Session(t, userOf(t)), getEvidence, map[string]any{argType: mcpservertest.SBOMType,
		argSubject: image("sha256:aa11"), argSearch: libssl})
	require.False(t, isError, text)
	require.LessOrEqual(t, len(text), maxAnswer)
	var got struct {
		Left         int `json:"left"`
		WithoutMatch int `json:"withoutMatch"`
		Records      []struct {
			Matches map[string][]any `json:"matches"`
		} `json:"records"`
	}
	require.NoError(t, json.Unmarshal([]byte(text), &got))
	shown := 0
	for _, r := range got.Records {
		shown += len(r.Matches["packages"])
	}
	require.Positive(t, got.Left)
	require.Equal(t, 600, shown+got.Left)
	require.Equal(t, 1, got.WithoutMatch)
}

func TestASearchOverRecordsWithLargeEnvelopesFitsWholeRecords(t *testing.T) {
	s := persons(t, func(c *mcpservertest.Setup) {
		base := c.Records[0]
		c.Records = nil
		for i := range 80 {
			r := base
			r.Type = mcpservertest.SBOMType
			r.Cluster = ptr.To(fmt.Sprintf("cluster-%02d", i))
			r.Resources = nil
			for j := range 32 {
				r.Resources = append(r.Resources, fleetv1alpha1.ObjectRef{Cluster: r.Cluster, Group: ptr.To("apps"),
					Kind: "Deployment", Namespace: ptr.To("shop"), Name: fmt.Sprintf("deployment-%02d", j)})
			}
			r.Data = json.RawMessage(`{"packages":[{"name":"libssl3"},{"name":"libssl-dev"}]}`)
			c.Records = append(c.Records, r)
		}
	})
	grant(t, user(t), right{verbList, fleetGroup, resEvidences})

	text, isError := call(t, s.Session(t, userOf(t)), getEvidence, map[string]any{argType: mcpservertest.SBOMType,
		argSubject: image("sha256:aa11"), argSearch: libssl})
	require.False(t, isError, text)
	require.LessOrEqual(t, len(text), maxAnswer)
	var got struct {
		Left        int `json:"left"`
		RecordsLeft int `json:"recordsLeft"`
		Records     []struct {
			Matches map[string][]any `json:"matches"`
		} `json:"records"`
	}
	require.NoError(t, json.Unmarshal([]byte(text), &got))
	shown := 0
	for _, r := range got.Records {
		shown += len(r.Matches["packages"])
	}
	require.Positive(t, got.RecordsLeft, "the envelopes alone pass an answer")
	require.Equal(t, 80, len(got.Records)+got.RecordsLeft)
	require.Equal(t, 160, shown+got.Left)
}

func TestARecordThatDoesntFitWholeComesAsItsEnvelopeAndItsListSizes(t *testing.T) {
	s := persons(t, func(c *mcpservertest.Setup) {
		for i := range c.Records {
			if c.Records[i].Type == mcpservertest.SBOMType {
				c.Records[i].Data = sbomOf(5000)
			}
		}
	})
	grant(t, user(t), right{verbList, fleetGroup, resEvidences})

	text, isError := call(t, s.Session(t, userOf(t)), getEvidence,
		map[string]any{argType: mcpservertest.SBOMType, argSubject: image("sha256:aa11")})
	require.False(t, isError, text)
	require.LessOrEqual(t, len(text), maxAnswer)
	var got struct {
		Left        int `json:"left"`
		RecordsLeft int `json:"recordsLeft"`
		Records     []struct {
			Type string         `json:"type"`
			Data any            `json:"data"`
			Of   map[string]int `json:"of"`
			Note string         `json:"note"`
		} `json:"records"`
	}
	require.NoError(t, json.Unmarshal([]byte(text), &got))
	require.Len(t, got.Records, 1)
	require.Equal(t, mcpservertest.SBOMType, got.Records[0].Type)
	require.Nil(t, got.Records[0].Data)
	require.Equal(t, map[string]int{"packages": 5000}, got.Records[0].Of)
	require.Contains(t, got.Records[0].Note, "search it")
	require.Zero(t, got.Left+got.RecordsLeft)
}

func TestASearchWithNoMatchGivesAnEmptyListAndNoNull(t *testing.T) {
	s := persons(t)
	grant(t, user(t), right{verbList, fleetGroup, resEvidences})
	text, isError := call(t, s.Session(t, userOf(t)), getEvidence, map[string]any{argType: mcpservertest.SBOMType,
		argSubject: image("sha256:aa11"), argSearch: "no-such-package"})
	require.False(t, isError, text)
	require.Contains(t, text, `"records":[]`)
}
