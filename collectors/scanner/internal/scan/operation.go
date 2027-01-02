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

// Package scan is the scanner collector: its operation scan runs a throwaway Job for an image digest,
// and answers with two records about the image, over every platform that the fleet runs it on: its SBOM, of the core
// type ch.bedag.vexplain.sbom.v1, which holds the union of the platforms' packages and which the vulnerabilities
// collector matches, and its image contents, of the scanner's own type
// ch.bedag.vexplain.scanner.image-contents.v1, which the rules read.
//
// The operation reads the image's presence records as its inputs: they name the repositories that the image was
// pulled from, the pods that run it, and the platforms of their nodes. A scan Job runs the collector's own image, with
// the scan subcommand, without access to the Kubernetes API. It pulls the image with the logins of the pull secrets of
// a pod of the collector's own cluster that runs it, then with those that the admin provides, from a Secret that the
// Job owns, and prints one line to its log: what it found, or why it failed. The collector reads that line back
// through the SDK's Job runner, checks it against the scan that it asked for, and only then makes records of it.
//
// The collector API's design gives the reasons, in docs/design/collector-api.md, sections 8 and 13.
package scan

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	"k8s.io/apimachinery/pkg/runtime/schema"
	utilrand "k8s.io/apimachinery/pkg/util/rand"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/bedag/vexplain/collectors/scanner/internal/result"
	"github.com/bedag/vexplain/sdk/collector"
	"github.com/bedag/vexplain/sdk/evidence"
	"github.com/bedag/vexplain/sdk/jobs"
	"github.com/bedag/vexplain/sdk/podtemplate"
	"github.com/bedag/vexplain/sdk/workloads"
)

const (
	// collectorName is the name that GetInfo reports, and operationName the name of the collector's operation.
	collectorName = "scanner"
	operationName = "scan"
	// scanSubcommand is the subcommand of the collector's binary that a scan Job runs, and scannerContainer the name
	// of the Job's one container.
	scanSubcommand   = "scan"
	scannerContainer = "scanner"
	// scanTask is the value of the label of vexplain's own pods on what a scan creates.
	scanTask = "scan"
	// digestLabel marks the scan Job of a digest, its pod and its Secret. A label value holds 63 characters at most,
	// so the label holds the first 63 hex digits of the digest.
	digestLabel = "vexplain.bedag.ch/digest"
	// scannerLabel marks the scan Jobs of a scanner, their pods and their Secrets, with the name of its Collector: the
	// slots of a scanner count its own Jobs, and not those of another scanner Collector in the namespace.
	scannerLabel = "vexplain.bedag.ch/scanner"
	// maxManifests is the most platforms that the facts of an image hold.
	maxManifests = 16
	// maxPods is the most pods of the presence that a scan reads, to find one whose pull secrets pull the image.
	maxPods = 16
	// maxRepositories is the most repositories of the presence that a scan takes.
	maxRepositories = 256
	// maxPlatformLength is the longest platform that the API holds.
	maxPlatformLength = 64
	// maxResultBytes is the most JSON that a result line may decode to: 64 MiB.
	maxResultBytes = 64 << 20
	// defaultSlotWait is how long a scan that waits for a slot waits before it counts the scan Jobs again, unless
	// Options say otherwise. A Job of this process that finishes frees its slot at once.
	defaultSlotWait = 30 * time.Second
)

// The reasons of the failures that the scanner gives, besides those of a scan's error line, and the reason of that line
// that the scanner explains.
const (
	internal     = string(result.ErrorReasonInternal)
	tooLarge     = string(result.ErrorReasonTooLarge)
	timedOut     = jobs.ReasonTimedOut
	notRunning   = "NotRunning"
	unauthorized = string(result.ErrorReasonUnauthorized)
)

var (
	// digestPattern matches a sha256 digest: the algorithm, a colon and 64 lowercase hex digits.
	digestPattern = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	// platformPattern matches a platform as the API holds one: os/architecture[/variant].
	platformPattern = regexp.MustCompile(`^[a-z0-9]+/[a-z0-9_]+(/[a-z0-9]+)?$`)
)

// Runner runs the scan Jobs: the SDK's *jobs.Runner, or a test's own.
type Runner interface {
	Run(ctx context.Context, s jobs.Spec) (jobs.Result, error)
	Active(ctx context.Context, labels map[string]string) (int, error)
}

// Options configure a Scanner.
type Options struct {
	// Name is the name of the collector's Collector, which labels its scan Jobs, and Version the version that GetInfo
	// reports.
	Name, Version string
	// Image finds the collector's own image, which its scan Jobs run. A scan asks for it once it holds a slot, and
	// before it reads anything else: the collector can start before its permissions are bound, so the image can't
	// always be read as the collector starts. An error fails that scan alone.
	Image func(ctx context.Context) (string, error)
	// Namespace is the collector's namespace, where its scan Jobs run.
	Namespace string
	// Client reads the pods that the image's presence names, one at a time with get, from the API server.
	Client client.Reader
	// Credentials builds the pull credentials of a scan from a pod that runs the image, and from the Secrets that the
	// admin provides, and names those of the admin that gave none.
	Credentials CredentialSource
	// Runner runs the scan Jobs.
	Runner Runner
	// Metrics counts the scans. Nil means metrics of the scanner's own, which nothing serves.
	Metrics *Metrics
	// SlotWait is how long a scan that waits for a slot waits before it counts the scan Jobs again, for those that
	// another process of the collector runs, such as one that a restart left. Zero means 30 seconds.
	SlotWait time.Duration
	// Now tells the time at which a scan ended, which its records carry. Nil means time.Now.
	Now func() time.Time
}

// Scanner is the scanner collector. It takes the hub role, which scans every image of the fleet, and
// has one operation, scan. It doesn't watch.
type Scanner struct {
	opts Options

	mu sync.Mutex
	// running counts the scans of this process that hold a slot, and freed closes when one of them gives it back.
	running int
	freed   chan struct{}
}

// New returns the scanner collector.
func New(opts Options) *Scanner {
	if opts.SlotWait == 0 {
		opts.SlotWait = defaultSlotWait
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Metrics == nil {
		opts.Metrics = NewMetrics()
	}
	return &Scanner{opts: opts, freed: make(chan struct{})}
}

// ---- what the collector declares ----

// settingsSchema is the schema of the collector's settings, with podtemplate's schema as that of scanPod.
var settingsSchema = `{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "description": "How the scanner's scan Jobs run. A setting that is left out takes its default.",
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "maxConcurrentScans": {
      "description": "How many scan Jobs may run at once. 4 by default, and 16 at most. Keep the Collector's maxConcurrentOperations at or below it: a scan beyond them waits for a slot within its hour.",
      "type": "integer", "minimum": 1, "maximum": 16
    },
    "scanTimeoutSeconds": {
      "description": "How long a scan Job may run before it is stopped. 1800 by default, and 3300 at most: vexplain gives a scan an hour, and the rest is for the wait for a slot.",
      "type": "integer", "minimum": 60, "maximum": 3300
    },
    "workspaceMebibytes": {
      "description": "The size of the scratch volume that an image is unpacked into, and so the largest unpacked image that a scan takes. 10240 by default.",
      "type": "integer", "minimum": 1024, "maximum": 1048576
    },
    "registryMirrors": {
      "description": "Mirrors to pull from in place of registries: a scan pulls an image of the registry host from url, with the same repository path and digest, and never from the registry itself.",
      "type": "array",
      "maxItems": 16,
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": ["host", "url"],
        "properties": {
          "host": { "type": "string", "minLength": 1, "maxLength": 253 },
          "url": { "type": "string", "minLength": 1, "maxLength": 512 }
        }
      }
    },
    "adminPullSecrets": {
      "description": "Secrets of the type kubernetes.io/dockerconfigjson in the operator's namespace, whose logins for the registry that a scan pulls from it tries in this order, after those of the pull secrets of the pod and of its service account, until the registry takes one. None by default, and 16 at most.",
      "type": "array",
      "maxItems": 16,
      "uniqueItems": true,
      "items": { "type": "string", "minLength": 1, "maxLength": 253, "pattern": "^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$" }
    },
    "scanPod": ` + string(podtemplate.Schema()) + `
  }
}`

// Info says that the collector is the scanner, at its version.
func (s *Scanner) Info() collector.Info {
	return collector.Info{Name: collectorName, Version: s.opts.Version}
}

// Capabilities say that the collector takes the hub role, which scans every image of the fleet itself, and has the
// operation scan: it reads the image's presence, whose changes it ignores, since an image's content never changes
// under its digest, and answers with the image's SBOM and its image contents, about the image, which stay current until
// they are replaced. It runs for every image that has a presence record. It doesn't watch, and introduces no kind: the
// workloads collector introduces the image.
func (s *Scanner) Capabilities() collector.Capabilities {
	sbomSchema, _ := evidence.Schema(evidence.TypeSBOM)
	images := []schema.GroupKind{evidence.KindImage}
	return collector.Capabilities{
		Roles: []collector.Role{collector.RoleHub},
		Produces: []collector.EvidenceType{
			{Type: evidence.TypeSBOM, Subjects: images, Schema: sbomSchema},
			{Type: result.EvidenceType, Subjects: images, Schema: result.Schema()},
		},
		Operations: []collector.Operation{{
			Name: operationName,
			Description: "Scans an image digest in a Job of its own: what the filesystem of each platform manifest " +
				"of the platforms that the image's presence names holds, as one SBOM of the union of the packages, " +
				"each with the platforms that it was found on, and the facts of the files and libraries of each platform.",
			Subject:  evidence.KindImage,
			Produces: []string{evidence.TypeSBOM, result.EvidenceType},
			Consumes: []collector.Consumed{{Type: evidence.TypePresence, OnChange: collector.OnChangeIgnore}},
			When:     collector.WhenEverySubject,
			Timeout:  collector.MaxTimeout,
		}},
		SettingsSchema: []byte(settingsSchema),
	}
}

// ---- the operation ----

// scanCall is what a scan Job asks the scanner for.
type scanCall struct {
	// digest is the digest that the Job scans, and image its --image argument: the repository to pull from, and the
	// digest.
	digest, image string
	// platforms are its --platform arguments.
	platforms []string
}

// failure is why a scan failed, in the scanner's own vocabulary: a reason, which the metrics count, and a message
// that says it in a fixed text, with nothing of a log or a secret in it.
type failure struct{ reason, message string }

// status returns the failure as the gRPC status that vexplain gets: the reasons that a pull can fail for are
// Unavailable, PermissionDenied and NotFound, which vexplain asks again with backoff, and a scan that can't go on for
// what it was given, such as an image with no platform that matches, is a failed precondition.
func (f failure) status() error {
	code := codes.Internal
	switch result.ErrorReason(f.reason) {
	case result.ErrorReasonPullFailed:
		code = codes.Unavailable
	case result.ErrorReasonUnauthorized:
		code = codes.PermissionDenied
	case result.ErrorReasonNotFound:
		code = codes.NotFound
	case result.ErrorReasonNoMatchingPlatform, result.ErrorReasonTooLarge:
		code = codes.FailedPrecondition
	}
	switch f.reason {
	case timedOut:
		code = codes.DeadlineExceeded
	case notRunning:
		code = codes.FailedPrecondition
	}
	return status.Error(code, f.message)
}

// Invoke runs scan for an image, whose subject is named by its digest:
//   - It reads the image's presence records, one for each cluster that runs it: the repositories that the image was
//     pulled from, the pods that run it, and the platforms of those pods. A presence of an image ID or of a reference
//     is left out, and one of any other digest kind counts, as readPresence says. Without a repository, the scan fails
//     with NotRunning.
//   - It waits for a slot, while maxConcurrentScans scan Jobs of its Collector run. It reads nothing of the cluster
//     before it has one, so that a scan that waits holds no credentials, and scans what runs once it starts.
//   - It finds the collector's own image, which its Job runs.
//   - It takes the pods of the presence of its own cluster, the one that the request's context names, whose status
//     says that they run the digest, up to maxPods of them. It leaves out a pod that it isn't allowed to read, since an
//     admin may leave that permission out, or give it in single namespaces alone. Without any platform in the presence
//     of any cluster, it fails with NotRunning.
//   - It builds the pull credentials from one of those pods: a pod that pulled the digest from one of the presence's
//     repositories, from that repository, or else the first pod, from the first repository. They are the logins of
//     the pod's pull secrets and of its service account's, then those of the Secrets that adminPullSecrets names,
//     each for the registry that the scan pulls from: the repository's, or its mirror's. Without a pod, they are the
//     admin's alone, and the scan tries up to maxPullSources of the repositories in turn, until one pulls: see
//     pullOrder.
//   - It scans the platforms of the pods of every cluster, in one Job, with its own image and the scan subcommand, and
//     the flags that jobSpec gives it.
//   - It checks the Job's line, and answers with two records about the image, as recordsOf says.
//
// A Job that failed gives these reasons: those of the scan's error line, TimedOut for a Job past its deadline, and
// Internal for a scan that doesn't fit what was asked. Unauthorized, when the registry took none of the logins, names
// the registry and the pull secrets that it tried, and nothing of their content. The message of a pull that failed says
// too when the scanner wasn't allowed to read a pod. Each reason is a status, as failure.status says. An error that is
// no status is for what keeps the scan from running at all, such as the collector's own image or a pull secret that
// can't be read, a pod that can't be read for another reason than a missing permission, or a Job that can't be created.
//
// The metrics count each scan that held a slot, by its result, and how long it held it.
func (s *Scanner) Invoke(ctx context.Context, req collector.InvokeRequest) ([]collector.Record, error) {
	records, failed, err := s.scan(ctx, req)
	if failed != nil {
		return nil, failed.status()
	}
	return records, err
}

func (s *Scanner) scan(ctx context.Context, req collector.InvokeRequest) (records []collector.Record, failed *failure,
	err error) {
	digest := req.Subject.Name
	if req.Subject.GroupKind() != evidence.KindImage || !digestPattern.MatchString(digest) {
		return nil, nil, status.Error(codes.InvalidArgument, "the scanner scans an image, named by its sha256 digest")
	}
	presence, err := readPresence(req.Inputs, req.Context.Cluster)
	if err != nil {
		return nil, nil, status.Error(codes.InvalidArgument, err.Error())
	}
	set, problems := s.settingsOf(req.Settings)
	if len(problems) > 0 {
		return nil, nil, status.Error(codes.InvalidArgument, "the settings: "+strings.Join(problems, "; "))
	}
	if len(presence.repositories) == 0 {
		return nil, &failure{reason: notRunning, message: "the image can't be scanned: no presence of it holds a repository digest, which names a repository that a registry serves it from"}, nil
	}
	if len(presence.platforms) == 0 {
		return nil, &failure{reason: notRunning, message: "no pod that runs the image says its platform"}, nil
	}
	if len(presence.platforms) > maxPlatforms {
		return nil, &failure{reason: internal, message: fmt.Sprintf(
			"the scan would name %d platforms, and a scan names at most %d", len(presence.platforms), maxPlatforms)}, nil
	}
	// shortcut: a call that waits for a slot still counts against the operation's timeout, so it can pass it when the
	// Collector's maxConcurrentOperations is above maxConcurrentScans; hold the call's timeout until it has a slot, or
	// give the operation a timeout of its own per call, if a fleet's scans queue for that long.
	release, err := s.takeSlot(ctx, set.MaxConcurrentScans, s.slotLabels(req.Context))
	if err != nil {
		return nil, nil, err
	}
	defer release()
	started := s.opts.Now()
	defer func() {
		s.opts.Metrics.scanned(req.Context.Cluster, scanResult(failed, err), s.opts.Now().Sub(started))
	}()
	image, err := s.opts.Image(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("find the image that the scan Jobs run, the collector's own: %w", err)
	}

	pods, refused, err := s.podsRunning(ctx, digest, presence.pods)
	if err != nil {
		return nil, nil, err
	}
	pod, repository := pullSource(pods, digest, presence.repositories)
	var origins []origin
	if pod != nil {
		from, err := set.pullFrom(repository)
		if err != nil {
			return nil, nil, err
		}
		o, err := s.originOf(ctx, pod, repository, from, set)
		if err != nil {
			return nil, nil, err
		}
		origins = []origin{o}
	} else if origins, err = s.pullOrder(ctx, presence.own, presence.repositories, set); err != nil {
		return nil, nil, err
	}

	var first *failure
	for _, o := range origins {
		call := scanCall{digest: digest, image: o.repository + "@" + digest, platforms: presence.platforms}
		ran, err := s.opts.Runner.Run(ctx, s.jobSpec(req.Context, call, image, o.creds.Logins, set))
		if err != nil {
			return nil, nil, fmt.Errorf("run the scan Job of %s: %w", digest, err)
		}
		outcome := outcomeOf(ran, call)
		if pod == nil {
			slog.InfoContext(ctx, "A scan without a pod tried a registry", "digest", digest,
				"registry", o.from.RegistryStr(), "outcome", cmp.Or(outcome.reason, "Pulled"))
		}
		if outcome.result != nil {
			records, err := recordsOf(req.Subject, s.opts.Now(), call.platforms, outcome.result)
			return records, nil, err
		}
		why := outcome.why
		switch {
		case outcome.reason == unauthorized:
			why = noLoginWorked(o.from.RegistryStr(), o.creds, refused)
		case refused && pullFailed(outcome.reason):
			why += podsRefused
		}
		failed := &failure{reason: outcome.reason, message: why}
		if !pullFailed(outcome.reason) {
			return nil, failed, nil
		}
		first = cmp.Or(first, failed)
	}
	// Each repository failed to pull: the first one's failure says why, as a scan of one repository's does.
	return nil, first, nil
}

// maxPullSources is how many of the presence's repositories a scan without a pod tries at most, one after another:
// each try is a scan Job.
const maxPullSources = 4

// origin is a repository of the presence that a scan pulls from, the repository that it pulls from in fact, which is
// its mirror's where the settings give one, and the credentials for that.
type origin struct {
	repository string
	from       name.Repository
	creds      Credentials
}

// originOf returns the origin of the repository, whose pull goes to from, with the credentials of pod, which is nil
// for a scan without a pod.
func (s *Scanner) originOf(ctx context.Context, pod *corev1.Pod, repository string, from name.Repository,
	set settings) (origin, error) {
	creds, err := s.opts.Credentials.Credentials(ctx, pod, from.Name(), set.AdminPullSecrets)
	if err != nil {
		return origin{}, fmt.Errorf("build the credentials to pull %s: %w", from.Name(), err)
	}
	return origin{repository: repository, from: from, creds: creds}, nil
}

// pullOrder returns the origins that a scan without a pod tries, in turn, until one pulls, maxPullSources at most:
// first own, the repositories that the scanner's own cluster pulls the image from, maybe without any login, then the
// others of repositories. In each, those whose registry, or its mirror, the admin's logins cover come first, then the
// rest, each in the order given, which is sorted. Clusters that pull one digest through different registries are normal
// in a fleet, and a registry that the hub can't reach, or has no login for, mustn't fail an image that another one
// serves. A repository that is none is left out, since no scan pulls from it: where there are only such, the first
// one's error is returned.
func (s *Scanner) pullOrder(ctx context.Context, own, repositories []string, set settings) ([]origin, error) {
	var origins []origin
	var unusable error
	others := slices.DeleteFunc(slices.Clone(repositories), func(r string) bool { return slices.Contains(own, r) })
	// shortcut: reads the admin's Secrets once for each repository of the presence, up to 256, until it has
	// maxPullSources that they cover; read each Secret once per scan if a fleet's requests make the reads show.
	for _, group := range [][]string{own, others} {
		var covered, uncovered []origin
		for _, repository := range group {
			if len(origins)+len(covered) >= maxPullSources {
				break
			}
			from, err := set.pullFrom(repository)
			if err != nil {
				unusable = cmp.Or(unusable, err)
				continue
			}
			o, err := s.originOf(ctx, nil, repository, from, set)
			switch {
			case err != nil:
				return nil, err
			case len(o.creds.Logins) > 0:
				covered = append(covered, o)
			default:
				uncovered = append(uncovered, o)
			}
		}
		origins = slices.Concat(origins, covered, uncovered)
	}
	if len(origins) == 0 {
		return nil, unusable
	}
	return origins[:min(len(origins), maxPullSources)], nil
}

// pullFailed says whether a scan failed since it couldn't pull the image, which another repository may serve. Any
// other failure ends the tries: one of the image itself, which its digest binds, as TooLarge, and one of the scan's
// Job, as TimedOut, which a registry that stalls gives, since a pull has no timeout of its own.
func pullFailed(reason string) bool {
	switch result.ErrorReason(reason) {
	case result.ErrorReasonPullFailed, result.ErrorReasonUnauthorized, result.ErrorReasonNotFound:
		return true
	}
	return false
}

// maxPlatforms is the most platforms that one scan names: those that the presence's pods run the image on, in every
// cluster together.
const maxPlatforms = 16

// maxMessage is the most characters of a failure's message that vexplain keeps: the spoke cuts a longer one.
const maxMessage = 256

// podsRefused is what the message of a failed pull adds when the scanner wasn't allowed to read at least one of the
// pods: that pod's pull secrets may be what the pull lacked.
const podsRefused = "; the scanner isn't allowed to read some of the pods that run the image"

// noLoginWorked says why a scan failed whose registry took none of its logins, or wanted one where it had none, in
// maxMessage characters at most, by names only, and never the content of the Secrets. The registry that the scan pulled
// from comes first, then podsRefused if the scanner was refused a pod, then the Secrets of adminPullSecrets that gave
// no login, which the admin is to see: those that don't exist, and those that hold no login for the registry. The pull
// secrets whose logins the scan tried come last, by namespace and name, in the order that it tried them. A list names
// as many as fit, and counts the rest.
func noLoginWorked(registry string, creds Credentials, refused bool) string {
	why := "registry " + registry + ": no credentials worked"
	if len(creds.Logins) == 0 {
		why += ", no pull secret holds a login for it"
	}
	if refused {
		why += podsRefused
	}
	why = withNames(why, "; adminPullSecrets not found: ", creds.Missing)
	why = withNames(why, "; adminPullSecrets without a login for it: ", creds.NoLogin)
	tried := make([]string, 0, len(creds.Logins))
	for _, login := range creds.Logins {
		tried = append(tried, login.Secret)
	}
	why = withNames(why, "; tried: ", tried)
	// The host and the names are ASCII, so the cut falls between characters. Only a long host reaches it: one of more
	// than 116 characters, when there is no login and the scanner was refused a pod.
	return why[:min(len(why), maxMessage)]
}

// withNames returns why followed by the label and as many of names as fit into maxMessage, with a count of the rest,
// such as "a, b and 3 more", or the count alone, such as "3 Secrets", when none fits. It returns why as it is when
// there are no names, or when not even the count fits.
func withNames(why, label string, names []string) string {
	if len(names) == 0 {
		return why
	}
	for n := len(names); n >= 0; n-- {
		part := strings.Join(names[:n], ", ")
		switch left := len(names) - n; {
		case left == 0:
		case n > 0:
			part += " and " + strconv.Itoa(left) + " more"
		case left == 1:
			part = "1 Secret"
		default:
			part = strconv.Itoa(left) + " Secrets"
		}
		if len(why)+len(label)+len(part) <= maxMessage {
			return why + label + part
		}
	}
	return why
}

// ownPodLabel returns the label of vexplain's own pods, which the context names, or the SDK's when it names none.
func ownPodLabel(c collector.Context) string {
	if c.OwnPodLabel != "" {
		return c.OwnPodLabel
	}
	return workloads.TaskLabel
}

// podsRunning reads the pods that refs name, and returns those whose status says that they run digest. A pod that is
// gone is left out, and so is one that runs it no more, or one that the scanner isn't allowed to read. refused says
// that the scanner wasn't allowed to read at least one of the pods.
func (s *Scanner) podsRunning(ctx context.Context, digest string, refs []podRef) (running []corev1.Pod, refused bool,
	err error) {
	for _, ref := range refs {
		var pod corev1.Pod
		if err := s.opts.Client.Get(ctx, client.ObjectKey{Namespace: ref.namespace, Name: ref.name}, &pod); err != nil {
			if apierrors.IsNotFound(err) {
				continue
			}
			if apierrors.IsForbidden(err) {
				refused = true
				continue
			}
			return nil, false, fmt.Errorf("read pod %s/%s: %w", ref.namespace, ref.name, err)
		}
		images, _ := workloads.PodImages(&pod)
		// An image that has no digest can't be pulled by one: its key is the hash of its reference.
		if slices.ContainsFunc(images, func(image workloads.ImageRef) bool { return image.Digest == digest && !image.Reference }) {
			running = append(running, pod)
		}
	}
	return running, refused, nil
}

// pullSource picks the pod whose credentials pull the image of digest, and the repository to pull it from, one of
// repositories: those are what presence took from the pods. A pod that pulled the digest from one of them comes first,
// with that repository, since its pull secrets are for that registry. Otherwise the first pod pulls from the first
// repository. The pods are taken in the order of their namespaces and names, so that the pick stays the same. Without
// a pod, it picks nothing: a scan without a pod tries the repositories in turn (pullOrder).
func pullSource(pods []corev1.Pod, digest string, repositories []string) (*corev1.Pod, string) {
	slices.SortFunc(pods, func(a, b corev1.Pod) int {
		if c := strings.Compare(a.Namespace, b.Namespace); c != 0 {
			return c
		}
		return strings.Compare(a.Name, b.Name)
	})
	for i := range pods {
		images, _ := workloads.PodImages(&pods[i])
		for _, image := range images {
			if image.Digest == digest && !image.Reference && slices.Contains(repositories, image.Repository) {
				return &pods[i], image.Repository
			}
		}
	}
	if len(pods) == 0 {
		return nil, ""
	}
	return &pods[0], repositories[0]
}

// jobSpec returns the scan Job of call: image, the collector's own, with the scan subcommand and the scan's flags,
// in the collector's namespace, with a Docker config for each of logins, in their order, and the settings. Its
// environment is scanPod's env and nothing else: the collector's own proxy is not copied.
//
// The scanner may take three quarters of the workspace for the filesystem of a manifest: Syft's temporary files, its
// home and the SBOM need the rest, and a pod that fills its workspace is evicted, and leaves no line.
func (s *Scanner) jobSpec(c collector.Context, call scanCall, image string, logins []Login, set settings) jobs.Spec {
	workspace := int64(set.WorkspaceMebibytes) << 20
	args := make([]string, 0, 3+2*len(call.platforms)+4+2*len(set.RegistryMirrors))
	args = append(args, scanSubcommand, "--image", call.image)
	for _, platform := range call.platforms {
		args = append(args, "--platform", platform)
	}
	args = append(args, "--work", jobs.WorkspaceDir, "--max-bytes", strconv.FormatInt(workspace*3/4, 10))
	for _, mirror := range set.RegistryMirrors {
		args = append(args, "--registry-mirror", mirror.Host+"="+mirror.URL)
	}
	labels := s.slotLabels(c)
	labels[digestLabel] = strings.TrimPrefix(call.digest, "sha256:")[:63]
	configs := make([][]byte, 0, len(logins))
	for _, login := range logins {
		configs = append(configs, login.Config)
	}
	return jobs.Spec{
		Name:          jobName(call.digest),
		Namespace:     s.opts.Namespace,
		Image:         image,
		Container:     scannerContainer,
		Args:          args,
		DockerConfigs: configs,
		Workspace:     *resource.NewQuantity(workspace, resource.BinarySI),
		Deadline:      time.Duration(set.ScanTimeoutSeconds) * time.Second,
		Template:      set.template(),
		Labels:        labels,
		ResultPrefix:  result.ResultPrefix,
		ErrorPrefix:   result.ErrorPrefix,
	}
}

// jobName returns a name for a new scan Job of digest, and its Secret: the start of the digest, and a random suffix.
func jobName(digest string) string {
	return "scan-" + strings.TrimPrefix(digest, "sha256:")[:12] + "-" + utilrand.String(5)
}

// recordsOf returns the scanner's two records about the image of subject, from the manifests of a scan that ended at
// the time ended, which asked for the requested platforms, those that the image's pods run on:
//   - The SBOM has a platform entry for each manifest that matches a requested platform, named as the pods run it,
//     such as linux/arm for a manifest of linux/arm/v7, with the digest, the coverage and the failures of that
//     manifest. A node's platform names no variant, so which of several matching manifests it pulls is unknown, and
//     the SBOM holds every candidate. A requested platform that no manifest matches has coverage 0 and the failure
//     NoMatchingPlatform. An image of one manifest, and no index, is scanned whatever its platform, so that manifest
//     matches every one. The packages are the union of the entries' by ID, each with the platforms that it was found on.
//   - The image contents hold a Manifest for each manifest that matched, once.
//
// Both carry as their coverage the lowest of the entries', and so 0 when a platform couldn't be scanned.
func recordsOf(subject collector.Ref, ended time.Time, requested []string, r *result.Result) ([]collector.Record, error) {
	manifests := slices.SortedFunc(slices.Values(r.Manifests), func(a, b result.Scanned) int {
		return strings.Compare(a.Platform, b.Platform)
	})
	single := len(manifests) == 1 && manifests[0].Digest == subject.Name
	sbom := evidence.SBOM{Packages: []evidence.SBOMPackage{}, Platforms: []evidence.SBOMPlatform{}}
	contents := result.ImageContents{Platforms: []result.Manifest{}}
	coverage := int32(100)
	byID := map[string]int{}
	listed := map[string]bool{}
	for _, platform := range requested {
		matched := false
		for _, m := range manifests {
			if !single && !result.PlatformMatches(platform, m.Platform) {
				continue
			}
			matched = true
			producer := m.SBOM.Producer
			sbom.Platforms = append(sbom.Platforms, evidence.SBOMPlatform{
				Platform: platform, Digest: m.Digest, CoveragePercent: m.Coverage(), Distro: m.SBOM.Distro,
				Producer: &producer, CatalogerFailures: m.SBOM.CatalogerFailures, Document: m.SBOM.Document,
			})
			coverage = min(coverage, m.Coverage())
			if !listed[m.Digest] {
				listed[m.Digest] = true
				contents.Platforms = append(contents.Platforms, m.Manifest)
			}
			for _, p := range m.SBOM.Packages {
				i, ok := byID[p.ID]
				if !ok {
					i = len(sbom.Packages)
					byID[p.ID] = i
					sbom.Packages = append(sbom.Packages, evidence.SBOMPackage{ID: p.ID, Name: p.Name, Version: p.Version,
						Type: p.Type, PURL: p.PURL, CPEs: p.CPEs, ModularityLabel: p.ModularityLabel})
				}
				if !slices.Contains(sbom.Packages[i].Platforms, platform) {
					sbom.Packages[i].Platforms = append(sbom.Packages[i].Platforms, platform)
				}
			}
		}
		if !matched {
			sbom.Platforms = append(sbom.Platforms, evidence.SBOMPlatform{
				Platform: platform, Failure: string(result.ErrorReasonNoMatchingPlatform),
			})
			coverage = 0
		}
	}
	slices.SortFunc(contents.Platforms, func(a, b result.Manifest) int { return strings.Compare(a.Platform, b.Platform) })
	slices.SortFunc(sbom.Packages, func(a, b evidence.SBOMPackage) int { return strings.Compare(a.ID, b.ID) })
	slices.SortStableFunc(sbom.Platforms, func(a, b evidence.SBOMPlatform) int { return strings.Compare(a.Platform, b.Platform) })

	records := make([]collector.Record, 0, 2)
	for _, of := range []struct {
		recordType string
		data       any
	}{{evidence.TypeSBOM, sbom}, {result.EvidenceType, contents}} {
		data, err := json.Marshal(of.data)
		if err != nil {
			// The checks of the result make every manifest encodable, so this is a failure of the scanner's own.
			return nil, errors.New("the result of the scan can't be made into records")
		}
		records = append(records, collector.Record{
			Type: of.recordType, Subject: subject, Time: ended, CoveragePercent: &coverage, Data: data,
		})
	}
	return records, nil
}

// ---- the metrics ----

// Metrics are the scanner's own metrics, which the collector's /metrics serves with the SDK's: the scans that held a
// slot, by the cluster that the request's context names and their result, and how long each held its slot. The result
// is Succeeded, the reason of the scan's failure, or Error for a scan that couldn't run. A registry takes them as a
// prometheus.Collector.
type Metrics struct {
	scans    *prometheus.CounterVec
	duration *prometheus.HistogramVec
}

// NewMetrics returns the scanner's metrics, with no scan counted.
func NewMetrics() *Metrics {
	labels := []string{"cluster", "result"}
	return &Metrics{
		scans: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "vexplain_scanner_scans_total",
			Help: "Scans of images, by the cluster that the request names and the result: Succeeded, the reason of " +
				"the failure, or Error for a scan that couldn't run.",
		}, labels),
		// A scan takes from seconds to the 55 minutes that scanTimeoutSeconds allows at most, where the default buckets stop
		// at 10 seconds.
		duration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name: "vexplain_scanner_scan_duration_seconds",
			Help: "How long a scan of an image held its slot, from before it read anything until its Job was done, by " +
				"the cluster that the request names and the result, in seconds.",
			Buckets: []float64{10, 30, 60, 120, 300, 600, 1200, 1800, 3300},
		}, labels),
	}
}

// Describe sends the descriptions of the metrics, as a prometheus.Collector does.
func (m *Metrics) Describe(ch chan<- *prometheus.Desc) {
	m.scans.Describe(ch)
	m.duration.Describe(ch)
}

// Collect sends the metrics, as a prometheus.Collector does.
func (m *Metrics) Collect(ch chan<- prometheus.Metric) {
	m.scans.Collect(ch)
	m.duration.Collect(ch)
}

// scanned counts a scan for the cluster that ended with the outcome, and held its slot for took.
func (m *Metrics) scanned(cluster, outcome string, took time.Duration) {
	m.scans.WithLabelValues(cluster, outcome).Inc()
	m.duration.WithLabelValues(cluster, outcome).Observe(took.Seconds())
}

// scanResult returns the result of a scan that ended with failed or err, as the metrics name it: Error for an error,
// the reason of a failure, which comes from the scanner's own vocabulary, and Succeeded for records.
func scanResult(failed *failure, err error) string {
	switch {
	case err != nil:
		return "Error"
	case failed != nil:
		return failed.reason
	}
	return "Succeeded"
}
