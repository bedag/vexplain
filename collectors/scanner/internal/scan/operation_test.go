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

package scan_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/yaml"

	"github.com/bedag/vexplain/collectors/scanner/internal/analyze"
	"github.com/bedag/vexplain/collectors/scanner/internal/result"
	"github.com/bedag/vexplain/collectors/scanner/internal/scan"
	collectorv1alpha2 "github.com/bedag/vexplain/sdk/api/collector/v1alpha2"
	"github.com/bedag/vexplain/sdk/collector"
	"github.com/bedag/vexplain/sdk/conformance"
	"github.com/bedag/vexplain/sdk/evidence"
	"github.com/bedag/vexplain/sdk/jobs"
	"github.com/bedag/vexplain/sdk/workloads"
)

// These tests run the scanner's operation with a fake Job runner, which answers each scan as the scan Job's pod would
// have, and with pods and nodes in a fake client. The SDK's Job runner, which runs the real Jobs, has its own tests.

const (
	// wait bounds how long a test waits for what must happen, and quiet how long it watches for what must not.
	wait  = 10 * time.Second
	quiet = 300 * time.Millisecond
	// The collector: its name, version and image, and its namespace.
	collectorName = "scanner"
	version       = "0.2.0"
	ownImage      = "artifacts.example/vexplain/scanner:0.2.0"
	ownNamespace  = "vexplain-system"
	ownPodLabel   = "vexplain.bedag.ch/task"
	clusterName   = "cluster-a"
	teamNamespace = "team-a"
	repository    = "artifacts.example/team-a/app"
	mirror        = "mirror.example/team-a/app"
	amd64Node     = "node-amd64"
	arm64Node     = "node-arm64"
	linuxAMD64    = "linux/amd64"
	linuxARM64    = "linux/arm64"
	linuxARM64v8  = "linux/arm64/v8"
	linuxARM      = "linux/arm"
	unauthorized  = "Unauthorized"
	scanOperation = "scan"
	// scannerLabel names the scanner Collector whose scan a Job is.
	scannerLabel   = "vexplain.bedag.ch/scanner"
	tooLargeReason = "TooLarge"
	internalReason = "Internal"
	// examplePackage is the ID of the package that the scan finds in each manifest.
	examplePackage = "pkg-1"
	// The pods of the tests, the pod of a remote cluster, and the packages that only one platform holds.
	appPod0, appPod1, remotePod = "app-0", "app-1", "remote-0"
	onlyAMD64, onlyARM64        = "only-amd64", "only-arm64"
	debType, syftVersion        = "deb", "1.55.0"
	syftName                    = "syft"
)

var (
	// digest is the image that the tests scan, an index whose manifests are amd64Manifest and arm64Manifest.
	digest        = "sha256:" + strings.Repeat("a", 64)
	amd64Manifest = "sha256:" + strings.Repeat("1", 64)
	arm64Manifest = "sha256:" + strings.Repeat("2", 64)
	// ended is when the scans of the tests end, on the clock of the scanner.
	ended = time.Date(2026, time.October, 31, 9, 30, 0, 0, time.UTC)
	// dockerConfig is the config.json of the login that the fake credentials find in the pod's pull secret.
	dockerConfig = []byte(`{"auths":{"artifacts.example":{"username":"team-a-puller","password":"pull-secret-password"}}}`)
)

// adminConfig is the config.json of the login that the fake credentials find in the Secret of the name that the admin
// provides.
func adminConfig(name string) []byte {
	return []byte(`{"auths":{"artifacts.example":{"username":"` + name + `","password":"admin-secret-password"}}}`)
}

func TestMain(m *testing.M) {
	// The SDK's server logs through slog. Its lines would only crowd the output of a test that fails.
	slog.SetDefault(slog.New(slog.DiscardHandler))
	os.Exit(m.Run())
}

// ---- the fakes ----

// fakeRunner runs no Job: each Run answers as the pod of the Job of its Spec would have, through answer. A Run waits
// for hold, when it is set, and counts as an active Job with the Spec's labels meanwhile. A test adds the Jobs of other
// processes with run.
type fakeRunner struct {
	answer func(s jobs.Spec) (jobs.Result, error)
	hold   chan struct{}

	mu sync.Mutex
	// specs are the Specs of the Runs so far, jobs the labels of the Jobs that run, and selectors what Active was
	// asked to count.
	specs     []jobs.Spec
	jobs      []*map[string]string
	selectors []map[string]string
	started   chan jobs.Spec
}

func newRunner(answer func(s jobs.Spec) (jobs.Result, error)) *fakeRunner {
	return &fakeRunner{answer: answer, started: make(chan jobs.Spec, 16)}
}

// run adds a Job with the labels, as another process runs it, and returns the function that ends it.
func (r *fakeRunner) run(labels map[string]string) func() {
	r.mu.Lock()
	defer r.mu.Unlock()
	job := &labels
	r.jobs = append(r.jobs, job)
	return func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.jobs = slices.DeleteFunc(r.jobs, func(j *map[string]string) bool { return j == job })
	}
}

func (r *fakeRunner) Run(ctx context.Context, s jobs.Spec) (jobs.Result, error) {
	r.mu.Lock()
	r.specs = append(r.specs, s)
	r.mu.Unlock()
	end := r.run(s.Labels)
	defer end()
	r.started <- s
	if r.hold != nil {
		select {
		case <-r.hold:
		case <-ctx.Done():
			return jobs.Result{}, ctx.Err()
		}
	}
	return r.answer(s)
}

// Active counts the Jobs that run with every label of the selector, as the API server's label selector does.
func (r *fakeRunner) Active(_ context.Context, selector map[string]string) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.selectors = append(r.selectors, maps.Clone(selector))
	count := 0
	for _, job := range r.jobs {
		matches := true
		for key, value := range selector {
			if (*job)[key] != value {
				matches = false
			}
		}
		if matches {
			count++
		}
	}
	return count, nil
}

// ran returns the Specs of the Runs so far.
func (r *fakeRunner) ran() []jobs.Spec {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.specs)
}

// argsOf returns the values of a flag of a scan's arguments.
func argsOf(s jobs.Spec, flag string) []string {
	var values []string
	for i := 0; i+1 < len(s.Args); i++ {
		if s.Args[i] == flag {
			values = append(values, s.Args[i+1])
		}
	}
	return values
}

// manifestOf is what a scan found in the manifest of the platform: its contents and its SBOM.
func manifestOf(platform, manifest string) result.Scanned {
	return result.Scanned{
		Manifest: result.Manifest{
			Platform: platform,
			Digest:   manifest,
			Packages: []result.PackageFacts{{ID: examplePackage, FilesListed: 2, FilesPresent: 2, SharedLibraries: 1}},
			ELF:      result.ELFSummary{Total: 4, Owned: 3, Unowned: []string{"/opt/tool"}},
			Libraries: []result.Library{
				{Path: "/usr/lib/libexample.so.1", Soname: "libexample.so.1", PackageID: examplePackage},
			},
		},
		SBOM: result.PlatformSBOM{
			Distro: &evidence.Distro{ID: "debian", Version: "12", Codename: "bookworm"},
			Packages: []result.PlatformPackage{{
				ID: examplePackage, Name: "libexample1", Version: "1.0-1", Type: debType,
				PURL: "pkg:deb/debian/libexample1@1.0-1?arch=amd64&distro=debian-12&upstream=example",
				CPEs: []string{"cpe:2.3:a:libexample1:libexample1:1.0-1:*:*:*:*:*:*:*"},
			}},
			Producer: evidence.Producer{Name: syftName, Version: syftVersion},
		},
	}
}

// compressedSize is the size of data as vexplain's evidence store holds it: gzip at its best compression.
func compressedSize(t *testing.T, data []byte) int {
	t.Helper()
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	require.NoError(t, err)
	_, err = zw.Write(data)
	require.NoError(t, err)
	require.NoError(t, zw.Close())
	return buf.Len()
}

// defaultStoreCap is the most of an event's data that vexplain's evidence store holds once compressed, unless the
// operator is set otherwise.
const defaultStoreCap = 786432

// scanned answers a scan as the scanner does for the index: a manifest for each platform that the scan asks for, of
// amd64 and arm64, the latter of the variant v8.
func scanned(s jobs.Spec) (jobs.Result, error) {
	r := result.Result{Image: argsOf(s, "--image")[0]}
	for _, platform := range argsOf(s, "--platform") {
		switch platform {
		case linuxAMD64:
			r.Manifests = append(r.Manifests, manifestOf(linuxAMD64, amd64Manifest))
		case linuxARM64:
			r.Manifests = append(r.Manifests, manifestOf(linuxARM64v8, arm64Manifest))
		}
	}
	line, err := result.Encode(r)
	return jobs.Result{Line: line}, err
}

// failedFor answers every scan with a failure for the reason.
func failedFor(reason string) func(jobs.Spec) (jobs.Result, error) {
	return func(jobs.Spec) (jobs.Result, error) { return jobs.Result{FailureReason: reason}, nil }
}

// fakeCredentials finds the same logins for every pod: that of the pod's pull secret regcred, then that of each Secret
// that the admin provides, but for the registries of uncovered, for which the admin's Secrets hold no login. It records
// the pod and repository of each call.
type fakeCredentials struct {
	mu        sync.Mutex
	calls     []string
	uncovered []string
}

func (c *fakeCredentials) Credentials(_ context.Context, pod *corev1.Pod, repository string,
	admin []string) (scan.Credentials, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	logins := make([]scan.Login, 0, 1+len(admin))
	if pod == nil {
		c.calls = append(c.calls, "no pod "+repository)
	} else {
		c.calls = append(c.calls, pod.Namespace+"/"+pod.Name+" "+repository)
		logins = append(logins, scan.Login{Secret: pod.Namespace + "/regcred", Config: dockerConfig})
	}
	registry, _, _ := strings.Cut(repository, "/")
	if slices.Contains(c.uncovered, registry) {
		return scan.Credentials{Logins: logins, NoLogin: slices.Clone(admin)}, nil
	}
	for _, name := range admin {
		logins = append(logins, scan.Login{Secret: ownNamespace + "/" + name, Config: adminConfig(name)})
	}
	return scan.Credentials{Logins: logins}, nil
}

// ---- the cluster ----

// appName names the container of a running pod, and its service account in the tests of pull secrets.
const appName = "app"

// runningPod returns a pod on the node whose container reports the digest of the image, pulled from repository. An
// empty digest is a pod whose container hasn't started.
func runningPod(name, nodeName, repository, digest string) *corev1.Pod {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: teamNamespace, Name: name},
		Spec: corev1.PodSpec{NodeName: nodeName, Containers: []corev1.Container{
			{Name: appName, Image: repository + ":1.0"},
		}},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	if digest != "" {
		pod.Status.ContainerStatuses = []corev1.ContainerStatus{{
			Name: appName, Image: repository + ":1.0", ImageID: repository + "@" + digest,
		}}
	}
	return pod
}

// fixture is a scanner over a fake cluster, a fake Job runner and fake credentials.
type fixture struct {
	scanner     *scan.Scanner
	client      client.Client
	runner      *fakeRunner
	credentials *fakeCredentials
}

// newFixture returns a scanner whose cluster holds the objects: by default those of defaultCluster.
func newFixture(t *testing.T, runner *fakeRunner, objs ...client.Object) *fixture {
	t.Helper()
	if objs == nil {
		objs = defaultCluster()
	}
	return newFixtureNamed(t, collectorName, runner, fake.NewClientBuilder().WithObjects(objs...).Build())
}

// defaultCluster holds a pod on each of two nodes that runs the digest.
func defaultCluster() []client.Object {
	return []client.Object{
		runningPod(appPod0, amd64Node, repository, digest), runningPod(appPod1, arm64Node, repository, digest),
	}
}

// newFixtureNamed returns a scanner whose Collector has the name, over the cluster of c.
func newFixtureNamed(t *testing.T, name string, runner *fakeRunner, c client.Client) *fixture {
	t.Helper()
	return newFixtureFinding(t, name, runner, c, func(context.Context) (string, error) { return ownImage, nil })
}

// newFixtureFinding returns a scanner whose Collector has the name, over the cluster of c, which finds its own image
// through image.
func newFixtureFinding(t *testing.T, name string, runner *fakeRunner, c client.Client,
	image func(context.Context) (string, error)) *fixture {
	t.Helper()
	credentials := &fakeCredentials{}
	return &fixture{
		scanner: scan.New(scan.Options{
			Name:        name,
			Version:     version,
			Image:       image,
			Namespace:   ownNamespace,
			Client:      c,
			Credentials: credentials,
			Runner:      runner,
			SlotWait:    20 * time.Millisecond,
			Now:         func() time.Time { return ended },
		}),
		client:      c,
		runner:      runner,
		credentials: credentials,
	}
}

// credentialsBuilt returns how often the scanner built pull credentials.
func (f *fixture) credentialsBuilt() int {
	f.credentials.mu.Lock()
	defer f.credentials.mu.Unlock()
	return len(f.credentials.calls)
}

// imageRef is the subject of the scans: the image of the digest.
func imageRef(name string) collector.Ref {
	return collector.Ref{Group: evidence.KindImage.Group, Kind: evidence.KindImage.Kind, Name: name}
}

// podOn is a pod of a presence record, on a platform.
type podOn struct{ name, platform string }

var (
	// podAMD64 and podARM64 are the pods of the tests, which the default cluster holds, on a platform each.
	podAMD64 = podOn{appPod0, linuxAMD64}
	podARM64 = podOn{appPod1, linuxARM64}
)

// presenceFrom returns the presence of an image of a RepoDigest that a cluster reports: the repositories that it was
// pulled from, and a workload of the pods, in team-a.
func presenceFrom(cluster, kind string, repositories []string, pods ...podOn) collector.Input {
	workload := evidence.PresenceWorkload{Kind: "Deployment", APIGroup: "apps", Namespace: teamNamespace, Name: appName,
		UID: "uid-" + cluster}
	for _, pod := range pods {
		workload.Pods = append(workload.Pods, evidence.PresencePod{Name: pod.name, Platform: pod.platform})
	}
	data, err := json.Marshal(evidence.Presence{
		DigestKind: kind, Repositories: repositories, Workloads: []evidence.PresenceWorkload{workload},
	})
	if err != nil {
		panic(err)
	}
	return collector.Input{
		Record: collector.Record{Type: evidence.TypePresence, Subject: imageRef(digest), Time: ended, Data: data},
		Source: "workloads", Cluster: cluster,
	}
}

// withPresence returns the inputs of a scan: the presence of the cluster that the scanner runs in, with the pods.
func withPresence(repositories []string, pods ...podOn) []collector.Input {
	return []collector.Input{presenceFrom(clusterName, evidence.DigestKindRepoDigest, repositories, pods...)}
}

// request is a scan of the digest, from the repository, with both pods, and the settings.
func request(settings string) collector.InvokeRequest {
	if settings == "" {
		settings = "{}"
	}
	return collector.InvokeRequest{
		Operation: scanOperation,
		Subject:   imageRef(digest),
		Inputs:    withPresence([]string{repository}, podAMD64, podARM64),
		Settings:  json.RawMessage(settings),
		Context: collector.Context{
			Cluster: clusterName, OperatorNamespace: ownNamespace, OwnPodLabel: ownPodLabel,
			Scope: json.RawMessage(`{}`), OwnerAttribution: json.RawMessage(`{}`),
		},
	}
}

// ---- the tests ----

// A scan answers with two records about the image: its SBOM, which the vulnerabilities collector matches, and the
// scanner's own image contents, which the rules read. Both carry the time the scan ended and the coverage, the lowest of
// the platforms', which is the share of a manifest's ELF files that packages own. The SBOM holds the union of the
// platforms' packages, here the one package that both hold, naming both platforms.
func TestScanGivesTheSBOMAndTheImageContentsOfTheImage(t *testing.T) {
	f := newFixture(t, newRunner(scanned))

	records, err := f.scanner.Invoke(t.Context(), request(""))

	require.NoError(t, err)
	require.Len(t, records, 2)
	for i, wantType := range []string{evidence.TypeSBOM, result.EvidenceType} {
		r := records[i]
		require.Equal(t, wantType, r.Type)
		require.Equal(t, imageRef(digest), r.Subject)
		require.Empty(t, r.Resources)
		require.True(t, r.Time.Equal(ended), "the time the scan ended")
		require.Equal(t, ptr.To(int32(75)), r.CoveragePercent, "the share of the ELF files that packages own")
	}
	var sbom evidence.SBOM
	require.NoError(t, json.Unmarshal(records[0].Data, &sbom))
	want := manifestOf(linuxAMD64, amd64Manifest)
	require.Equal(t, []evidence.SBOMPackage{{
		ID: examplePackage, Name: "libexample1", Version: "1.0-1", Type: debType, PURL: want.SBOM.Packages[0].PURL,
		CPEs: want.SBOM.Packages[0].CPEs, Platforms: []string{linuxAMD64, linuxARM64},
	}}, sbom.Packages)
	require.Equal(t, []evidence.SBOMPlatform{
		{Platform: linuxAMD64, Digest: amd64Manifest, CoveragePercent: 75, Distro: want.SBOM.Distro,
			Producer: &evidence.Producer{Name: syftName, Version: syftVersion}},
		{Platform: linuxARM64, Digest: arm64Manifest, CoveragePercent: 75, Distro: want.SBOM.Distro,
			Producer: &evidence.Producer{Name: syftName, Version: syftVersion}},
	}, sbom.Platforms)
	var contents result.ImageContents
	require.NoError(t, json.Unmarshal(records[1].Data, &contents))
	require.Equal(t, []result.Manifest{want.Manifest, manifestOf(linuxARM64v8, arm64Manifest).Manifest}, contents.Platforms)
	require.NotContains(t, string(records[1].Data), `"sbom"`, "the image contents hold no SBOM")
}

// Presence from two clusters: the Job pulls with the pull secrets of the pod of the cluster that the scanner runs in,
// and scans the platforms of the pods of both. The repositories come from both too.
func TestAScanTakesItsRepositoriesPodsAndPlatformsFromItsInputs(t *testing.T) {
	f := newFixture(t, newRunner(scanned), runningPod(appPod0, amd64Node, repository, digest),
		runningPod("remote-0", arm64Node, repository, digest))
	req := request("")
	req.Inputs = []collector.Input{
		presenceFrom(clusterName, evidence.DigestKindRepoDigest, []string{repository}, podAMD64),
		presenceFrom("cluster-b", evidence.DigestKindRepoDigest, []string{repository}, podOn{remotePod, linuxARM64}),
	}

	records, err := f.scanner.Invoke(t.Context(), req)

	require.NoError(t, err)
	require.Len(t, records, 2)
	require.Equal(t, []string{"team-a/app-0 " + repository}, f.credentials.calls,
		"the pull secrets of the pod of the scanner's own cluster alone: a remote pod is never read")
	spec := f.runner.ran()[0]
	require.Equal(t, []string{linuxAMD64, linuxARM64}, argsOf(spec, "--platform"), "the platforms of both clusters' pods")
	require.Equal(t, []string{repository + "@" + digest}, argsOf(spec, "--image"))
	require.Len(t, f.runner.ran(), 1, "one Job for both platforms")
}

// The SBOM is the union of its platforms: amd64 and arm64 share a package's ID and hold one of their own each, which
// makes three packages, the shared one naming both platforms. Their coverages, 95 and 80, give the record the lowest.
func TestTheSBOMIsTheUnionOfItsPlatforms(t *testing.T) {
	f := newFixture(t, newRunner(func(s jobs.Spec) (jobs.Result, error) {
		amd64, arm64 := manifestOf(linuxAMD64, amd64Manifest), manifestOf(linuxARM64v8, arm64Manifest)
		amd64.ELF, arm64.ELF = result.ELFSummary{Total: 100, Owned: 95}, result.ELFSummary{Total: 100, Owned: 80}
		amd64.SBOM.Packages = append(amd64.SBOM.Packages, result.PlatformPackage{ID: onlyAMD64, Name: "a", Type: debType})
		arm64.SBOM.Packages = append(arm64.SBOM.Packages, result.PlatformPackage{ID: onlyARM64, Name: "b", Type: debType})
		line, err := result.Encode(result.Result{Image: argsOf(s, "--image")[0], Manifests: []result.Scanned{arm64, amd64}})
		return jobs.Result{Line: line}, err
	}))

	records, err := f.scanner.Invoke(t.Context(), request(""))

	require.NoError(t, err)
	var sbom evidence.SBOM
	require.NoError(t, json.Unmarshal(records[0].Data, &sbom))
	platformsOf := map[string][]string{}
	for _, p := range sbom.Packages {
		platformsOf[p.ID] = p.Platforms
	}
	require.Equal(t, map[string][]string{
		onlyAMD64: {linuxAMD64}, examplePackage: {linuxAMD64, linuxARM64}, onlyARM64: {linuxARM64},
	}, platformsOf)
	require.Len(t, sbom.Packages, 3)
	require.Equal(t, []string{onlyAMD64, onlyARM64, examplePackage}, []string{
		sbom.Packages[0].ID, sbom.Packages[1].ID, sbom.Packages[2].ID,
	}, "sorted by ID")
	require.Equal(t, []int32{95, 80}, []int32{sbom.Platforms[0].CoveragePercent, sbom.Platforms[1].CoveragePercent})
	for _, r := range records {
		require.Equal(t, ptr.To(int32(80)), r.CoveragePercent, "the lowest of the platforms, in %s", r.Type)
	}
}

// A platform that the image has no manifest for, as a pod on s390x runs it by emulation or by a mistake, can't be
// scanned: it counts as 0 and says NoMatchingPlatform, and so the record's coverage is 0.
func TestAPlatformThatCouldntBeScannedCountsAsZero(t *testing.T) {
	f := newFixture(t, newRunner(scanned))
	req := request("")
	req.Inputs = withPresence([]string{repository}, podAMD64, podARM64, podOn{"app-2", "linux/s390x"})

	records, err := f.scanner.Invoke(t.Context(), req)

	require.NoError(t, err)
	var sbom evidence.SBOM
	require.NoError(t, json.Unmarshal(records[0].Data, &sbom))
	require.Len(t, sbom.Platforms, 3)
	require.Equal(t, evidence.SBOMPlatform{Platform: "linux/s390x", CoveragePercent: 0, Failure: "NoMatchingPlatform"},
		sbom.Platforms[2], "no digest, and no distro or producer, for a platform that wasn't scanned")
	for _, r := range records {
		require.Equal(t, ptr.To(int32(0)), r.CoveragePercent, r.Type)
	}
	var contents result.ImageContents
	require.NoError(t, json.Unmarshal(records[1].Data, &contents))
	require.Len(t, contents.Platforms, 2, "the image contents hold the platforms that were scanned")
}

// A pod on linux/arm64 runs an image whose index holds linux/arm64/v8: the SBOM names the platform as the pod runs it,
// with the digest of the manifest that matched, and so do the packages found on it.
func TestAnSBOMNamesItsPlatformsAsThePodsRunThem(t *testing.T) {
	f := newFixture(t, newRunner(scanned))
	req := request("")
	req.Inputs = withPresence([]string{repository}, podARM64)

	records, err := f.scanner.Invoke(t.Context(), req)

	require.NoError(t, err)
	var sbom evidence.SBOM
	require.NoError(t, json.Unmarshal(records[0].Data, &sbom))
	require.Len(t, sbom.Platforms, 1)
	require.Equal(t, linuxARM64, sbom.Platforms[0].Platform)
	require.Equal(t, arm64Manifest, sbom.Platforms[0].Digest)
	require.Equal(t, []string{linuxARM64}, sbom.Packages[0].Platforms)
	var contents result.ImageContents
	require.NoError(t, json.Unmarshal(records[1].Data, &contents))
	require.Equal(t, linuxARM64v8, contents.Platforms[0].Platform, "the contents keep the manifest's own platform")
}

// A node's platform names no variant, so an index with linux/arm/v6 and linux/arm/v7 has two manifests that a pod on
// linux/arm may pull: both are scanned, and the SBOM holds both as entries named linux/arm, with the packages of both
// and the lower coverage.
func TestEveryManifestThatARunningPlatformMayPullIsInTheSBOM(t *testing.T) {
	v6, v7 := "sha256:"+strings.Repeat("6", 64), "sha256:"+strings.Repeat("7", 64)
	f := newFixture(t, newRunner(func(s jobs.Spec) (jobs.Result, error) {
		first, second := manifestOf("linux/arm/v6", v6), manifestOf("linux/arm/v7", v7)
		first.ELF = result.ELFSummary{Total: 100, Owned: 90}
		second.ELF = result.ELFSummary{Total: 100, Owned: 60}
		first.SBOM.Packages = append(first.SBOM.Packages, result.PlatformPackage{ID: "only-v6", Name: "a", Type: debType})
		second.SBOM.Packages = append(second.SBOM.Packages, result.PlatformPackage{ID: "only-v7", Name: "b", Type: debType})
		line, err := result.Encode(result.Result{Image: argsOf(s, "--image")[0], Manifests: []result.Scanned{first, second}})
		return jobs.Result{Line: line}, err
	}))
	req := request("")
	req.Inputs = withPresence([]string{repository}, podOn{appPod0, linuxARM})

	records, err := f.scanner.Invoke(t.Context(), req)

	require.NoError(t, err)
	var sbom evidence.SBOM
	require.NoError(t, json.Unmarshal(records[0].Data, &sbom))
	require.Len(t, sbom.Platforms, 2)
	for i, want := range []struct {
		digest   string
		coverage int32
	}{{v6, 90}, {v7, 60}} {
		require.Equal(t, linuxARM, sbom.Platforms[i].Platform)
		require.Equal(t, want.digest, sbom.Platforms[i].Digest)
		require.Equal(t, want.coverage, sbom.Platforms[i].CoveragePercent)
	}
	platformsOf := map[string][]string{}
	for _, p := range sbom.Packages {
		platformsOf[p.ID] = p.Platforms
	}
	require.Equal(t, map[string][]string{
		"only-v6": {linuxARM}, "only-v7": {linuxARM}, examplePackage: {linuxARM},
	}, platformsOf, "the packages of both manifests")
	for _, r := range records {
		require.Equal(t, ptr.To(int32(60)), r.CoveragePercent, r.Type)
	}
	var contents result.ImageContents
	require.NoError(t, json.Unmarshal(records[1].Data, &contents))
	require.Len(t, contents.Platforms, 2, "the contents of both manifests")
}

// An image of one manifest, and no index, is scanned whatever the platform of the pods: its one manifest is what runs.
func TestAnImageOfOneManifestIsScannedForEveryPlatform(t *testing.T) {
	f := newFixture(t, newRunner(func(s jobs.Spec) (jobs.Result, error) {
		line, err := result.Encode(result.Result{Image: argsOf(s, "--image")[0],
			Manifests: []result.Scanned{manifestOf(linuxAMD64, digest)}})
		return jobs.Result{Line: line}, err
	}))
	req := request("")
	req.Inputs = withPresence([]string{repository}, podARM64)

	records, err := f.scanner.Invoke(t.Context(), req)

	require.NoError(t, err)
	var sbom evidence.SBOM
	require.NoError(t, json.Unmarshal(records[0].Data, &sbom))
	require.Len(t, sbom.Platforms, 1)
	require.Equal(t, linuxARM64, sbom.Platforms[0].Platform, "named as the pod runs it")
	require.Equal(t, digest, sbom.Platforms[0].Digest)
	require.Equal(t, ptr.To(int32(75)), records[0].CoveragePercent)
}

// A scan that fails is a status of the code that tells vexplain what to do: a pull that failed is asked again
// (UNAVAILABLE), a registry that refuses is a permission (PERMISSION_DENIED), an image that isn't there is NOT_FOUND, and
// a Job past its deadline is DEADLINE_EXCEEDED. A scan that can't go on for what it was given, an image with no
// platform that matches, one that is too large, or one that no pod or platform names, is a FAILED_PRECONDITION, and a
// scanner's own failure is INTERNAL.
func TestAFailedScanIsAStatus(t *testing.T) {
	for reason, want := range map[string]codes.Code{
		"PullFailed":         codes.Unavailable,
		unauthorized:         codes.PermissionDenied,
		"NotFound":           codes.NotFound,
		"TimedOut":           codes.DeadlineExceeded,
		"NoMatchingPlatform": codes.FailedPrecondition,
		tooLargeReason:       codes.FailedPrecondition,
		"CatalogFailed":      codes.Internal,
		internalReason:       codes.Internal,
	} {
		t.Run(reason, func(t *testing.T) {
			f := newFixture(t, newRunner(failedFor(reason)))

			records, err := f.scanner.Invoke(t.Context(), request(""))

			require.Empty(t, records)
			require.Equal(t, want, status.Code(err))
			require.NotEmpty(t, status.Convert(err).Message())
		})
	}
	t.Run("no pod or platform", func(t *testing.T) {
		f := newFixture(t, newRunner(scanned))
		req := request("")
		req.Inputs = withPresence([]string{repository})

		records, err := f.scanner.Invoke(t.Context(), req)

		require.Empty(t, records)
		require.Equal(t, codes.FailedPrecondition, status.Code(err))
		require.Empty(t, f.runner.ran())
	})
}

// requireFailure requires that err is a status of the code, with the message.
func requireFailure(t *testing.T, err error, code codes.Code, message string) {
	t.Helper()
	require.Equal(t, code, status.Code(err), "%v", err)
	require.Equal(t, message, status.Convert(err).Message())
}

// The evidence of the analysis' fixtures fits a record of vexplain's evidence store: the SBOM, which carries Syft's
// JSON as its document, and the image contents. Each root's manifest is scanned for both platforms, so each event is
// measured as the scanner sends it.
func TestTheEvidenceOfTheFixturesFitsTheStore(t *testing.T) {
	for _, root := range []string{"apk", "dpkg", "rpm"} {
		t.Run(root, func(t *testing.T) {
			syftJSON, err := os.ReadFile(filepath.Join("..", "analyze", "testdata", "syft-"+root+".json"))
			require.NoError(t, err)
			found, err := analyze.Analyze(t.TempDir(), syftJSON, analyze.ImageConfig{})
			require.NoError(t, err)
			f := newFixture(t, newRunner(func(s jobs.Spec) (jobs.Result, error) {
				r := result.Result{Image: argsOf(s, "--image")[0]}
				for platform, digest := range map[string]string{linuxAMD64: amd64Manifest, linuxARM64v8: arm64Manifest} {
					m := found
					m.Platform, m.Digest = platform, digest
					r.Manifests = append(r.Manifests, m)
				}
				line, err := result.Encode(r)
				return jobs.Result{Line: line}, err
			}))

			records, err := f.scanner.Invoke(t.Context(), request(""))

			require.NoError(t, err)
			require.Len(t, records, 2)
			for _, r := range records {
				size := compressedSize(t, r.Data)
				t.Logf("%s: %s is %d bytes, %d compressed, of %d", root, r.Type, len(r.Data), size, defaultStoreCap)
				require.LessOrEqual(t, size, defaultStoreCap)
			}
			var sbom evidence.SBOM
			require.NoError(t, json.Unmarshal(records[0].Data, &sbom))
			require.NotNil(t, sbom.Platforms[0].Document, "the SBOM carries Syft's JSON")
		})
	}
}

// The evidence store's cap is its operator's setting, so the scanner holds back nothing for being large: a record
// that compresses to more than the store's default cap is answered, and the store decides. The SDK refuses a record
// that vexplain can't take at all.
func TestScanEmitsEvidenceThatCompressesAboveTheStoresDefaultCap(t *testing.T) {
	// Random bytes don't compress, so 1 MiB of them is more than the default cap of the evidence store, compressed.
	random := make([]byte, 1<<20)
	_, err := rand.Read(random)
	require.NoError(t, err)
	noise := base64.StdEncoding.EncodeToString(random)
	for name, tc := range map[string]struct {
		eventType string
		enlarge   func(s *result.Scanned)
	}{
		"the SBOM": {evidence.TypeSBOM, func(s *result.Scanned) {
			s.SBOM.Packages = append(s.SBOM.Packages, result.PlatformPackage{ID: "pkg-noise", Name: noise, Type: debType})
		}},
		"the image contents": {result.EvidenceType, func(s *result.Scanned) {
			s.Libraries = append(s.Libraries, result.Library{Path: "/usr/lib/" + noise, Soname: "libnoise.so.1"})
		}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, newRunner(func(s jobs.Spec) (jobs.Result, error) {
				small, large := manifestOf(linuxAMD64, amd64Manifest), manifestOf(linuxARM64v8, arm64Manifest)
				tc.enlarge(&large)
				line, err := result.Encode(result.Result{Image: argsOf(s, "--image")[0], Manifests: []result.Scanned{small, large}})
				return jobs.Result{Line: line}, err
			}))

			records, err := f.scanner.Invoke(t.Context(), request(""))

			require.NoError(t, err)
			require.Len(t, records, 2)
			over := false
			for _, r := range records {
				over = over || (r.Type == tc.eventType && compressedSize(t, r.Data) > defaultStoreCap)
			}
			require.True(t, over, "one record compresses to more than %d bytes", defaultStoreCap)
		})
	}
}

const javaArchiveCataloger = "java-archive-cataloger"

// A cataloger of Syft that failed may have left packages out of a manifest's SBOM. The records keep their coverage,
// and the platform's entry in the SBOM lists the failure with its package types: the completeness guard holds the
// findings of those types.
func TestAFailedCatalogerKeepsTheCoverageOfItsPlatform(t *testing.T) {
	f := newFixture(t, newRunner(func(s jobs.Spec) (jobs.Result, error) {
		failed := manifestOf(linuxAMD64, amd64Manifest)
		failed.SBOM.FailedCatalogers = []string{javaArchiveCataloger}
		failed.SBOM.CatalogerFailures = []evidence.CatalogerFailure{{Cataloger: javaArchiveCataloger,
			PackageTypes: []string{"java-archive"}}}
		line, err := result.Encode(result.Result{Image: argsOf(s, "--image")[0],
			Manifests: []result.Scanned{failed, manifestOf(linuxARM64v8, arm64Manifest)}})
		return jobs.Result{Line: line}, err
	}))

	records, err := f.scanner.Invoke(t.Context(), request(""))

	require.NoError(t, err)
	require.Len(t, records, 2)
	for _, r := range records {
		require.Equal(t, ptr.To(int32(75)), r.CoveragePercent, r.Type)
	}
	var sbom evidence.SBOM
	require.NoError(t, json.Unmarshal(records[0].Data, &sbom))
	require.Equal(t, []evidence.CatalogerFailure{{Cataloger: javaArchiveCataloger,
		PackageTypes: []string{"java-archive"}}}, sbom.Platforms[0].CatalogerFailures)
	require.Empty(t, sbom.Platforms[1].CatalogerFailures)
}

// A registry that refuses every login, or wants one where there is none, fails the scan with Unauthorized, as the
// scan's error line says. The failure names the registry that the scan pulled from, and the Secret of each login that
// it tried, in that order, and nothing of their content.
func TestScanGivesUnauthorizedWhenTheRegistryRefusesThePull(t *testing.T) {
	for name, tc := range map[string]struct {
		settings, message string
	}{
		"the workload's and the admin's logins": {`{"adminPullSecrets": ["admin-a", "admin-b"]}`,
			"registry artifacts.example: no credentials worked; tried: team-a/regcred, vexplain-system/admin-a, " +
				"vexplain-system/admin-b"},
		"a mirror's": {`{"registryMirrors": [{"host": "artifacts.example", "url": "https://mirror.example"}]}`,
			"registry mirror.example: no credentials worked; tried: team-a/regcred"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, newRunner(failedFor(unauthorized)))

			records, err := f.scanner.Invoke(t.Context(), request(tc.settings))

			require.Empty(t, records)
			requireFailure(t, err, codes.PermissionDenied, tc.message)
		})
	}
}

// What the Job runner can't do, such as create the Job, is an error of the call, which the Job doesn't explain.
func TestScanReturnsAnErrorOfTheJobRunner(t *testing.T) {
	f := newFixture(t, newRunner(func(jobs.Spec) (jobs.Result, error) {
		return jobs.Result{}, errors.New("create the Job: the API server is away")
	}))

	records, err := f.scanner.Invoke(t.Context(), request(""))

	require.Error(t, err)
	require.Empty(t, records)
	_, isStatus := status.FromError(err)
	require.False(t, isStatus, "it reaches vexplain as unknown")
}

// The collector finds its own image, which its scan Jobs run, when a scan needs it: it starts without its permissions,
// which vexplain grants once it has read them. A scan whose image can't be found fails with an error
// that says so, before it reads a pod or a pull secret, and runs no Job. The next scan asks for the image again.
func TestAScanThatCantFindTheCollectorsImageFailsAlone(t *testing.T) {
	refused := errors.New(`pods "vexplain-collector-scanner-5d8f9-x2k4p" is forbidden`)
	asked := 0
	image := func(context.Context) (string, error) {
		asked++
		if asked == 1 {
			return "", refused
		}
		return ownImage, nil
	}
	runner := newRunner(scanned)
	f := newFixtureFinding(t, collectorName, runner, fake.NewClientBuilder().WithObjects(defaultCluster()...).Build(), image)

	records, err := f.scanner.Invoke(t.Context(), request(""))

	require.ErrorIs(t, err, refused)
	require.ErrorContains(t, err, "the image that the scan Jobs run")
	require.Empty(t, records)
	require.Empty(t, runner.ran(), "no Job runs")
	require.Zero(t, f.credentialsBuilt(), "no pull secret is read")

	_, err = f.scanner.Invoke(t.Context(), request(""))

	require.NoError(t, err)
	require.Equal(t, 2, asked)
	require.Len(t, runner.ran(), 1)
	require.Equal(t, ownImage, runner.ran()[0].Image)
}

// The scanner runs no more scan Jobs at once than maxConcurrentScans: a third scan waits while two Jobs run, and runs
// once one of them has finished.
func TestAThirdScanWaitsWhileTwoJobsRun(t *testing.T) {
	runner := newRunner(scanned)
	runner.hold = make(chan struct{})
	f := newFixture(t, runner)
	done := make(chan error, 3)
	for range 3 {
		go func() {
			_, err := f.scanner.Invoke(t.Context(), request(`{"maxConcurrentScans": 2}`))
			done <- err
		}()
	}

	for range 2 {
		select {
		case <-runner.started:
		case <-time.After(wait):
			require.FailNow(t, "two scans start")
		}
	}
	select {
	case <-runner.started:
		require.FailNow(t, "a third scan Job started while two ran")
	case <-time.After(quiet):
	}

	runner.hold <- struct{}{}
	require.NoError(t, <-done)
	select {
	case <-runner.started:
	case <-time.After(wait):
		require.FailNow(t, "the third scan starts once a Job has finished")
	}
	close(runner.hold)
	require.NoError(t, <-done)
	require.NoError(t, <-done)
}

// Without the setting, four scan Jobs run at once: a fifth scan waits while four run.
func TestAFifthScanWaitsWhileFourJobsRunByDefault(t *testing.T) {
	runner := newRunner(scanned)
	runner.hold = make(chan struct{})
	f := newFixture(t, runner)
	done := make(chan error, 5)
	for range 5 {
		go func() {
			_, err := f.scanner.Invoke(t.Context(), request(""))
			done <- err
		}()
	}

	for range 4 {
		select {
		case <-runner.started:
		case <-time.After(wait):
			require.FailNow(t, "four scans start")
		}
	}
	select {
	case <-runner.started:
		require.FailNow(t, "a fifth scan Job started while four ran")
	case <-time.After(quiet):
	}

	close(runner.hold)
	for range 5 {
		require.NoError(t, <-done)
	}
	require.Len(t, runner.ran(), 5)
}

// A scan Job that another process of the collector runs, as one that a restart left, holds a slot too, until it has
// finished.
func TestAScanWaitsForAJobThatAnotherProcessRuns(t *testing.T) {
	runner := newRunner(scanned)
	end := runner.run(map[string]string{ownPodLabel: scanOperation, scannerLabel: collectorName})
	f := newFixture(t, runner)
	done := make(chan error, 1)
	go func() {
		_, err := f.scanner.Invoke(t.Context(), request(`{"maxConcurrentScans": 1}`))
		done <- err
	}()

	select {
	case <-runner.started:
		require.FailNow(t, "a scan Job started while another process's held the only slot")
	case <-time.After(quiet):
	}
	end()

	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(wait):
		require.FailNow(t, "the scan starts once the other Job has finished")
	}
}

// A scan whose call ends while it waits for a slot gives up, and runs no Job.
func TestAScanThatWaitsForASlotEndsWithItsCall(t *testing.T) {
	runner := newRunner(scanned)
	runner.hold = make(chan struct{})
	f := newFixture(t, runner)
	go func() { _, _ = f.scanner.Invoke(t.Context(), request(`{"maxConcurrentScans": 1}`)) }()
	<-runner.started
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		_, err := f.scanner.Invoke(ctx, request(`{"maxConcurrentScans": 1}`))
		done <- err
	}()

	cancel()

	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(wait):
		require.FailNow(t, "the waiting scan ends with its call")
	}
	close(runner.hold)
	require.Len(t, runner.ran(), 1)
}

// The scan Job runs the collector's own image with the scan subcommand and the scan's flags, in the collector's
// namespace, with the credentials of the pod, the settings, and the label of vexplain's own
// pods, so that no presence collector takes its pod for a workload.
func TestTheScanJobIsWhatTheSettingsSay(t *testing.T) {
	f := newFixture(t, newRunner(scanned))
	settings := `{"scanTimeoutSeconds": 600, "workspaceMebibytes": 2048,
		"registryMirrors": [{"host": "artifacts.example", "url": "https://mirror.example"}],
		"adminPullSecrets": ["admin-b", "admin-a"],
		"scanPod": {"imagePullPolicy": "Always", "nodeSelector": {"kubernetes.io/os": "linux"}}}`

	_, err := f.scanner.Invoke(t.Context(), request(settings))

	require.NoError(t, err)
	specs := f.runner.ran()
	require.Len(t, specs, 1)
	s := specs[0]
	require.Regexp(t, `^scan-aaaaaaaaaaaa-[a-z0-9]{5}$`, s.Name)
	require.Equal(t, ownNamespace, s.Namespace)
	require.Equal(t, ownImage, s.Image)
	require.Equal(t, "scanner", s.Container)
	require.Equal(t, []string{
		"scan",
		"--image", repository + "@" + digest,
		"--platform", linuxAMD64, "--platform", linuxARM64,
		"--work", "/work",
		// Three quarters of the workspace: the rest is Syft's.
		"--max-bytes", "1610612736",
		"--registry-mirror", "artifacts.example=https://mirror.example",
	}, s.Args)
	require.Empty(t, s.Env, "a scan Job gets no variable beyond scanPod.env")
	require.Equal(t, []string{"team-a/app-0 " + mirror}, f.credentials.calls,
		"the logins of the mirror's host, which the scan pulls from: a registry's are never sent to its mirror")
	require.Equal(t, [][]byte{dockerConfig, adminConfig("admin-b"), adminConfig("admin-a")}, s.DockerConfigs,
		"a config for each login: the workload's first, then the admin's in their order")
	require.Equal(t, "2Gi", s.Workspace.String())
	require.Equal(t, 10*time.Minute, s.Deadline)
	require.Equal(t, corev1.PullAlways, s.Template.ImagePullPolicy, "scanPod.imagePullPolicy reaches the Job")
	require.Equal(t, map[string]string{"kubernetes.io/os": "linux"}, s.Template.NodeSelector)
	require.Equal(t, defaultResources(), s.Template.Resources, "the default resources, which the template leaves alone")
	require.Equal(t, map[string]string{
		ownPodLabel: scanOperation, scannerLabel: collectorName, "vexplain.bedag.ch/digest": strings.Repeat("a", 63),
	}, s.Labels)
	require.Equal(t, result.ResultPrefix, s.ResultPrefix)
	require.Equal(t, result.ErrorPrefix, s.ErrorPrefix)
}

// defaultResources are the resources of a scan pod whose settings set none: 2 GiB of memory, requested and as its
// limit.
func defaultResources() *corev1.ResourceRequirements {
	return &corev1.ResourceRequirements{
		Limits:   corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("2Gi")},
		Requests: corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("2Gi")},
	}
}

func TestTheScanJobOfDefaultSettings(t *testing.T) {
	f := newFixture(t, newRunner(scanned))

	_, err := f.scanner.Invoke(t.Context(), request(""))

	require.NoError(t, err)
	s := f.runner.ran()[0]
	require.Equal(t, 30*time.Minute, s.Deadline)
	require.Equal(t, "10Gi", s.Workspace.String())
	require.Equal(t, []string{"8053063680"}, argsOf(s, "--max-bytes"))
	require.Empty(t, argsOf(s, "--registry-mirror"))
	require.Empty(t, s.Template.ImagePullPolicy, "the SDK pulls IfNotPresent when the template says nothing")
	require.Equal(t, defaultResources(), s.Template.Resources)
}

// The settings' resources are added to the default ones: memory keeps its default request and limit of 2 GiB unless
// the settings name memory, and a scan pod always has a memory limit, which is its request when the settings give a
// request alone (each scan Job has its own limits).
func TestTheScanPodKeepsItsDefaultMemoryUnlessTheSettingsNameMemory(t *testing.T) {
	quantity := resource.MustParse
	for name, tc := range map[string]struct {
		settings string
		want     corev1.ResourceRequirements
	}{
		"a CPU request": {
			settings: `{"requests": {"cpu": "500m"}}`,
			want: corev1.ResourceRequirements{
				Requests: corev1.ResourceList{corev1.ResourceCPU: quantity("500m"), corev1.ResourceMemory: quantity("2Gi")},
				Limits:   corev1.ResourceList{corev1.ResourceMemory: quantity("2Gi")},
			},
		},
		"a CPU limit": {
			settings: `{"limits": {"cpu": "2"}}`,
			want: corev1.ResourceRequirements{
				Requests: corev1.ResourceList{corev1.ResourceMemory: quantity("2Gi")},
				Limits:   corev1.ResourceList{corev1.ResourceCPU: quantity("2"), corev1.ResourceMemory: quantity("2Gi")},
			},
		},
		"a memory limit, which is also what Kubernetes requests": {
			settings: `{"limits": {"memory": "6Gi"}}`,
			want:     corev1.ResourceRequirements{Limits: corev1.ResourceList{corev1.ResourceMemory: quantity("6Gi")}},
		},
		"a memory request, which is also the limit": {
			settings: `{"requests": {"memory": "4Gi"}}`,
			want: corev1.ResourceRequirements{
				Requests: corev1.ResourceList{corev1.ResourceMemory: quantity("4Gi")},
				Limits:   corev1.ResourceList{corev1.ResourceMemory: quantity("4Gi")},
			},
		},
		"memory of both": {
			settings: `{"requests": {"memory": "3Gi"}, "limits": {"memory": "5Gi"}}`,
			want: corev1.ResourceRequirements{
				Requests: corev1.ResourceList{corev1.ResourceMemory: quantity("3Gi")},
				Limits:   corev1.ResourceList{corev1.ResourceMemory: quantity("5Gi")},
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, newRunner(scanned))

			_, err := f.scanner.Invoke(t.Context(), request(`{"scanPod": {"resources": `+tc.settings+`}}`))

			require.NoError(t, err)
			got := f.runner.ran()[0].Template.Resources
			require.NotNil(t, got)
			require.Equal(t, tc.want.Requests, nonEmpty(got.Requests), "requests")
			require.Equal(t, tc.want.Limits, got.Limits, "limits")
		})
	}
}

// nonEmpty returns list, or nil for an empty one, as a test writes no requests.
func nonEmpty(list corev1.ResourceList) corev1.ResourceList {
	if len(list) == 0 {
		return nil
	}
	return list
}

// The scan takes the credentials of a pod that pulled the digest from a repository of the presence, from that
// repository, since the pod's pull secrets are for that registry. The pods are taken in the order of their namespaces
// and names.
func TestTheScanTakesTheCredentialsOfAPodThatPulledFromARepositoryOfThePresence(t *testing.T) {
	f := newFixture(t, newRunner(scanned),
		runningPod(appPod0, amd64Node, mirror, digest),
		runningPod(appPod1, amd64Node, repository, digest),
	)
	req := request("")
	req.Inputs = withPresence([]string{repository, "other.example/team-a/app"}, podOn{appPod1, linuxAMD64},
		podOn{appPod0, linuxAMD64})

	_, err := f.scanner.Invoke(t.Context(), req)

	require.NoError(t, err)
	require.Equal(t, []string{"team-a/app-1 " + repository}, f.credentials.calls)
	require.Equal(t, []string{repository + "@" + digest}, argsOf(f.runner.ran()[0], "--image"))
}

// Without a pod that pulled from a repository of the presence, the first pod pulls from the first repository.
func TestTheScanFallsBackToTheFirstPodAndRepository(t *testing.T) {
	f := newFixture(t, newRunner(scanned),
		runningPod(appPod1, amd64Node, mirror, digest),
		runningPod(appPod0, amd64Node, mirror, digest),
	)
	req := request("")
	req.Inputs = withPresence([]string{repository}, podOn{appPod1, linuxAMD64}, podOn{appPod0, linuxAMD64})

	_, err := f.scanner.Invoke(t.Context(), req)

	require.NoError(t, err)
	require.Equal(t, []string{"team-a/app-0 " + repository}, f.credentials.calls)
}

// Only a pod whose status says that it runs the digest gives credentials: a pod that the presence names may have gone,
// or run another digest since. The platforms are the presence's, which the scan doesn't check against the pods.
func TestTheScanTakesTheCredentialsOnlyOfPodsThatRunTheDigest(t *testing.T) {
	f := newFixture(t, newRunner(scanned),
		runningPod(appPod0, arm64Node, repository, "sha256:"+strings.Repeat("b", 64)),
		runningPod(appPod1, amd64Node, repository, ""),
		runningPod("app-2", amd64Node, repository, digest),
	)
	req := request("")
	req.Inputs = withPresence([]string{repository}, podOn{appPod0, linuxARM64}, podOn{appPod1, linuxAMD64},
		podOn{"app-2", linuxAMD64}, podOn{"gone", linuxAMD64})

	_, err := f.scanner.Invoke(t.Context(), req)

	require.NoError(t, err)
	require.Equal(t, []string{"team-a/app-2 " + repository}, f.credentials.calls)
	require.Equal(t, []string{linuxAMD64, linuxARM64}, argsOf(f.runner.ran()[0], "--platform"))
}

// An image that can't be scanned fails at once, while every slot is taken: the checks that read nothing of the cluster
// come before the wait for a slot.
func TestAnImageThatCantBeScannedFailsWhileEverySlotIsTaken(t *testing.T) {
	runner := newRunner(scanned)
	end := runner.run(map[string]string{ownPodLabel: scanOperation, scannerLabel: collectorName})
	defer end()
	f := newFixture(t, runner)
	req := request(`{"maxConcurrentScans": 1}`)
	req.Inputs = withPresence([]string{repository})
	ctx, cancel := context.WithTimeout(t.Context(), wait)
	defer cancel()

	_, err := f.scanner.Invoke(ctx, req)

	require.Equal(t, codes.FailedPrecondition, status.Code(err), "it doesn't wait for a slot")
	require.Empty(t, runner.ran())
}

// A presence that names no platform, or no repository, or whose digest no registry serves, has nothing to scan: the
// scan fails with a failed precondition, before it reads a pull secret or runs a Job.
func TestTheScanFailsWhenItsPresenceNamesNothingToScan(t *testing.T) {
	f := newFixture(t, newRunner(scanned))
	for name, inputs := range map[string][]collector.Input{
		"no input":                 nil,
		"no pod":                   withPresence([]string{repository}),
		"a pod without a platform": withPresence([]string{repository}, podOn{appPod0, ""}),
		"no repository":            withPresence(nil, podAMD64),
		"an image ID, which no registry serves": {presenceFrom(clusterName, evidence.DigestKindImageID, []string{repository},
			podAMD64)},
	} {
		t.Run(name, func(t *testing.T) {
			req := request("")
			req.Inputs = inputs

			records, err := f.scanner.Invoke(t.Context(), req)

			require.Empty(t, records)
			require.Equal(t, codes.FailedPrecondition, status.Code(err))
			require.Empty(t, f.runner.ran())
			require.Zero(t, f.credentialsBuilt())
		})
	}
}

// A scan of platforms that no pod of its own cluster runs needs no pod: the hub scans an image that runs in other
// clusters only, with the admin's logins alone.
func TestTheScanOfAnImageThatRunsInOtherClustersTakesTheAdminsLogins(t *testing.T) {
	f := newFixture(t, newRunner(scanned))
	req := request(`{"adminPullSecrets": ["admin-a"]}`)
	req.Inputs = []collector.Input{presenceFrom("cluster-b", evidence.DigestKindRepoDigest, []string{repository},
		podOn{remotePod, linuxARM64}, podOn{"remote-1", linuxAMD64})}

	_, err := f.scanner.Invoke(t.Context(), req)

	require.NoError(t, err)
	require.Equal(t, []string{"no pod " + repository}, f.credentials.calls)
	spec := f.runner.ran()[0]
	require.Equal(t, []string{linuxAMD64, linuxARM64}, argsOf(spec, "--platform"))
	require.Equal(t, [][]byte{adminConfig("admin-a")}, spec.DockerConfigs)
}

// remoteOnly returns the inputs of a scan whose image runs in another cluster alone, on amd64, so that the scanner has
// no pod of its own to take pull secrets from.
func remoteOnly(repositories []string) []collector.Input {
	return []collector.Input{presenceFrom("cluster-b", evidence.DigestKindRepoDigest, repositories,
		podOn{remotePod, linuxAMD64})}
}

// failedFrom answers a scan from each repository of failing with a failure for its reason, and every other as scanned
// does.
func failedFrom(failing map[string]string) func(jobs.Spec) (jobs.Result, error) {
	return func(s jobs.Spec) (jobs.Result, error) {
		repository, _, _ := strings.Cut(argsOf(s, "--image")[0], "@")
		if reason := failing[repository]; reason != "" {
			return jobs.Result{FailureReason: reason}, nil
		}
		return scanned(s)
	}
}

// pulledFrom returns the repositories that the scans of the runner pulled from, in their order.
func pulledFrom(r *fakeRunner) []string {
	ran := r.ran()
	repositories := make([]string, 0, len(ran))
	for _, spec := range ran {
		repository, _, _ := strings.Cut(argsOf(spec, "--image")[0], "@")
		repositories = append(repositories, repository)
	}
	return repositories
}

// The repositories of the scans without a pod: one that sorts first, of a registry that the admin's logins don't cover,
// and three of registries that they do.
const (
	uncoveredRepository = "a.example/team-a/app"
	secondRepository    = "b.example/team-a/app"
	thirdRepository     = "c.example/team-a/app"
)

// Without a pod, a scan tries the request's repositories in turn until one pulls: first those of a
// registry that the admin's logins cover, then the others, each in sorted order. Clusters that pull one digest through
// different registries are normal in a fleet, and a registry without a login mustn't fail an image that another serves.
// Each registry that the scan tries is logged.
func TestAScanWithoutAPodTriesTheRepositoriesThatALoginCoversFirst(t *testing.T) {
	capture, ctx := captureLogs(t)
	f := newFixture(t, newRunner(failedFrom(map[string]string{repository: unauthorized})))
	f.credentials.uncovered = []string{"a.example"}
	req := request(`{"adminPullSecrets": ["admin-a"]}`)
	req.Inputs = remoteOnly([]string{secondRepository, uncoveredRepository, repository})

	records, err := f.scanner.Invoke(ctx, req)

	require.NoError(t, err)
	require.NotEmpty(t, records)
	require.Equal(t, []string{repository, secondRepository}, pulledFrom(f.runner),
		"the covered registries first, in sorted order, until one pulls")
	require.Equal(t, [][]byte{adminConfig("admin-a")}, f.runner.ran()[1].DockerConfigs)
	for _, line := range []string{"registry=artifacts.example outcome=Unauthorized", "registry=b.example outcome=Pulled"} {
		require.Contains(t, capture.String(), line)
	}
}

// A scan without a pod tries at most 4 of the request's repositories, also when every one fails to pull. Its failure is
// then the first one's, whose registry an Unauthorized names, as a scan of one repository says it. A repository of a
// registry that the settings mirror is tried by its mirror's login, and pulled from the mirror.
func TestAScanWithoutAPodTriesFourRepositoriesAndFailsAsTheFirst(t *testing.T) {
	pullFailed := string(result.ErrorReasonPullFailed)
	f := newFixture(t, newRunner(failedFrom(map[string]string{repository: unauthorized,
		secondRepository: string(result.ErrorReasonNotFound), thirdRepository: pullFailed, uncoveredRepository: pullFailed,
		"d.example/team-a/app": pullFailed})))
	f.credentials.uncovered = []string{"a.example", "c.example", "d.example", "artifacts.example"}
	req := request(`{"adminPullSecrets": ["admin-a"], "registryMirrors": [{"host": "artifacts.example", ` +
		`"url": "https://mirror.example"}]}`)
	req.Inputs = remoteOnly([]string{"d.example/team-a/app", thirdRepository, secondRepository,
		uncoveredRepository, repository})

	records, err := f.scanner.Invoke(t.Context(), req)

	require.Empty(t, records)
	require.Equal(t, []string{repository, secondRepository, uncoveredRepository, thirdRepository}, pulledFrom(f.runner),
		"the mirror's login covers artifacts.example")
	require.Contains(t, argsOf(f.runner.ran()[0], "--registry-mirror"), "artifacts.example=https://mirror.example")
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	require.True(t, strings.HasPrefix(status.Convert(err).Message(), "registry mirror.example: no credentials worked"), err)
}

// A failure that isn't of the pull is of the image itself, which its digest binds: a scan without a pod tries no other
// repository then.
func TestAScanWithoutAPodStopsAtAFailureOfTheImage(t *testing.T) {
	f := newFixture(t, newRunner(failedFrom(map[string]string{repository: tooLargeReason})))
	req := request(`{"adminPullSecrets": ["admin-a"]}`)
	req.Inputs = remoteOnly([]string{repository, secondRepository})

	_, err := f.scanner.Invoke(t.Context(), req)

	require.Equal(t, codes.FailedPrecondition, status.Code(err), "TooLarge")
	require.Equal(t, []string{repository}, pulledFrom(f.runner))
}

// A scan names at most 16 platforms, those of the pods of every cluster together: more fails before the Job.
func TestTheScanFailsWhenThePlatformsAreMoreThanSixteen(t *testing.T) {
	f := newFixture(t, newRunner(scanned))
	pods := make([]podOn, 0, 17)
	for i := range 17 {
		pods = append(pods, podOn{fmt.Sprintf("app-%d", i), fmt.Sprintf("linux/arch%d", i)})
	}
	req := request("")
	req.Inputs = withPresence([]string{repository}, pods...)

	records, err := f.scanner.Invoke(t.Context(), req)

	require.Empty(t, records)
	require.Equal(t, codes.Internal, status.Code(err))
	require.Empty(t, f.runner.ran())
}

// An image that presence keeps by the hash of its reference has no digest to pull by: the scan takes no pod for it,
// whichever pod the presence names, and fails where it would scan.
func TestTheScanNeverScansAnImageThatHasNoDigest(t *testing.T) {
	f := newFixture(t, newRunner(scanned), runningPod(appPod0, amd64Node, repository, ""))
	req := request("")
	reference := workloads.ReferenceDigest(repository + ":1.0")
	req.Subject = imageRef(reference)
	req.Inputs = []collector.Input{presenceFrom(clusterName, evidence.DigestKindReference, []string{repository + ":1.0"},
		podAMD64)}
	req.Inputs[0].Subject = req.Subject

	records, err := f.scanner.Invoke(t.Context(), req)

	require.Empty(t, records)
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	require.Empty(t, f.runner.ran())
	require.Zero(t, f.credentialsBuilt())
}

// The label that marks vexplain's own pods comes from the context, which names it.
func TestTheScanJobCarriesTheOwnPodLabelOfTheContext(t *testing.T) {
	f := newFixture(t, newRunner(scanned))
	req := request("")
	req.Context.OwnPodLabel = "example.com/own"

	_, err := f.scanner.Invoke(t.Context(), req)

	require.NoError(t, err)
	require.Equal(t, scanOperation, f.runner.ran()[0].Labels["example.com/own"], "the task, which is a scan")
}

// The scanner scans images, and nothing else.
func TestTheScanRefusesASubjectThatIsNoImage(t *testing.T) {
	f := newFixture(t, newRunner(scanned))
	req := request("")
	req.Subject = collector.Ref{Group: "vexplain.bedag.ch", Kind: "Manifest", Name: amd64Manifest}

	_, err := f.scanner.Invoke(t.Context(), req)

	require.Equal(t, codes.InvalidArgument, status.Code(err))
}

// A scan reads the pods and their pull secrets once it has its slot, and not before: a scan that waits
// for hours holds no pull credentials meanwhile, and doesn't scan with pods that are gone by then, or with
// credentials that expired.
func TestAWaitingScanReadsNothingUntilItHasASlot(t *testing.T) {
	runner := newRunner(scanned)
	runner.hold = make(chan struct{})
	f := newFixture(t, runner)
	first := make(chan error, 1)
	go func() {
		_, err := f.scanner.Invoke(t.Context(), request(`{"maxConcurrentScans": 1}`))
		first <- err
	}()
	<-runner.started
	second := make(chan error, 1)
	go func() {
		_, err := f.scanner.Invoke(t.Context(), request(`{"maxConcurrentScans": 1}`))
		second <- err
	}()

	require.Never(t, func() bool { return f.credentialsBuilt() > 1 }, quiet, 10*time.Millisecond,
		"the waiting scan builds no credentials")
	for _, pod := range []string{appPod0, appPod1} {
		require.NoError(t, f.client.Delete(t.Context(), &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
			Namespace: teamNamespace, Name: pod,
		}}))
	}
	close(runner.hold)
	require.NoError(t, <-first)

	select {
	case err := <-second:
		require.NoError(t, err)
	case <-time.After(wait):
		require.FailNow(t, "the waiting scan ends once it has its slot")
	}
	require.Equal(t, []string{"team-a/app-0 " + repository, "no pod " + repository}, f.credentials.calls,
		"the pods are gone by the time that the scan has its slot, so it takes the admin's logins alone")
	require.Len(t, runner.ran(), 2)
}

// The slots of a scanner count its own scan Jobs: not the tasks of another collector that also scan, and not those of
// a second scanner Collector in the namespace.
func TestTheSlotsCountTheScanJobsOfThisCollector(t *testing.T) {
	runner := newRunner(scanned)
	end := runner.run(map[string]string{ownPodLabel: scanOperation, scannerLabel: "scanner-b"})
	defer end()
	f := newFixture(t, runner)
	ctx, cancel := context.WithTimeout(t.Context(), wait)
	defer cancel()

	_, err := f.scanner.Invoke(ctx, request(`{"maxConcurrentScans": 1}`))

	require.NoError(t, err, "the scan doesn't wait for the other scanner's Job, which holds no slot of this one")
	runner.mu.Lock()
	defer runner.mu.Unlock()
	require.NotEmpty(t, runner.selectors)
	for _, selector := range runner.selectors {
		require.Equal(t, map[string]string{ownPodLabel: scanOperation, scannerLabel: collectorName}, selector)
	}
}

// ---- the settings, through the SDK's server ----

// serve serves the scanner on a listener that only the test reaches, until the test ends, and returns a connection to
// it.
func serve(t *testing.T, s *scan.Scanner) *grpc.ClientConn {
	t.Helper()
	listener := bufconn.Listen(1 << 20)
	health, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- collector.Serve(ctx, s, collector.Options{Insecure: true, GRPCListener: listener, HealthListener: health})
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			assert.NoError(t, err)
		case <-time.After(wait):
			assert.Fail(t, "the scanner didn't stop")
		}
	})
	conn, err := grpc.NewClient("passthrough:///bufconn",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return listener.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// validate asks the served scanner what is wrong with the settings.
func validate(t *testing.T, conn *grpc.ClientConn, settings string) []string {
	t.Helper()
	resp, err := collectorv1alpha2.NewIdentityClient(conn).ValidateSettings(t.Context(),
		&collectorv1alpha2.ValidateSettingsRequest{Settings: []byte(settings)})
	require.NoError(t, err)
	return resp.GetProblems()
}

// maxConcurrentScans goes up to 16, as many requests as vexplain's executor runs at once for one collector: more scan
// Jobs at once would never run.
func TestSettingsOutsideTheirRangesAreRefused(t *testing.T) {
	conn := serve(t, newFixture(t, newRunner(scanned)).scanner)
	for _, settings := range []string{
		`{"maxConcurrentScans": 0}`,
		`{"maxConcurrentScans": 17}`,
		`{"maxConcurrentScans": 1.5}`,
		`{"scanTimeoutSeconds": 59}`,
		`{"scanTimeoutSeconds": 21601}`,
		`{"workspaceMebibytes": 1023}`,
		`{"workspaceMebibytes": 1048577}`,
		`{"memoryLimitMebibytes": 2048}`,
		`{"scanPod": {"imagePullPolicy": "Sometimes"}}`,
		`{"scanPod": {"securityContext": {"privileged": true}}}`,
		`{"scanPod": {"resources": {"limits": {"memory": "lots"}}}}`,
		`{"scanPod": {"annotations": {"container.apparmor.security.beta.kubernetes.io/scanner": "unconfined"}}}`,
		`{"scanPod": {"annotations": {"seccomp.security.alpha.kubernetes.io/pod": "unconfined"}}}`,
		`{"scanPod": {"labels": {"team a": "x"}}}`,
		`{"scanPod": {"labels": {"team": "team a"}}}`,
		`{"scanPod": {"annotations": {"Team A": "x"}}}`,
		`{"scanPod": {"resources": {"limits": {"gpu": 1}}}}`,
		`{"scanPod": {"resources": {"requests": {"cpu": "2"}, "limits": {"cpu": "1"}}}}`,
		`{"scanPod": {"resources": {"requests": {"memory": "4Gi"}, "limits": {"memory": "2Gi"}}}}`,
		`{"registryMirrors": [{"host": "artifacts.example"}]}`,
		`{"registryMirrors": [{"host": "artifacts.example", "url": "ftp://mirror.example"}]}`,
		`{"registryMirrors": [{"host": "artifacts.example", "url": "https://mirror.example/path"}]}`,
		`{"registryMirrors": [{"host": "artifacts.example", "url": "https://user@mirror.example"}]}`,
		`{"registryMirrors": [{"host": "Artifacts Example", "url": "https://mirror.example"}]}`,
		`{"registryMirrors": [{"host": "artifacts.example", "url": "https://a.example"},` +
			` {"host": "artifacts.example", "url": "https://b.example"}]}`,
		`{"adminPullSecrets": "admin-pull"}`,
		`{"adminPullSecrets": [""]}`,
		`{"adminPullSecrets": ["Admin Pull"]}`,
		`{"adminPullSecrets": ["admin-pull/other"]}`,
		`{"adminPullSecrets": ["` + strings.Repeat("a", 254) + `"]}`,
		`{"adminPullSecrets": ["admin-pull", "admin-pull"]}`,
		`{"adminPullSecrets": ` + secretNames(17) + `}`,
	} {
		require.NotEmpty(t, validate(t, conn, settings), settings)
	}
}

// secretNames returns the JSON of a list of n names of Secrets.
func secretNames(n int) string {
	names := make([]string, 0, n)
	for i := range n {
		names = append(names, fmt.Sprintf("admin-pull-%d", i))
	}
	raw, err := json.Marshal(names)
	if err != nil {
		panic(err)
	}
	return string(raw)
}

// A memory limit of 0 means no memory limit, and a memory request alone is the limit too, so either would let a scan
// pod run without one (each scan Job has its own limits). The settings are refused, and say why, and a
// scan that carries them runs no Job. A scan pod reserves the memory that it needs, so a request of 0 is refused even
// below a limit.
func TestAScanPodWithoutAMemoryLimitIsRefused(t *testing.T) {
	f := newFixture(t, newRunner(scanned))
	conn := serve(t, f.scanner)
	for name, resources := range map[string]string{
		"a limit of 0":                 `{"limits": {"memory": "0"}}`,
		"a limit of 0, as a number":    `{"limits": {"memory": 0}}`,
		"a request of 0":               `{"requests": {"memory": "0"}}`,
		"both of 0":                    `{"requests": {"memory": "0Gi"}, "limits": {"memory": "0"}}`,
		"a request of 0 below a limit": `{"requests": {"memory": "0"}, "limits": {"memory": "2Gi"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			settings := `{"scanPod": {"resources": ` + resources + `}}`

			problems := validate(t, conn, settings)

			require.NotEmpty(t, problems)
			require.Contains(t, strings.Join(problems, "\n"), "must be more than 0")
			require.Contains(t, strings.Join(problems, "\n"), "no memory limit", "the problem says why")
			_, err := f.scanner.Invoke(t.Context(), request(settings))
			require.Equal(t, codes.InvalidArgument, status.Code(err))
			require.Empty(t, f.runner.ran(), "no scan Job runs without a memory limit")
		})
	}
}

func TestSettingsAtTheEndsOfTheirRangesAreAccepted(t *testing.T) {
	conn := serve(t, newFixture(t, newRunner(scanned)).scanner)
	for _, settings := range []string{
		``,
		`{}`,
		`{"maxConcurrentScans": 1, "scanTimeoutSeconds": 60, "workspaceMebibytes": 1024}`,
		`{"maxConcurrentScans": 16, "scanTimeoutSeconds": 3300, "workspaceMebibytes": 1048576}`,
		`{"registryMirrors": [{"host": "localhost:5001", "url": "http://registry.example:5000"},` +
			` {"host": "docker.io", "url": "https://mirror.example"}]}`,
		`{"adminPullSecrets": []}`,
		`{"adminPullSecrets": ` + secretNames(16) + `}`,
		`{"adminPullSecrets": ["admin-pull.registry-a", "` + strings.Repeat("a", 253) + `"]}`,
		`{"scanPod": {"imagePullPolicy": "Never", "resources": {"requests": {"memory": "1Gi", "cpu": 1}},` +
			` "tolerations": [{"key": "dedicated", "operator": "Equal", "value": "scans", "effect": "NoSchedule"}],` +
			` "priorityClassName": "batch-low", "runtimeClassName": "gvisor", "labels": {"team": "team-a"}}}`,
	} {
		require.Empty(t, validate(t, conn, settings), settings)
	}
}

// maxConcurrentScans of 0 would let no scan run: the settings are refused, and so is an Invoke that carries them.
func TestAScanWithMaxConcurrentScansOfZeroIsRefused(t *testing.T) {
	f := newFixture(t, newRunner(scanned))
	conn := serve(t, f.scanner)

	stream, err := collectorv1alpha2.NewEvidenceClient(conn).Invoke(t.Context(), &collectorv1alpha2.InvokeRequest{
		Operation: scanOperation,
		Subject:   &collectorv1alpha2.ObjectReference{Group: evidence.KindImage.Group, Kind: evidence.KindImage.Kind, Name: digest},
		Settings:  []byte(`{"maxConcurrentScans": 0}`),
	})
	require.NoError(t, err)
	_, err = stream.Recv()

	require.Equal(t, codes.InvalidArgument, status.Code(err))
	require.Empty(t, f.runner.ran())
}

// The sample of the scanner's Collector, which the documentation shows, holds settings that the scanner accepts.
func TestTheSettingsOfTheSampleCollectorAreValid(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "config", "samples", "config_v1alpha1_collector_scanner.yaml"))
	require.NoError(t, err)
	var sample struct {
		Spec struct {
			Settings json.RawMessage `json:"settings"`
		} `json:"spec"`
	}
	require.NoError(t, yaml.Unmarshal(raw, &sample))
	require.NotEmpty(t, sample.Spec.Settings)
	conn := serve(t, newFixture(t, newRunner(scanned)).scanner)

	require.Empty(t, validate(t, conn, string(sample.Spec.Settings)))
}

// ---- the contract ----

// TestTheScannerConforms runs the conformance suite of the SDK against the scanner, with a scan that a fake Job runner
// answers.
func TestTheScannerConforms(t *testing.T) {
	f := newFixture(t, newRunner(scanned))
	conn := serve(t, f.scanner)
	conformance.Run(t, conformance.Target{
		Dial: func(context.Context) (*grpc.ClientConn, error) { return conn, nil },
		Settings: json.RawMessage(`{"maxConcurrentScans": 3,
			"registryMirrors": [{"host": "artifacts.example", "url": "https://mirror.example"}],
			"adminPullSecrets": ["admin-pull"],
			"scanPod": {"imagePullPolicy": "Always"}}`),
		InvalidSettings: json.RawMessage(`{"maxConcurrentScans": 0}`),
		Context:         collector.Context{Cluster: clusterName, OperatorNamespace: ownNamespace, OwnPodLabel: ownPodLabel},
		Invocations: []conformance.Invocation{{
			Operation: scanOperation, Subject: imageRef(digest), Inputs: withPresence([]string{repository}, podAMD64, podARM64),
		}},
	})
}

// The capabilities say what the collector and vexplain's install agree on: the hub role, the operation scan, about an
// image, which reads presence and ignores its changes, and produces the sbom type and the scanner's own type, both
// about an image, and the permissions that the install binds, with no node among them.
func TestTheCapabilitiesOfTheScanner(t *testing.T) {
	s := newFixture(t, newRunner(scanned)).scanner

	require.Equal(t, collector.Info{Name: collectorName, Version: version}, s.Info())
	caps := s.Capabilities()
	require.Equal(t, []collector.Role{collector.RoleHub}, caps.Roles)
	require.False(t, caps.Watches)
	require.Empty(t, caps.Kinds, "the workloads collector introduces the image")
	sbomSchema, ok := evidence.Schema(evidence.TypeSBOM)
	require.True(t, ok)
	images := []schema.GroupKind{evidence.KindImage}
	require.Equal(t, []collector.EvidenceType{
		{Type: evidence.TypeSBOM, Subjects: images, Schema: sbomSchema},
		{Type: result.EvidenceType, Subjects: images, Schema: result.Schema()},
	}, caps.Produces, "the core's SBOM, which the vulnerabilities collector consumes, and the scanner's own type, "+
		"each current until it is replaced")
	require.Equal(t, []collector.Operation{{
		Name: scanOperation, Description: caps.Operations[0].Description, Subject: evidence.KindImage,
		Produces: []string{evidence.TypeSBOM, result.EvidenceType},
		Consumes: []collector.Consumed{{Type: evidence.TypePresence, OnChange: collector.OnChangeIgnore}},
		When:     collector.WhenEverySubject, Timeout: collector.MaxTimeout,
	}}, caps.Operations)
	const get, secrets = "get", "secrets"
	require.ElementsMatch(t, []collector.Permission{
		{APIGroups: []string{""}, Resources: []string{"pods", secrets, "serviceaccounts"}, Verbs: []string{get}},
		{APIGroups: []string{"batch"}, Resources: []string{"jobs"}, Verbs: []string{"create", get, "list", "watch", "delete"},
			Namespaced: true},
		{APIGroups: []string{""}, Resources: []string{secrets}, Verbs: []string{"create", get, "delete"}, Namespaced: true},
		{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{get, "list"}, Namespaced: true},
		{APIGroups: []string{""}, Resources: []string{"pods/log"}, Verbs: []string{get}, Namespaced: true},
	}, caps.Permissions)
}

// ---- environment variables of the scan pods ----

// scanPodEnv is the scanPod setting that gives a scan pod a proxy: one variable with a value, one from a key of a
// Secret in the pod's namespace, which is vexplain's.
const scanPodEnv = `{"scanPod": {"env": [
	{"name": "HTTP_PROXY", "value": "http://proxy.example:3128"},
	{"name": "NO_PROXY", "valueFrom": {"secretKeyRef": {"name": "proxy-settings", "key": "no-proxy"}}}]}}`

// scanPodEnvVars are the variables that scanPodEnv sets.
func scanPodEnvVars() []corev1.EnvVar {
	return []corev1.EnvVar{
		{Name: "HTTP_PROXY", Value: "http://proxy.example:3128"},
		{Name: "NO_PROXY", ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{
			LocalObjectReference: corev1.LocalObjectReference{Name: "proxy-settings"}, Key: "no-proxy",
		}}},
	}
}

// The Job that a scan makes has the environment of scanPod after the collector's own variables, and keeps the
// isolation of a scan Job: no API token, no service links, a user without privilege, a read-only root filesystem.
func TestTheScanJobsContainerGetsTheEnvironmentOfScanPodAndStaysIsolated(t *testing.T) {
	f := newFixture(t, newRunner(scanned))
	_, err := f.scanner.Invoke(t.Context(), request(scanPodEnv))
	require.NoError(t, err)
	spec := f.runner.ran()[0]
	require.Equal(t, scanPodEnvVars(), spec.Template.Env)

	// The real runner builds the Job from the Spec. Its context ends as the Job is created, which is all that this
	// test needs of it.
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var created *batchv1.Job
	c := interceptor.NewClient(fake.NewClientBuilder().Build(), interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if job, ok := obj.(*batchv1.Job); ok {
				created = job.DeepCopy()
				cancel()
			}
			return c.Create(ctx, obj, opts...)
		},
	})
	_, _ = jobs.NewRunner(c, nil, ownNamespace).Run(ctx, spec)

	require.NotNil(t, created)
	pod := created.Spec.Template.Spec
	require.Equal(t, ptr.To(false), pod.AutomountServiceAccountToken)
	require.Equal(t, ptr.To(false), pod.EnableServiceLinks)
	require.Equal(t, ptr.To(true), pod.SecurityContext.RunAsNonRoot)
	require.Len(t, pod.Containers, 1)
	container := pod.Containers[0]
	require.Equal(t, ptr.To(true), container.SecurityContext.ReadOnlyRootFilesystem)
	require.Equal(t, ptr.To(false), container.SecurityContext.AllowPrivilegeEscalation)
	want := append([]corev1.EnvVar{{Name: "DOCKER_CONFIG", Value: "/creds"}}, scanPodEnvVars()...)
	require.Equal(t, want, container.Env)
}

// A variable that the scanner sets on a scan pod itself is a problem of the settings. The proxy variables are not
// among them, in any case, and the answer never depends on the scanner's own environment.
func TestTheSettingsRefuseAScanPodVariableThatTheScannerSetsAndTakeTheProxy(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://proxy.example:3128")
	f := newFixture(t, newRunner(scanned))
	require.Empty(t, f.scanner.ValidateSettings(json.RawMessage(scanPodEnv)))

	for _, name := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy"} {
		require.Empty(t, f.scanner.ValidateSettings(json.RawMessage(
			`{"scanPod": {"env": [{"name": "`+name+`", "value": "x"}]}}`)), name)
	}
	problems := f.scanner.ValidateSettings(json.RawMessage(
		`{"scanPod": {"env": [{"name": "DOCKER_CONFIG", "value": "x"}]}}`))
	require.Len(t, problems, 1)
	require.Contains(t, problems[0], "scanPod.env[0].name")
}

// ---- the metrics ----

// gathered returns what g gathers, by the name and the labels of each series: the value of a counter, and the count
// and the sum of a histogram.
func gathered(t *testing.T, g prometheus.Gatherer) map[string]float64 {
	t.Helper()
	families, err := g.Gather()
	require.NoError(t, err)
	got := map[string]float64{}
	for _, family := range families {
		for _, m := range family.GetMetric() {
			labels := make([]string, 0, len(m.GetLabel()))
			for _, label := range m.GetLabel() {
				labels = append(labels, label.GetName()+"="+label.GetValue())
			}
			series := family.GetName() + "{" + strings.Join(labels, ",") + "}"
			switch family.GetType() {
			case dto.MetricType_COUNTER:
				got[series] = m.GetCounter().GetValue()
			case dto.MetricType_HISTOGRAM:
				got[series+" count"] = float64(m.GetHistogram().GetSampleCount())
				got[series+" sum"] = m.GetHistogram().GetSampleSum()
			default:
				require.Failf(t, "a series of another type", "%s is a %s", series, family.GetType())
			}
		}
	}
	return got
}

// The scanner counts each scan that held a slot, by the cluster that its request names and its result: Succeeded,
// the reason of its failure, or Error for a scan that couldn't run. It observes how long each held its slot: here, the
// five minutes of each scan Job. A request refused before it waits for a slot is no scan.
func TestTheMetricsCountTheScansByResult(t *testing.T) {
	var mu sync.Mutex
	at := ended
	answers := []func(jobs.Spec) (jobs.Result, error){
		scanned, failedFor(unauthorized), failedFor(unauthorized),
		func(jobs.Spec) (jobs.Result, error) {
			return jobs.Result{}, errors.New("create the Job: the API server is away")
		},
		scanned,
	}
	runner := newRunner(func(s jobs.Spec) (jobs.Result, error) {
		mu.Lock()
		at = at.Add(5 * time.Minute)
		answer := answers[0]
		answers = answers[1:]
		mu.Unlock()
		return answer(s)
	})
	metrics := scan.NewMetrics()
	registry := prometheus.NewPedanticRegistry()
	require.NoError(t, registry.Register(metrics))
	scanner := scan.New(scan.Options{
		Name: collectorName, Version: version, Image: func(context.Context) (string, error) { return ownImage, nil },
		Namespace: ownNamespace, Client: fake.NewClientBuilder().WithObjects(defaultCluster()...).Build(),
		Credentials: &fakeCredentials{}, Runner: runner, Metrics: metrics, SlotWait: 20 * time.Millisecond,
		Now: func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return at
		},
	})

	for _, cluster := range []string{clusterName, clusterName, clusterName, clusterName, "cluster-b"} {
		req := request("")
		req.Context.Cluster = cluster
		_, _ = scanner.Invoke(t.Context(), req)
	}
	refused := request("")
	refused.Subject = collector.Ref{Group: "vexplain.bedag.ch", Kind: "Manifest", Name: amd64Manifest}
	_, err := scanner.Invoke(t.Context(), refused)
	require.Equal(t, codes.InvalidArgument, status.Code(err))

	const scans, durations = "vexplain_scanner_scans_total", "vexplain_scanner_scan_duration_seconds"
	require.Equal(t, map[string]float64{
		scans + "{cluster=cluster-a,result=Error}":                  1,
		scans + "{cluster=cluster-a,result=Succeeded}":              1,
		scans + "{cluster=cluster-a,result=Unauthorized}":           2,
		scans + "{cluster=cluster-b,result=Succeeded}":              1,
		durations + "{cluster=cluster-a,result=Error} count":        1,
		durations + "{cluster=cluster-a,result=Error} sum":          300,
		durations + "{cluster=cluster-a,result=Succeeded} count":    1,
		durations + "{cluster=cluster-a,result=Succeeded} sum":      300,
		durations + "{cluster=cluster-a,result=Unauthorized} count": 2,
		durations + "{cluster=cluster-a,result=Unauthorized} sum":   600,
		durations + "{cluster=cluster-b,result=Succeeded} count":    1,
		durations + "{cluster=cluster-b,result=Succeeded} sum":      300,
	}, gathered(t, registry))
}

// ---- the secrecy of the pull secrets ----

// canariesOf returns the values of logins that must never show: each username, password and identity token, and the
// base64 of username:password, as a pull secret's auth holds it.
func canariesOf(logins ...registryLogin) []string {
	var canaries []string
	for _, login := range logins {
		canaries = append(canaries, login.username, login.password,
			base64.StdEncoding.EncodeToString([]byte(login.username+":"+login.password)))
		if login.identityToken != "" {
			canaries = append(canaries, login.identityToken)
		}
	}
	return canaries
}

// The values of the pull secrets never leave the scan Job's Secret: they are never logged, nor emitted in an error, a
// failure (which the image's status shows), an event or a metric. A scan whose registry refused every
// login fails with Unauthorized, and its message names the registry and the Secrets, and holds none of the canary
// values of the Secrets; nor does anything that the scanner logs, its metrics, or the error of a Secret that doesn't
// parse. The conformance suite's canaries check evidence in the same way.
func TestAFailedPullNeverShowsTheContentOfThePullSecrets(t *testing.T) {
	capture, ctx := captureLogs(t)
	podLogin := registryLogin{username: "canary-pod-user", password: "canary-pod-password",
		identityToken: "canary-pod-token"}
	saLogin := registryLogin{username: "canary-sa-user", password: "canary-sa-password"}
	adminLogin := registryLogin{username: "canary-admin-user", password: "canary-admin-password"}
	// The parser's error of a Secret whose registry is no URL quotes the registry.
	const brokenCanary = "canary-broken-registry"
	broken := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: ownNamespace, Name: "admin-broken"},
		Type:       corev1.SecretTypeDockerConfigJson,
		Data: map[string][]byte{corev1.DockerConfigJsonKey: []byte(`{"auths":{"` + brokenCanary +
			`\u007f":{"auth":"Y2FuYXJ5OmJyb2tlbg=="}}}`)},
	}
	otherLogin := registryLogin{username: "canary-other-user", password: "canary-other-password"}
	const opaqueCanary = "canary-opaque-value"
	credentials := newCredentials(
		pullSecret("regcred", map[string]registryLogin{privateRegistry: podLogin}),
		pullSecret("sacred", map[string]registryLogin{privateRegistry: saLogin}),
		serviceAccount(appName, "sacred"),
		pullSecretIn(ownNamespace, "admin-pull", map[string]registryLogin{privateRegistry: adminLogin}),
		pullSecretIn(ownNamespace, "admin-other", map[string]registryLogin{otherRegistry: otherLogin}),
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: ownNamespace, Name: adminOpaque},
			Type:       corev1.SecretTypeOpaque,
			Data:       map[string][]byte{"password": []byte(opaqueCanary)},
		},
		broken)
	objs := defaultCluster()
	for _, obj := range objs {
		if pod, ok := obj.(*corev1.Pod); ok {
			pod.Spec.ServiceAccountName = appName
			pod.Spec.ImagePullSecrets = []corev1.LocalObjectReference{{Name: "regcred"}}
		}
	}
	runner := newRunner(failedFor(unauthorized))
	metrics := scan.NewMetrics()
	registry := prometheus.NewPedanticRegistry()
	require.NoError(t, registry.Register(metrics))
	scanner := scan.New(scan.Options{
		Name: collectorName, Version: version, Image: func(context.Context) (string, error) { return ownImage, nil },
		Namespace: ownNamespace, Client: fake.NewClientBuilder().WithObjects(objs...).Build(), Credentials: credentials,
		Runner: runner, Metrics: metrics, SlotWait: 20 * time.Millisecond, Now: func() time.Time { return ended },
	})

	records, err := scanner.Invoke(ctx,
		request(`{"adminPullSecrets": ["admin-pull", "admin-missing", "admin-other", "admin-opaque"]}`))

	require.Empty(t, records)
	requireFailure(t, err, codes.PermissionDenied, "registry artifacts.example: no credentials "+
		"worked; adminPullSecrets not found: admin-missing; adminPullSecrets without a login for it: admin-other, "+
		"admin-opaque; tried: team-a/regcred, team-a/sacred, vexplain-system/admin-pull")
	require.Len(t, runner.ran(), 1)
	configs := string(bytes.Join(runner.ran()[0].DockerConfigs, nil))
	for _, login := range []registryLogin{podLogin, saLogin, adminLogin} {
		require.Contains(t, configs, login.password, "the scan Job's Secret holds the logins, which nothing else shows")
	}

	_, brokenErr := scanner.Invoke(ctx, request(`{"adminPullSecrets": ["admin-broken"]}`))

	require.ErrorContains(t, brokenErr, "vexplain-system/admin-broken", "the Secret that doesn't parse is named")
	shown := err.Error() + "\n" + brokenErr.Error() + "\n" + capture.String() + "\n" +
		fmt.Sprint(gathered(t, registry))
	for _, canary := range append(canariesOf(podLogin, saLogin, adminLogin, otherLogin), opaqueCanary, brokenCanary,
		"Y2FuYXJ5OmJyb2tlbg==") {
		require.NotContains(t, shown, canary)
	}
}

// A registry that wants a login where no pull secret holds one fails the scan with Unauthorized, which says so, and
// names the Secret of adminPullSecrets that doesn't exist: the scan pulled without credentials, and its Job had no
// Secret.
func TestScanWithoutALoginSaysThatNoPullSecretHoldsOne(t *testing.T) {
	runner := newRunner(failedFor(unauthorized))
	scanner := scan.New(scan.Options{
		Name: collectorName, Version: version, Image: func(context.Context) (string, error) { return ownImage, nil },
		Namespace: ownNamespace, Client: fake.NewClientBuilder().WithObjects(defaultCluster()...).Build(),
		Credentials: newCredentials(), Runner: runner, SlotWait: 20 * time.Millisecond,
	})

	_, err := scanner.Invoke(t.Context(), request(`{"adminPullSecrets": ["admin-pull"]}`))

	requireFailure(t, err, codes.PermissionDenied, "registry artifacts.example: no credentials "+
		"worked, no pull secret holds a login for it; adminPullSecrets not found: admin-pull")
	require.Empty(t, runner.ran()[0].DockerConfigs)
}

// The spoke keeps 256 characters of a failure's message. The registry and the Secrets of adminPullSecrets that gave no
// login, which the admin is to see, come first, then the Secrets whose logins the scan tried, as many as fit, with a
// count of the rest: with many Secrets, the whole message is kept, it names the missing ones, and it holds none of the
// content of the Secrets.
func TestTheMessageOfAPullWithManySecretsKeepsTheAdminsSecretsInWhatTheSpokeKeeps(t *testing.T) {
	const pullSecretCount = 10
	logins := make([]registryLogin, 0, pullSecretCount)
	objs := make([]runtime.Object, 0, pullSecretCount+2)
	objs = append(objs, serviceAccount(appName))
	pullSecrets := make([]corev1.LocalObjectReference, 0, pullSecretCount)
	for i := range pullSecretCount {
		name := fmt.Sprintf("pull-secret-of-the-team-%02d", i)
		login := registryLogin{username: fmt.Sprintf("canary-user-%02d", i), password: fmt.Sprintf("canary-password-%02d", i)}
		logins = append(logins, login)
		objs = append(objs, pullSecret(name, map[string]registryLogin{privateRegistry: login}))
		pullSecrets = append(pullSecrets, corev1.LocalObjectReference{Name: name})
	}
	objs = append(objs, pullSecretIn(ownNamespace, "admin-other", map[string]registryLogin{otherRegistry: logins[0]}))
	cluster := defaultCluster()
	for _, obj := range cluster {
		if pod, ok := obj.(*corev1.Pod); ok {
			pod.Spec.ServiceAccountName = appName
			pod.Spec.ImagePullSecrets = pullSecrets
		}
	}
	long := strings.Repeat("x", 240)
	for name, tc := range map[string]struct {
		settings string
		begins   string
	}{
		"a missing Secret and one without a login": {`{"adminPullSecrets": ["admin-missing", "admin-other"]}`,
			"registry artifacts.example: no credentials worked; adminPullSecrets not found: admin-missing; " +
				"adminPullSecrets without a login for it: admin-other; tried: team-a/pull-secret-of-the-team-00, "},
		"Secrets that don't exist, of names longer than the message": {
			`{"adminPullSecrets": ["` + long + `-a", "` + long + `-b"]}`,
			"registry artifacts.example: no credentials worked; adminPullSecrets not found: 2 Secrets; tried: " +
				"team-a/pull-secret-of-the-team-00, "},
	} {
		t.Run(name, func(t *testing.T) {
			scanner := scan.New(scan.Options{
				Name: collectorName, Version: version, Image: func(context.Context) (string, error) { return ownImage, nil },
				Namespace: ownNamespace, Client: fake.NewClientBuilder().WithObjects(cluster...).Build(),
				Credentials: newCredentials(objs...), Runner: newRunner(failedFor(unauthorized)),
				SlotWait: 20 * time.Millisecond,
			})

			_, err := scanner.Invoke(t.Context(), request(tc.settings))

			require.Equal(t, codes.PermissionDenied, status.Code(err))
			message := status.Convert(err).Message()
			require.LessOrEqual(t, len(message), 256, "the spoke keeps the whole message: %s", message)
			require.True(t, strings.HasPrefix(message, tc.begins), message)
			require.Regexp(t, ` and [0-9]+ more$`, message, "the tried Secrets that don't fit are counted")
			for _, canary := range canariesOf(logins...) {
				require.NotContains(t, message, canary)
			}
		})
	}
}
