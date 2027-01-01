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

package presence

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/rand"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/bedag/vexplain/sdk/collector"
)

// The CronJob of the tests, as its records name it, and the API version of it and its Jobs.
const nightly, ofNightly, batchVersion = "nightly", "CronJob/nightly", "batch/v1"

// ownScope creates a namespace, and returns its name and a context whose scope selects that namespace alone, so that
// a test can compare the whole state of a build.
func ownScope(t *testing.T) (string, collector.Context) {
	t.Helper()
	token := rand.String(6)
	ns := newNamespace(t, map[string]string{teamLabel: token}, nil).Name
	scope := json.RawMessage(`{"includeNamespaces": {"matchLabels": {"` + teamLabel + `": "` + token + `"}}}`)
	return ns, contextFor("vexplain-system", scope, "")
}

// oneContainer is the pod template of the Jobs and CronJobs of the tests.
var oneContainer = corev1.PodTemplateSpec{Spec: corev1.PodSpec{
	RestartPolicy: corev1.RestartPolicyNever,
	Containers:    []corev1.Container{{Name: appContainer, Image: repository + ":1.0"}},
}}

// newCronJob creates the CronJob nightly in the namespace, and returns it once the cache holds it.
func newCronJob(t *testing.T, namespace string) *batchv1.CronJob {
	t.Helper()
	return newCronJobNamed(t, namespace, nightly, false)
}

// newCronJobNamed is newCronJob for a CronJob of another name, which may be suspended.
func newCronJobNamed(t *testing.T, namespace, name string, suspended bool) *batchv1.CronJob {
	t.Helper()
	c, _ := startAPI(t)
	cronJob := &batchv1.CronJob{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
		Spec: batchv1.CronJobSpec{
			Suspend:  &suspended,
			Schedule: "0 2 * * *", JobTemplate: batchv1.JobTemplateSpec{Spec: batchv1.JobSpec{Template: oneContainer}},
		},
	}
	require.NoError(t, c.Create(t.Context(), cronJob))
	cached(t, cronJob)
	return cronJob
}

// newJob creates a Job with the controller, which may be nil, and returns it once the cache holds it.
func newJob(t *testing.T, namespace, name string, controller *metav1.OwnerReference) *batchv1.Job {
	t.Helper()
	c, _ := startAPI(t)
	job := &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
		Spec:       batchv1.JobSpec{Template: oneContainer},
	}
	if controller != nil {
		job.OwnerReferences = []metav1.OwnerReference{*controller}
	}
	require.NoError(t, c.Create(t.Context(), job))
	cached(t, job)
	return job
}

// cronJobPod creates the Job n of a CronJob and its pod, whose container runs digest, or has no image ID yet when
// digest is empty, and returns both. Of two pods of a CronJob, the one with the higher n is the newer one, if it is
// created last: the API server's times have seconds, and the names decide within one.
func cronJobPod(t *testing.T, cronJob *batchv1.CronJob, n int, digest string, phase corev1.PodPhase) (
	*batchv1.Job, *corev1.Pod) {
	t.Helper()
	job := newJob(t, cronJob.Namespace, fmt.Sprintf("%s-%08d", cronJob.Name, n),
		controlledBy(cronJob, batchVersion, cronJobKind.Kind))
	created := pod{namespace: cronJob.Namespace, name: job.Name + "-x2k4p", node: nodeAMD64,
		owner: controlledBy(job, batchVersion, jobKind.Kind)}.create(t)
	report(t, created, phase, digest)
	return job, created
}

// report writes the status of a pod as a kubelet would: its phase, and for each container the digest in its place,
// or no image ID when that is empty. It returns once the cache holds the status.
func report(t *testing.T, p *corev1.Pod, phase corev1.PodPhase, digests ...string) {
	t.Helper()
	c, _ := startAPI(t)
	require.Len(t, digests, len(p.Spec.Containers))
	p.Status = corev1.PodStatus{Phase: phase}
	for i, digest := range digests {
		status := corev1.ContainerStatus{Name: p.Spec.Containers[i].Name}
		if digest != "" {
			status.ImageID = repository + "@" + digest
		}
		p.Status.ContainerStatuses = append(p.Status.ContainerStatuses, status)
	}
	require.NoError(t, c.Status().Update(t.Context(), p))
	cached(t, p)
}

// deleteObject deletes an object that the collector reads as metadata, and waits until the cache no longer holds it.
func deleteObject(t *testing.T, obj client.Object, kind schema.GroupVersionKind) {
	t.Helper()
	c, informers := startAPI(t)
	require.NoError(t, c.Delete(t.Context(), obj, client.PropagationPolicy(metav1.DeletePropagationBackground)))
	metadata := &metav1.PartialObjectMetadata{}
	metadata.SetGroupVersionKind(kind)
	require.Eventually(t, func() bool {
		return apierrors.IsNotFound(informers.Get(t.Context(), client.ObjectKeyFromObject(obj), metadata))
	}, wait, tick, "the cache lets go of %s %s", kind.Kind, client.ObjectKeyFromObject(obj))
}

// workloadsOf returns the workloads that the record of digest names, as kind/name.
func workloadsOf(s state, digest string) []string {
	workloads := s.images[digest].Workloads
	names := make([]string, 0, len(workloads))
	for _, workload := range workloads {
		names = append(names, workload.Kind+"/"+workload.Name)
	}
	return names
}

// Kubernetes deletes the pods of a CronJob soon after a run. Its record stays as it was, so that no result and no date
// changes when they go.
func TestTheRecordStaysOnceThePodOfACronJobIsGone(t *testing.T) {
	ns, c := ownScope(t)
	digest := newDigest()
	job, ran := cronJobPod(t, newCronJob(t, ns), 1, digest, corev1.PodSucceeded)
	last := NewLastPods()
	with := buildWith(t, last, c)
	require.Equal(t, []string{ofNightly}, workloadsOf(with, digest))

	deletePod(t, ran)
	deleteObject(t, job, jobKind)

	require.Equal(t, with, buildWith(t, last, c))
}

// A run of a new image replaces the old one once all its images are known, and not before: a run that never gets that
// far would leave the CronJob without findings, which reads as clean.
func TestANewerPodTakesOverOnceItsImagesAreKnown(t *testing.T) {
	ns, c := ownScope(t)
	cronJob := newCronJob(t, ns)
	before, after := newDigest(), newDigest()
	_, old := cronJobPod(t, cronJob, 1, before, corev1.PodSucceeded)
	last := NewLastPods()
	record := buildWith(t, last, c).images[before]
	deletePod(t, old)
	_, starting := cronJobPod(t, cronJob, 2, "", corev1.PodPending)

	require.Equal(t, record, buildWith(t, last, c).images[before])

	report(t, starting, corev1.PodRunning, after)
	got := buildWith(t, last, c)
	require.NotContains(t, got.images, before)
	require.Equal(t, []string{ofNightly}, workloadsOf(got, after))
}

// Kubernetes keeps the pods of a CronJob's last successful and failed runs. They don't hold up the end of the old
// image's findings once a run of the new one is there.
func TestOfTheEndedPodsOfACronJobOnlyTheNewestCounts(t *testing.T) {
	ns, c := ownScope(t)
	cronJob := newCronJob(t, ns)
	before, after := newDigest(), newDigest()
	cronJobPod(t, cronJob, 1, before, corev1.PodSucceeded)
	cronJobPod(t, cronJob, 2, before, corev1.PodFailed)
	cronJobPod(t, cronJob, 3, before, corev1.PodSucceeded)
	cronJobPod(t, cronJob, 4, after, corev1.PodSucceeded)

	got := buildFor(t, c)

	require.NotContains(t, got.images, before)
	require.Equal(t, []string{ofNightly}, workloadsOf(got, after))
}

// An earlier run that is still going runs its image, whatever a later one ran.
func TestAPodThatStillRunsCountsBesideTheNewest(t *testing.T) {
	ns, c := ownScope(t)
	cronJob := newCronJob(t, ns)
	running, newest := newDigest(), newDigest()
	cronJobPod(t, cronJob, 1, running, corev1.PodRunning)
	cronJobPod(t, cronJob, 2, newest, corev1.PodSucceeded)

	got := buildFor(t, c)

	require.Equal(t, []string{ofNightly}, workloadsOf(got, running))
	require.Equal(t, []string{ofNightly}, workloadsOf(got, newest))
}

// Only a CronJob has a last pod: every pod of any other workload counts, also once it has ended.
func TestEveryPodOfAnyOtherWorkloadCounts(t *testing.T) {
	ns, c := ownScope(t)
	_, rs := deployment(t, ns)
	job := newJob(t, ns, "migrate", nil)
	want := map[string][]string{}
	for _, of := range []struct {
		controller *metav1.OwnerReference
		workload   string
	}{
		{controlledBy(job, batchVersion, jobKind.Kind), "Job/migrate"},
		{controlledBy(rs, "apps/v1", replicaSetKind.Kind), "Deployment/" + web},
	} {
		for n := range 2 {
			digest := newDigest()
			ended := pod{namespace: ns, name: fmt.Sprintf("%s-%d", of.controller.Name, n), node: nodeAMD64,
				owner: of.controller}.create(t)
			report(t, ended, corev1.PodSucceeded, digest)
			want[digest] = []string{of.workload}
		}
	}

	built := buildFor(t, c)

	got := map[string][]string{}
	for digest := range built.images {
		got[digest] = workloadsOf(built, digest)
	}
	require.Equal(t, want, got)
}

// Kubernetes can delete a Job before its pods. They stay the CronJob's, the kept one and one that still runs, or the
// image would move to the Job for the moment until they go.
func TestAPodKeepsItsCronJobOnceItsJobIsGone(t *testing.T) {
	ns, c := ownScope(t)
	cronJob := newCronJob(t, ns)
	running, newest := newDigest(), newDigest()
	runningJob, _ := cronJobPod(t, cronJob, 1, running, corev1.PodRunning)
	newestJob, _ := cronJobPod(t, cronJob, 2, newest, corev1.PodSucceeded)
	last := NewLastPods()
	before := buildWith(t, last, c)

	deleteObject(t, runningJob, jobKind)
	deleteObject(t, newestJob, jobKind)

	after := buildWith(t, last, c)
	require.Equal(t, before, after)
	require.Equal(t, []string{ofNightly}, workloadsOf(after, running))
	require.Equal(t, []string{ofNightly}, workloadsOf(after, newest))
}

// The times that the API server sets have seconds, so the name decides between two pods of one second. It decides
// nothing else: the Job of a run that a person started has a name of their own.
func TestNewerGoesByTheTimeAndThenByTheName(t *testing.T) {
	at := time.Date(2026, time.December, 1, 2, 0, 3, 0, time.UTC)
	named := func(name string, created time.Time) *corev1.Pod {
		return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name, CreationTimestamp: metav1.NewTime(created)}}
	}
	byHand, later := named("nightly-now", at), named("nightly-29384", at.Add(time.Hour))
	require.True(t, newer(later, byHand))
	require.False(t, newer(byHand, later))

	first, second := named("nightly-29384", at), named("nightly-29385", at)
	require.True(t, newer(second, first))
	require.False(t, newer(first, second))
	require.False(t, newer(first, first), "no pod is newer than itself")
}

// The status of a pod loses its image IDs when its node crashes. What was kept of it still says what ran.
func TestAKeptPodThatLosesItsImageIDsStaysAsItWas(t *testing.T) {
	ns, c := ownScope(t)
	digest := newDigest()
	_, ran := cronJobPod(t, newCronJob(t, ns), 1, digest, corev1.PodRunning)
	last := NewLastPods()
	before := buildWith(t, last, c)
	require.Equal(t, []string{ofNightly}, workloadsOf(before, digest))

	report(t, ran, corev1.PodFailed, "")
	require.Equal(t, before, buildWith(t, last, c))

	deletePod(t, ran)
	require.Equal(t, before, buildWith(t, last, c))
}

// A run that ended without all its images replaces nothing, and what it did run counts while its pod exists.
func TestANewerRunThatEndsIncompleteStillCounts(t *testing.T) {
	ns, c := ownScope(t)
	cronJob := newCronJob(t, ns)
	complete, incomplete := newDigest(), newDigest()
	cronJobPod(t, cronJob, 1, complete, corev1.PodSucceeded)
	job := newJob(t, ns, nightly+"-00000002", controlledBy(cronJob, batchVersion, cronJobKind.Kind))
	failed := pod{namespace: ns, name: job.Name + "-x2k4p", node: nodeAMD64, sidecar: repository + ":missing",
		owner: controlledBy(job, batchVersion, jobKind.Kind)}.create(t)
	report(t, failed, corev1.PodFailed, incomplete, "")
	last := NewLastPods()

	got := buildWith(t, last, c)
	require.Equal(t, []string{ofNightly}, workloadsOf(got, complete))
	require.Equal(t, []string{ofNightly}, workloadsOf(got, incomplete))

	deletePod(t, failed)
	got = buildWith(t, last, c)
	require.Equal(t, []string{ofNightly}, workloadsOf(got, complete))
	require.NotContains(t, got.images, incomplete)
}

// A CronJob that was deleted and created again is another one, whose image nobody knows before its first run. Nothing
// of the first one stays in memory.
func TestACronJobOfTheSameNameIsAnother(t *testing.T) {
	_, informers := startAPI(t)
	ns, c := ownScope(t)
	cronJob := newCronJob(t, ns)
	digest := newDigest()
	_, ran := cronJobPod(t, cronJob, 1, digest, corev1.PodSucceeded)
	last := NewLastPods()
	buildWith(t, last, c)
	require.Contains(t, last.cronJobs, ran.UID)
	deletePod(t, ran)
	require.Equal(t, []string{ofNightly}, workloadsOf(buildWith(t, last, c), digest))
	require.NotContains(t, last.cronJobs, ran.UID)

	deleteObject(t, cronJob, cronJobKind)
	newCronJob(t, ns)

	require.NotContains(t, buildWith(t, last, c).images, digest)
	require.NotContains(t, last.kept, cronJob.UID)
	_, without, err := last.count(t.Context(), informers, nil)
	require.NoError(t, err)
	require.Contains(t, without, client.ObjectKeyFromObject(cronJob))
}

// The pods are kept for the whole cluster, and the scope applies afterwards. So a namespace that leaves the scope and
// comes back between two runs has its findings at once.
func TestACronJobThatComesBackIntoTheScopeHasItsImage(t *testing.T) {
	ns, c := ownScope(t)
	_, elsewhere := ownScope(t)
	digest := newDigest()
	_, ran := cronJobPod(t, newCronJob(t, ns), 1, digest, corev1.PodSucceeded)
	last := NewLastPods()
	require.NotContains(t, buildWith(t, last, elsewhere).images, digest)
	deletePod(t, ran)
	require.NotContains(t, buildWith(t, last, elsewhere).images, digest, "the scope applies to a kept pod too")

	require.Equal(t, []string{ofNightly}, workloadsOf(buildWith(t, last, c), digest))
}

// The scope can select by any label of a pod, so a label that changes while the last pod is there is kept too.
func TestAChangedLabelOfAKeptPodCounts(t *testing.T) {
	ns, _ := ownScope(t)
	digest := newDigest()
	_, ran := cronJobPod(t, newCronJob(t, ns), 1, digest, corev1.PodSucceeded)
	c := contextFor("vexplain-system", json.RawMessage(`{"excludePods": {"matchLabels": {"judge": "no"}}}`), "")
	last := NewLastPods()
	require.Equal(t, []string{ofNightly}, workloadsOf(buildWith(t, last, c), digest))

	labelled(t, ran, map[string]string{"judge": "no"})
	require.NotContains(t, buildWith(t, last, c).images, digest)

	deletePod(t, ran)
	require.NotContains(t, buildWith(t, last, c).images, digest)
}

// newNode creates a node of the platform of nodeARM64, which a test can delete, and returns it once the cache holds it.
func newNode(t *testing.T) *corev1.Node {
	t.Helper()
	c, _ := startAPI(t)
	var arm64 corev1.Node
	require.NoError(t, c.Get(t.Context(), client.ObjectKey{Name: nodeARM64}, &arm64))
	node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "node-" + rand.String(6), Labels: arm64.Labels}}
	require.NoError(t, c.Create(t.Context(), node))
	cached(t, node)
	return node
}

// A node can go before the pod that ran on it, and its labels were all that said the pod's platform.
func TestAKeptPodKeepsItsPlatformOnceItsNodeIsGone(t *testing.T) {
	ns, c := ownScope(t)
	node := newNode(t)
	job := newJob(t, ns, nightly+"-00000001", controlledBy(newCronJob(t, ns), batchVersion, cronJobKind.Kind))
	ran := pod{namespace: ns, name: job.Name + "-x2k4p", node: node.Name,
		owner: controlledBy(job, batchVersion, jobKind.Kind)}.create(t)
	digest := newDigest()
	report(t, ran, corev1.PodSucceeded, digest)
	last := NewLastPods()
	before := buildWith(t, last, c)
	require.Equal(t, platformARM64, before.images[digest].Workloads[0].Pods[0].Platform)

	deleteObject(t, node, nodeKind)
	require.Equal(t, before, buildWith(t, last, c), "with the pod")

	deletePod(t, ran)
	require.Equal(t, before, buildWith(t, last, c), "without the pod")
}

// An owner reference is whatever its author writes. A Job that names the CronJob of another namespace as its
// controller must not replace what that CronJob ran, which would hide its findings.
func TestAJobCantReplaceTheLastPodOfAnotherNamespacesCronJob(t *testing.T) {
	ns, c := ownScope(t)
	cronJob := newCronJob(t, ns)
	digest := newDigest()
	cronJobPod(t, cronJob, 1, digest, corev1.PodSucceeded)
	elsewhere := newNamespace(t, nil, nil).Name
	job := newJob(t, elsewhere, nightly+"-00000002", controlledBy(cronJob, batchVersion, cronJobKind.Kind))
	foreign := pod{namespace: elsewhere, name: job.Name + "-x2k4p", node: nodeAMD64,
		owner: controlledBy(job, batchVersion, jobKind.Kind)}.create(t)
	report(t, foreign, corev1.PodSucceeded, newDigest())

	require.Equal(t, []string{ofNightly}, workloadsOf(buildFor(t, c), digest))
}

// failingReader is a reader of which the lists of pods or the reads of one object fail.
type failingReader struct {
	client.Reader
	pods, get error
}

func (r failingReader) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	if _, ok := list.(*corev1.PodList); ok && r.pods != nil {
		return r.pods
	}
	return r.Reader.List(ctx, list, opts...)
}

func (r failingReader) Get(
	ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if r.get != nil {
		return r.get
	}
	return r.Reader.Get(ctx, key, obj, opts...)
}

// A count that fails says nothing about the cluster, so what was kept before it stays.
func TestACountThatFailsLeavesTheKeptPods(t *testing.T) {
	_, informers := startAPI(t)
	ns, c := ownScope(t)
	cronJob := newCronJob(t, ns)
	digest := newDigest()
	_, ran := cronJobPod(t, cronJob, 1, digest, corev1.PodSucceeded)
	last := NewLastPods()
	buildWith(t, last, c)
	deletePod(t, ran)
	before := buildWith(t, last, c)
	// The owner of this pod isn't known yet, so a count reads its Job.
	_, next := cronJobPod(t, cronJob, 2, newDigest(), corev1.PodSucceeded)

	failure := errors.New("the API server is away")
	for _, r := range []failingReader{{Reader: informers, pods: failure}, {Reader: informers, get: failure}} {
		_, _, err := last.count(t.Context(), r, nil)
		require.ErrorIs(t, err, failure)
	}

	deletePod(t, next)
	require.Equal(t, before, buildWith(t, last, c))
}

// newFile returns a path for the file of a LastPods, in a directory of the test's own, which holds no file yet.
func newFile(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "cronjobs.json")
}

// save runs Save until the test ends, or until the test calls the function that it returns, which waits for the end.
func save(t *testing.T, last *LastPods) func() {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		last.Save(ctx)
	}()
	stop := func() {
		cancel()
		select {
		case <-done:
		case <-time.After(wait):
			assert.Fail(t, "Save didn't end with its context")
		}
	}
	t.Cleanup(stop)
	return stop
}

// podsIn returns the pod that the file at path holds of each CronJob, both by their UIDs, and none when it holds no
// whole state.
func podsIn(path string) map[types.UID]types.UID {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var state stateFile
	if err := json.Unmarshal(data, &state); err != nil {
		return nil
	}
	pods := map[types.UID]types.UID{}
	for _, run := range state.Runs {
		if run.Pod != nil {
			pods[run.CronJob.UID] = run.Pod.UID
		}
	}
	return pods
}

// written waits until the file at path holds the pod as the last one of the CronJob.
func written(t *testing.T, path string, cronJob *batchv1.CronJob, last *corev1.Pod) {
	t.Helper()
	require.Eventually(t, func() bool { return podsIn(path)[cronJob.UID] == last.UID }, wait, tick,
		"the file holds pod %s", client.ObjectKeyFromObject(last))
}

// logLines collects what the collector logs during a test.
type logLines struct {
	mu   sync.Mutex
	text strings.Builder
}

func (l *logLines) Write(line []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.Write(line)
}

func (l *logLines) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.String()
}

// recordLogs has slog write to the lines that it returns until the test ends.
func recordLogs(t *testing.T) *logLines {
	t.Helper()
	lines := &logLines{}
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(lines, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return lines
}

// inNamespace is a reader whose lists hold one namespace alone: the tests share a cluster, and a LastPods keeps the
// CronJobs of all of it.
type inNamespace struct {
	client.Reader
	namespace string
}

func (r inNamespace) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	return r.Reader.List(ctx, list, append(opts, client.InNamespace(r.namespace))...)
}

// The file says which images ran, and nothing that a pod was given to run with: an environment variable or a command
// can hold a secret. The pod comes whole from the API server here, and not through the cache, which drops both itself.
func TestTheFileHoldsTheLastPodAndNoMore(t *testing.T) {
	const marker = "swordfish"
	c, _ := startAPI(t)
	ns, _ := ownScope(t)
	cronJob := newCronJob(t, ns)
	job := newJob(t, ns, nightly+"-00000001", controlledBy(cronJob, batchVersion, cronJobKind.Kind))
	ran := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns, Name: job.Name + "-x2k4p", Labels: map[string]string{appLabel: nightly},
			Annotations:     map[string]string{contactAnnotation: marker},
			OwnerReferences: []metav1.OwnerReference{*controlledBy(job, batchVersion, jobKind.Kind)},
		},
		Spec: corev1.PodSpec{NodeName: nodeAMD64, Containers: []corev1.Container{{
			Name: appContainer, Image: repository + ":1.0", Command: []string{"backup", "--password=" + marker},
			Args: []string{marker}, Env: []corev1.EnvVar{{Name: "PASSWORD", Value: marker}},
		}}},
	}
	require.NoError(t, c.Create(t.Context(), ran))
	digest := newDigest()
	report(t, ran, corev1.PodSucceeded, digest)
	path := newFile(t)
	last := OpenLastPods(path)
	save(t, last)

	_, _, err := last.count(t.Context(), inNamespace{c, ns}, map[string]string{nodeAMD64: platformAMD64})

	require.NoError(t, err)
	written(t, path, cronJob, ran)
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.JSONEq(t, fmt.Sprintf(`{
		"version": 1,
		"runs": [{
			"cronJob": {"namespace": %[1]q, "name": "nightly", "uid": %[2]q},
			"platform": "linux/amd64",
			"pod": {
				"metadata": {"namespace": %[1]q, "name": "nightly-00000001-x2k4p", "uid": %[3]q,
					"creationTimestamp": %[4]q, "labels": {"app": "nightly"}},
				"spec": {"nodeName": "node-amd64",
					"containers": [{"name": "app", "image": "artifacts.example/team-a/app:1.0", "resources": {}}]},
				"status": {"containerStatuses": [{"name": "app", "imageID": "artifacts.example/team-a/app@%[5]s",
					"image": "", "ready": false, "restartCount": 0, "state": {}, "lastState": {}}]}
			}
		}]
	}`, ns, cronJob.UID, ran.UID, ran.CreationTimestamp.UTC().Format(time.RFC3339), digest), string(data))
	require.NotContains(t, string(data), marker)
	info, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
}

// A restart changes no record: what the collector knew of a pod that is gone comes from the file.
func TestTheRecordIsTheSameAfterARestart(t *testing.T) {
	ns, c := ownScope(t)
	cronJob := newCronJob(t, ns)
	node := newNode(t)
	job := newJob(t, ns, nightly+"-00000001", controlledBy(cronJob, batchVersion, cronJobKind.Kind))
	ran := pod{namespace: ns, name: job.Name + "-x2k4p", node: node.Name,
		owner: controlledBy(job, batchVersion, jobKind.Kind)}.create(t)
	digest := newDigest()
	report(t, ran, corev1.PodSucceeded, digest)
	path := newFile(t)
	last := OpenLastPods(path)
	stop := save(t, last)
	before := buildWith(t, last, c)
	require.Equal(t, []string{ofNightly}, workloadsOf(before, digest))
	written(t, path, cronJob, ran)
	stop()

	deletePod(t, ran)
	deleteObject(t, job, jobKind)
	deleteObject(t, node, nodeKind)
	last = OpenLastPods(path)
	stop = save(t, last)
	require.Equal(t, before, buildWith(t, last, c))
	stop()

	deleteObject(t, cronJob, cronJobKind)
	last = OpenLastPods(path)
	save(t, last)
	require.Contains(t, podsIn(path), cronJob.UID)
	require.NotContains(t, buildWith(t, last, c).images, digest)
	require.Eventually(t, func() bool {
		pods := podsIn(path)
		_, held := pods[cronJob.UID]
		return pods != nil && !held
	}, wait, tick, "the next write leaves out the CronJob that is gone")
}

// A Job can go before its pod, and the collector can restart in between. The pod then says nothing of its CronJob, and
// the file does.
func TestAKeptPodKeepsItsCronJobAfterARestart(t *testing.T) {
	ns, c := ownScope(t)
	cronJob := newCronJob(t, ns)
	digest := newDigest()
	job, ran := cronJobPod(t, cronJob, 1, digest, corev1.PodSucceeded)
	path := newFile(t)
	last := OpenLastPods(path)
	stop := save(t, last)
	before := buildWith(t, last, c)
	written(t, path, cronJob, ran)
	stop()

	deleteObject(t, job, jobKind)

	after := buildWith(t, OpenLastPods(path), c)
	require.Equal(t, before, after)
	require.Equal(t, []string{ofNightly}, workloadsOf(after, digest), "the CronJob, and no Job")
}

// A file that can't be read is no reason to stop: the collector starts without what it held, says so without quoting
// it, and replaces it with the next write.
func TestAFileThatCantBeReadStartsEmpty(t *testing.T) {
	const warn, info, marker = "level=WARN", "level=INFO", "swordfish"
	replaced := func(old, by string) func(string) string {
		return func(valid string) string { return strings.Replace(valid, old, by, 1) }
	}
	for _, tc := range []struct {
		name string
		// content makes the content of the file from a valid one that holds one run. Nil leaves the file out.
		content func(valid string) string
		level   string
	}{
		{"missing", nil, info},
		{"empty", func(string) string { return "" }, warn},
		{"half a JSON", func(valid string) string { return valid[:len(valid)/2] }, warn},
		{"another version", replaced(`"version":1`, `"version":2`), warn},
		{"a field of another type", replaced(`"platform":"linux/amd64"`, `"platform":["`+marker+`"]`), warn},
		{"a time that is none", replaced(`"creationTimestamp":"`, `"creationTimestamp":"`+marker), warn},
		{"a run without a pod", replaced(`"pod":`, `"other":`), warn},
		{"a run with an empty pod", replaced(`"pod":{`, `"pod":{},"other":{`), warn},
		{"a run without the UID of its CronJob", replaced(`"uid":`, `"other":`), warn},
		{"a container without an image ID", replaced(`"imageID":`, `"other":`), warn},
		{"a pod of another namespace", func(valid string) string {
			// The pod follows its CronJob, so its namespace is the last one.
			at := strings.LastIndex(valid, `"namespace":"`) + len(`"namespace":"`)
			return valid[:at] + "x" + valid[at:]
		}, warn},
		{"a pod without containers", replaced(`"containers":[`, `"containers":[],"other":[`), warn},
		{"a pod without a name", replaced(`"pod":{"metadata":{"name":`, `"pod":{"metadata":{"other":`), warn},
		{"no runs", replaced(`"runs":`, `"other":`), warn},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, informers := startAPI(t)
			ns, c := ownScope(t)
			cronJob := newCronJob(t, ns)
			digest := newDigest()
			_, gone := cronJobPod(t, cronJob, 1, digest, corev1.PodSucceeded)
			path := newFile(t)
			first := OpenLastPods(path)
			stop := save(t, first)
			_, _, err := first.count(t.Context(), inNamespace{informers, ns}, map[string]string{nodeAMD64: platformAMD64})
			require.NoError(t, err)
			written(t, path, cronJob, gone)
			stop()
			deletePod(t, gone)
			valid, err := os.ReadFile(path)
			require.NoError(t, err)
			if tc.content == nil {
				require.NoError(t, os.Remove(path))
			} else {
				content := tc.content(string(valid))
				require.NotEqual(t, string(valid), content)
				require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
			}
			logs := recordLogs(t)

			last := OpenLastPods(path)

			require.Equal(t, 1, strings.Count(logs.String(), "\n"), "one line: %s", logs)
			require.Contains(t, logs.String(), tc.level)
			require.NotContains(t, logs.String(), marker)
			require.NotContains(t, logs.String(), digest)
			save(t, last)
			require.NotContains(t, buildWith(t, last, c).images, digest)
			after := newDigest()
			_, next := cronJobPod(t, cronJob, 2, after, corev1.PodSucceeded)
			require.Equal(t, []string{ofNightly}, workloadsOf(buildWith(t, last, c), after))
			written(t, path, cronJob, next)
		})
	}
}

// Without a volume there is no directory for the file. The collector makes none, and goes on from its memory.
func TestWithoutItsDirectoryTheyStayInMemory(t *testing.T) {
	ns, c := ownScope(t)
	digest := newDigest()
	_, ran := cronJobPod(t, newCronJob(t, ns), 1, digest, corev1.PodSucceeded)
	directory := filepath.Join(t.TempDir(), "state")
	logs := recordLogs(t)
	last := OpenLastPods(filepath.Join(directory, "cronjobs.json"))
	save(t, last)
	before := buildWith(t, last, c)
	require.Equal(t, []string{ofNightly}, workloadsOf(before, digest))

	deletePod(t, ran)

	require.Equal(t, before, buildWith(t, last, c))
	require.Never(t, func() bool { _, err := os.Stat(directory); return err == nil }, quiet, tick)
	require.Equal(t, 1, strings.Count(logs.String(), "\n"), "it says so once: %s", logs)
	require.Contains(t, logs.String(), "level=INFO")
}

// A volume that is full or read-only stops no record, and the file catches up once a write succeeds.
func TestAFailedWriteIsTriedAgainAtTheNextChange(t *testing.T) {
	ns, c := ownScope(t)
	_, otherScope := ownScope(t)
	path := newFile(t)
	last := OpenLastPods(path)
	logs := recordLogs(t)
	var writes atomic.Int64
	last.write = func(path string, state []byte) error {
		if writes.Add(1) == 1 {
			return errors.New("no space left on device")
		}
		return writeFile(path, state)
	}
	save(t, last)
	first, digest := newCronJob(t, ns), newDigest()
	_, ran := cronJobPod(t, first, 1, digest, corev1.PodSucceeded)

	require.Equal(t, []string{ofNightly}, workloadsOf(buildWith(t, last, c), digest))
	require.Eventually(t, func() bool { return strings.Contains(logs.String(), "no space left on device") }, wait, tick)
	require.Equal(t, 1, strings.Count(logs.String(), "level=WARN"))
	require.NoFileExists(t, path)

	elsewhere := newNamespace(t, nil, nil).Name
	second := newCronJob(t, elsewhere)
	_, alsoRan := cronJobPod(t, second, 1, newDigest(), corev1.PodSucceeded)
	buildWith(t, last, otherScope)
	written(t, path, first, ran)
	written(t, path, second, alsoRan)
	require.EqualValues(t, 2, writes.Load())
}

// Every change of the cluster builds again, and few of them change what is kept.
func TestABuildThatChangesNothingWritesNothing(t *testing.T) {
	ns, c := ownScope(t)
	cronJob := newCronJob(t, ns)
	_, ran := cronJobPod(t, cronJob, 1, newDigest(), corev1.PodSucceeded)
	path := newFile(t)
	var writes atomic.Int64
	counting := func(last *LastPods) *LastPods {
		last.write = func(path string, state []byte) error {
			writes.Add(1)
			return writeFile(path, state)
		}
		return last
	}
	last := counting(OpenLastPods(path))
	stop := save(t, last)
	buildWith(t, last, c)
	written(t, path, cronJob, ran)

	buildWith(t, last, c)
	require.Never(t, func() bool { return writes.Load() > 1 }, quiet, tick)
	stop()

	last = counting(OpenLastPods(path))
	save(t, last)
	buildWith(t, last, c)
	require.Never(t, func() bool { return writes.Load() > 1 }, quiet, tick, "the file holds it already")
}
