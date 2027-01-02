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
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/rand"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/bedag/vexplain/sdk/collector"
	"github.com/bedag/vexplain/sdk/evidence"
	"github.com/bedag/vexplain/sdk/workloads"
)

// The workloads collector takes the spoke role, where the pods are, and streams presence, which goes to the hub too.
func TestTheCapabilities(t *testing.T) {
	caps := newWatcher(t, nil).Capabilities()

	require.Equal(t, []collector.Role{collector.RoleSpoke}, caps.Roles)
	require.True(t, caps.Watches)
	require.Empty(t, caps.Operations)
	require.Len(t, caps.Produces, 1)
	require.Equal(t, evidence.TypePresence, caps.Produces[0].Type)
	require.Equal(t, []schema.GroupKind{evidence.KindImage}, caps.Produces[0].Subjects)
	require.Equal(t, evidence.WorkloadKinds, caps.Produces[0].Resources)
	require.Zero(t, caps.Produces[0].MaxAge, "a presence record stays until the image no longer runs")
	require.Equal(t, []collector.Kind{{GroupKind: evidence.KindImage, Key: "digest of the image that runs",
		Scope: collector.KindScopeFleet}}, caps.Kinds)
	presenceSchema, ok := evidence.Schema(evidence.TypePresence)
	require.True(t, ok)
	require.JSONEq(t, string(presenceSchema), string(caps.Produces[0].Schema))
	require.Equal(t, []string{
		"/$defs/workload/properties/labels", "/$defs/workload/properties/namespaceAnnotations",
		"/$defs/workload/properties/namespaceLabels",
	}, withheldIn(t, caps.Produces[0].Schema), "the triage plane shows a model no owner's labels or annotations")
}

// withheldIn returns the paths in the schema raw, sorted, of every object that holds the keyword x-vexplain-withheld,
// and fails unless each says true.
func withheldIn(t *testing.T, raw []byte) []string {
	t.Helper()
	var doc any
	require.NoError(t, json.Unmarshal(raw, &doc))
	var paths []string
	var walk func(v any, at string)
	walk = func(v any, at string) {
		switch v := v.(type) {
		case map[string]any:
			for key, value := range v {
				if key == "x-vexplain-withheld" {
					require.Equal(t, true, value, at)
					paths = append(paths, at)
					continue
				}
				walk(value, at+"/"+key)
			}
		case []any:
			for i, value := range v {
				walk(value, fmt.Sprintf("%s/%d", at, i))
			}
		}
	}
	walk(doc, "")
	slices.Sort(paths)
	return paths
}

// A Watch starts with a snapshot of every image that runs in scope. After it, an image whose presence changed comes
// again, whole, and an image that no workload in scope runs any more comes as a tombstone.
func TestASnapshotThenAnEventForEachChangedImageAndATombstoneForOneThatRunsNoMore(t *testing.T) {
	ns := newNamespace(t, nil, nil).Name
	digest := newDigest()
	first := pod{namespace: ns, name: appPod, node: nodeAMD64}.run(t, digest)
	sink := watch(t, newWatcher(t, nil), contextFor("vexplain-system", everything, ""))

	snapshot, ok := sink.inSnapshot(t, digest)
	require.True(t, ok, "the snapshot lists the image")
	require.Len(t, snapshot.Workloads, 1)

	second := pod{namespace: ns, name: otherAppPod, node: nodeARM64}.run(t, digest)
	changed := dataOf(t, sink.nextChange(t, digest, 0))
	require.Len(t, changed.Workloads, 2, "the event lists every workload that runs the image")

	deletePod(t, first)
	require.Len(t, dataOf(t, sink.nextChange(t, digest, 1)).Workloads, 1)
	deletePod(t, second)
	require.Equal(t, change{tombstone: digest}, sink.nextChange(t, digest, 2))
}

// The events name the containers of each pod, and a container that has no image ID yet is a Reference image that gives
// way to the image's digest once its pod reports one: the tombstone of the Reference image comes with the event of the
// digest.
func TestTheEventsNameTheContainersAndAPendingImageGivesWayToItsDigest(t *testing.T) {
	c, _ := startAPI(t)
	ns := newNamespace(t, nil, nil).Name
	digest := newDigest()
	// The image is this test's own, as the other tests leave pods in the cluster that no kubelet starts.
	image := repository + ":" + rand.String(6)
	starting := pod{namespace: ns, name: appPod, node: nodeAMD64, image: image}.create(t)
	reference := workloads.ReferenceDigest(image)
	sink := watch(t, newWatcher(t, nil), contextFor("vexplain-system", everything, ""))

	pending, ok := sink.inSnapshot(t, reference)
	require.True(t, ok, "the snapshot lists the image that has no digest yet")
	require.Equal(t, evidence.DigestKindReference, pending.DigestKind)
	require.Equal(t, appContainers, pending.Workloads[0].Pods[0].Containers)

	starting.Status = corev1.PodStatus{Phase: corev1.PodRunning, ContainerStatuses: []corev1.ContainerStatus{{
		Name: appContainer, Image: image, ImageID: repository + "@" + digest}}}
	require.NoError(t, c.Status().Update(t.Context(), starting))
	cached(t, starting)

	running := dataOf(t, sink.nextChange(t, digest, 0))
	require.Equal(t, "RepoDigest", running.DigestKind)
	require.Equal(t, appContainers, running.Workloads[0].Pods[0].Containers)
	require.Equal(t, change{tombstone: reference}, sink.nextChange(t, reference, 0))
}

// A record is about the image, by its digest, and its resources are the workloads that run it: a Deployment and a bare
// pod are each named, as the kinds of workload that the collector names.
func TestPresenceIsAboutTheImageAndNamesItsWorkloads(t *testing.T) {
	ns := newNamespace(t, nil, nil).Name
	d, rs := deployment(t, ns)
	digest := newDigest()
	pod{namespace: ns, name: webPod, node: nodeAMD64, owner: controlledBy(rs, "apps/v1", "ReplicaSet")}.run(t, digest)
	pod{namespace: ns, name: toolPod, node: nodeAMD64}.run(t, digest)
	sink := watch(t, newWatcher(t, nil), contextFor("vexplain-system", everything, ""))

	record, ok := sink.recordIn(digest)

	require.True(t, ok, "the initial records hold the image")
	require.Equal(t, collector.Ref{Group: "vexplain.bedag.ch", Kind: "Image", Name: digest}, record.Subject)
	require.ElementsMatch(t, []collector.Ref{
		{Group: "apps", Kind: deploymentKind.Kind, Namespace: ns, Name: d.Name},
		{Kind: podKind.Kind, Namespace: ns, Name: toolPod},
	}, record.Resources)
}

// A pod whose controller is of a kind that the collector doesn't name is a resource itself, and its workload, the
// controller, stays in the data.
func TestAPodOfAnotherControllerIsNamedItself(t *testing.T) {
	ns := newNamespace(t, nil, nil).Name
	rollout := &metav1.PartialObjectMetadata{ObjectMeta: metav1.ObjectMeta{Name: web, UID: "6f9619ff-8b86-4011-b42d-00c04fc964ff"}}
	digest := newDigest()
	pod{namespace: ns, name: webPod, node: nodeAMD64, owner: controlledBy(rollout, "example.com/v1", "Rollout")}.
		run(t, digest)
	sink := watch(t, newWatcher(t, nil), contextFor("vexplain-system", everything, ""))

	record, ok := sink.recordIn(digest)

	require.True(t, ok)
	require.Equal(t, []collector.Ref{{Kind: podKind.Kind, Namespace: ns, Name: webPod}}, record.Resources)
	data, _ := sink.inSnapshot(t, digest)
	require.Len(t, data.Workloads, 1)
	require.Equal(t, "Rollout", data.Workloads[0].Kind)
	require.Equal(t, "example.com", data.Workloads[0].APIGroup)
}

// A record names at most 4096 resources, in order, and the rest are left to the data.
func TestARecordNamesAtMostFourThousandNinetySixResources(t *testing.T) {
	refs := make([]collector.Ref, 0, 5000)
	for i := range 5000 {
		refs = append(refs, collector.Ref{Kind: podKind.Kind, Namespace: "team-a", Name: fmt.Sprintf("pod-%04d", 4999-i)})
	}

	bound := boundResources(refs)

	require.Len(t, bound, maxResources)
	require.Equal(t, "pod-0000", bound[0].Name)
	require.Equal(t, "pod-4095", bound[maxResources-1].Name)
}

// A change that leaves the presence of every image as it was, such as a new annotation on a pod, sends nothing.
func TestAChangeThatChangesNoImageSendsNothing(t *testing.T) {
	c, _ := startAPI(t)
	ns := newNamespace(t, nil, nil).Name
	digest := newDigest()
	running := pod{namespace: ns, name: appPod, node: nodeAMD64}.run(t, digest)
	sink := watch(t, newWatcher(t, nil), contextFor("vexplain-system", everything, ""))

	running.Annotations = map[string]string{"example.com/note": "seen"}
	require.NoError(t, c.Update(t.Context(), running))
	cached(t, running)

	require.Never(t, func() bool { return len(sink.changesAbout(digest)) > 0 }, quiet, tick)
}

// A namespace that the scope starts to exclude takes its pods out of presence: an image that only they ran comes as a
// tombstone.
func TestANamespaceThatTheScopeStartsToExcludeDropsOut(t *testing.T) {
	c, _ := startAPI(t)
	namespace := newNamespace(t, nil, nil)
	digest := newDigest()
	pod{namespace: namespace.Name, name: appPod, node: nodeAMD64}.run(t, digest)
	scope := json.RawMessage(`{"excludeNamespaces": {"matchLabels": {"vexplain": "off"}}}`)
	sink := watch(t, newWatcher(t, nil), contextFor("vexplain-system", scope, ""))
	_, ok := sink.inSnapshot(t, digest)
	require.True(t, ok)

	namespace.Labels = map[string]string{"vexplain": "off"}
	require.NoError(t, c.Update(t.Context(), namespace))

	require.Equal(t, change{tombstone: digest}, sink.nextChange(t, digest, 0))
}

// A pod can come before the ReplicaSet that runs it is adopted by a Deployment, and its workload is the ReplicaSet until
// then. The collector watches the ReplicaSets' owner references, so the image's workload becomes the Deployment.
func TestAReplicaSetThatADeploymentAdoptsMovesItsPodsToTheDeployment(t *testing.T) {
	c, _ := startAPI(t)
	ns := newNamespace(t, nil, nil).Name
	d, rs := deployment(t, ns)
	rs.OwnerReferences = nil
	require.NoError(t, c.Update(t.Context(), rs))
	cached(t, rs)
	digest := newDigest()
	pod{namespace: ns, name: webPod, node: nodeAMD64,
		owner: controlledBy(rs, "apps/v1", "ReplicaSet")}.run(t, digest)
	sink := watch(t, newWatcher(t, nil), contextFor("vexplain-system", everything, ""))
	snapshot, ok := sink.inSnapshot(t, digest)
	require.True(t, ok)
	require.Equal(t, "ReplicaSet", snapshot.Workloads[0].Kind)

	rs.OwnerReferences = []metav1.OwnerReference{*controlledBy(d, "apps/v1", "Deployment")}
	require.NoError(t, c.Update(t.Context(), rs))

	adopted := dataOf(t, sink.nextChange(t, digest, 0))
	require.Len(t, adopted.Workloads, 1)
	require.Equal(t, "Deployment", adopted.Workloads[0].Kind)
	require.Equal(t, string(d.UID), adopted.Workloads[0].UID)
}

// A change of a workload's own labels changes what the collector says of the images that the workload runs.
func TestAChangeOfAWorkloadsOwnLabelsSendsItsImagesAgain(t *testing.T) {
	ns := newNamespace(t, nil, nil).Name
	d, rs := deployment(t, ns)
	labelled(t, d, map[string]string{partOf: shop})
	digest := newDigest()
	pod{namespace: ns, name: webPod, node: nodeAMD64, owner: controlledBy(rs, "apps/v1", "ReplicaSet")}.
		run(t, digest)
	sink := watch(t, newWatcher(t, nil), contextFor("vexplain-system", everything, workloadAttribution))
	snapshot, ok := sink.inSnapshot(t, digest)
	require.True(t, ok)
	require.Equal(t, []evidence.KeyValue{{Key: partOf, Value: shop}}, snapshot.Workloads[0].Labels)

	labelled(t, d, map[string]string{partOf: "checkout"})

	changed := dataOf(t, sink.nextChange(t, digest, 0))
	require.Equal(t, []evidence.KeyValue{{Key: partOf, Value: "checkout"}}, changed.Workloads[0].Labels)
}

// stableBuilds waits until the Watches of w build no more, and returns how often they built: the informers replay what
// they hold to a new Watch, which may build once more after its snapshot.
func stableBuilds(t *testing.T, w *Watcher) int64 {
	t.Helper()
	var builds int64
	require.Eventually(t, func() bool {
		builds = w.builds.Load()
		time.Sleep(20 * settle)
		return w.builds.Load() == builds
	}, wait, tick)
	return builds
}

// The Deployment controller writes the replicas of a rollout into a ReplicaSet's annotations at every scale, and
// presence reads none of them: such a change builds nothing. A change of the ReplicaSet's labels does.
func TestAnAnnotationOfAReplicaSetBuildsNothingAndALabelDoes(t *testing.T) {
	c, _ := startAPI(t)
	ns := newNamespace(t, nil, nil).Name
	_, rs := deployment(t, ns)
	pod{namespace: ns, name: webPod, node: nodeAMD64, owner: controlledBy(rs, "apps/v1", "ReplicaSet")}.
		run(t, newDigest())
	w := newWatcher(t, nil)
	watch(t, w, contextFor("vexplain-system", everything, ""))
	builds := stableBuilds(t, w)

	rs.Annotations = map[string]string{"deployment.kubernetes.io/desired-replicas": "3"}
	require.NoError(t, c.Update(t.Context(), rs))
	cached(t, rs)
	require.Never(t, func() bool { return w.builds.Load() != builds }, quiet, tick, "an annotation builds nothing")

	labelled(t, rs, map[string]string{appLabel: web, "tier": "frontend"})
	require.Eventually(t, func() bool { return w.builds.Load() > builds }, wait, tick, "a label builds again")
}

// Each kind that the collector reads as metadata builds again on what presence reads of it, and on nothing else:
// a namespace's labels and annotations, a node's labels, and a workload's labels, owner references and UID. An object
// that was deleted and created again while the informer's watch was down comes as one update, with another UID.
func TestEachKindBuildsAgainOnWhatPresenceReadsOfIt(t *testing.T) {
	type part int
	const (
		labels part = iota
		annotations
		owners
		uid
	)
	before := &metav1.PartialObjectMetadata{ObjectMeta: metav1.ObjectMeta{
		Labels: map[string]string{appLabel: web}, Annotations: map[string]string{contactAnnotation: contact},
	}}
	changing := map[part]func(*metav1.PartialObjectMetadata){
		labels:      func(o *metav1.PartialObjectMetadata) { o.Labels = map[string]string{appLabel: "api"} },
		annotations: func(o *metav1.PartialObjectMetadata) { o.Annotations = map[string]string{contactAnnotation: "x"} },
		owners: func(o *metav1.PartialObjectMetadata) {
			o.OwnerReferences = []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "Deployment", Name: web, UID: "u"}}
		},
		uid: func(o *metav1.PartialObjectMetadata) { o.UID = "another" },
	}
	for _, tc := range []struct {
		kind    string
		changed func(old, updated any) bool
		builds  map[part]bool
	}{
		{"namespace", namespaceChanged, map[part]bool{labels: true, annotations: true}},
		{"node", nodeChanged, map[part]bool{labels: true}},
		{"workload", workloadChanged, map[part]bool{labels: true, owners: true, uid: true}},
	} {
		for changed, change := range changing {
			t.Run(fmt.Sprintf("%s/%d", tc.kind, changed), func(t *testing.T) {
				after := before.DeepCopy()
				change(after)
				require.Equal(t, tc.builds[changed], tc.changed(before, after))
			})
		}
	}
}

// A volume can hang for as long as it likes. The records of every workload go on, and the file catches up once the write
// returns.
func TestTheRecordsDontWaitForTheFile(t *testing.T) {
	_, informers := startAPI(t)
	ns, c := ownScope(t)
	cronJob := newCronJob(t, ns)
	digest := newDigest()
	cronJobPod(t, cronJob, 1, digest, corev1.PodSucceeded)
	path := newFile(t)
	last := OpenLastPods(path)
	logs := recordLogs(t)
	hangs, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	last.slow = time.Millisecond
	last.write = func(path string, state []byte) error {
		once.Do(func() {
			close(hangs)
			<-release
		})
		return writeFile(path, state)
	}
	save(t, last)
	returns := sync.OnceFunc(func() { close(release) })
	t.Cleanup(returns)
	buildWith(t, last, c)
	select {
	case <-hangs:
	case <-time.After(wait):
		require.FailNow(t, "Save wrote nothing")
	}

	sink := watch(t, NewWatcher(informers, Options{Settle: settle, LastPods: last}), c)

	_, ok := sink.inSnapshot(t, digest)
	require.True(t, ok)
	after := newDigest()
	_, next := cronJobPod(t, cronJob, 2, after, corev1.PodSucceeded)
	require.Equal(t, nightly, dataOf(t, sink.nextChange(t, after, 0)).Workloads[0].Name)
	require.Eventually(t, func() bool { return strings.Contains(logs.String(), "level=WARN") }, wait, tick,
		"a write that takes too long is logged")
	require.NoFileExists(t, path)

	returns()
	written(t, path, cronJob, next)
}

// latest returns the data of the last record about each image that the Watch sent, without those it deleted.
func (s *recordingSink) latest() map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	records := map[string]string{}
	for _, r := range s.snapshot {
		records[r.Subject.Name] = string(r.Data)
	}
	for _, ch := range s.changes {
		if ch.record != nil {
			records[ch.record.Subject.Name] = string(ch.record.Data)
		} else {
			delete(records, ch.tombstone)
		}
	}
	return records
}

// vexplain opens a new stream before the old one has ended, so two Watches read and write the kept pods at once.
func TestTwoWatchesShareTheKeptPods(t *testing.T) {
	_, informers := startAPI(t)
	ns, c := ownScope(t)
	cronJob := newCronJob(t, ns)
	path := newFile(t)
	last := OpenLastPods(path)
	save(t, last)
	w := NewWatcher(informers, Options{Settle: time.Millisecond, LastPods: last})
	one, other := watch(t, w, c), watch(t, w, c)

	var digest string
	var ran *corev1.Pod
	for n := range 10 {
		digest = newDigest()
		_, ran = cronJobPod(t, cronJob, n, digest, corev1.PodSucceeded)
		if n%2 == 0 {
			deletePod(t, ran)
		}
	}

	for _, sink := range []*recordingSink{one, other} {
		require.Eventually(t, func() bool {
			records := sink.latest()
			_, ok := records[digest]
			return ok && len(records) == 1
		}, wait, tick, "the image of the last run alone is left")
	}
	require.Equal(t, one.latest(), other.latest())
	written(t, path, cronJob, ran)
}

// installedRole returns the ClusterRole that the install binds to the collector's account, from the collector's file.
func installedRole(t *testing.T) *rbacv1.ClusterRole {
	t.Helper()
	file, err := os.Open("../../../../config/rbac/spoke-collectors/workloads.yaml")
	require.NoError(t, err)
	defer func() { _ = file.Close() }()
	documents := utilyaml.NewYAMLOrJSONDecoder(file, 4096)
	for {
		var role rbacv1.ClusterRole
		require.NoError(t, documents.Decode(&role), "the file holds no ClusterRole")
		if role.Kind == "ClusterRole" {
			return &role
		}
	}
}

// limitedWatcher returns a watcher that reads the API server of the tests through a cache of a user of its own, which
// holds the ClusterRole of the install, but the resource withheld, and nothing else. Its Watches wait a second for
// their informers. Where nothing is withheld, all of them sync, so they wait as long as a test does.
func limitedWatcher(t *testing.T, withheld string) *Watcher {
	t.Helper()
	c, _ := startAPI(t)
	name := "workloads-" + rand.String(6)
	user, err := api.env.AddUser(envtest.User{Name: name}, nil)
	require.NoError(t, err)
	role := &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: name}, Rules: installedRole(t).Rules}
	for i := range role.Rules {
		role.Rules[i].Resources = slices.DeleteFunc(role.Rules[i].Resources, func(r string) bool { return r == withheld })
	}
	role.Rules = slices.DeleteFunc(role.Rules, func(rule rbacv1.PolicyRule) bool { return len(rule.Resources) == 0 })
	binding := &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: role.Name},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: role.Name},
		Subjects:   []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: name}},
	}
	for _, obj := range []client.Object{role, binding} {
		require.NoError(t, c.Create(t.Context(), obj))
		t.Cleanup(func() { assert.NoError(t, client.IgnoreNotFound(c.Delete(context.Background(), obj))) })
	}
	limited, err := cache.New(user.Config(), CacheOptions())
	require.NoError(t, err)
	ctx, stop := context.WithCancel(context.Background())
	t.Cleanup(stop)
	go func() { _ = limited.Start(ctx) }()
	syncTimeout := time.Second
	if withheld == "" {
		syncTimeout = wait
	}
	return NewWatcher(limited, Options{Version: "0.1.0", Settle: settle, SyncTimeout: syncTimeout})
}

// A collector whose service account has the ClusterRole of the install, and nothing else, sends its snapshot, a
// Deployment's pod resolved through its ReplicaSet included: the role lacks nothing that the collector reads.
func TestAWatchNeedsNoMoreThanTheInstallsRole(t *testing.T) {
	ns := newNamespace(t, nil, nil).Name
	d, rs := deployment(t, ns)
	digest := newDigest()
	pod{namespace: ns, name: appPod, node: nodeAMD64, owner: controlledBy(rs, "apps/v1", "ReplicaSet")}.run(t, digest)

	sink := watch(t, limitedWatcher(t, ""), contextFor("vexplain-system", everything, ""))

	presence, ok := sink.inSnapshot(t, digest)
	require.True(t, ok, "the snapshot lists the image")
	require.Len(t, presence.Workloads, 1)
	require.Equal(t, d.Name, presence.Workloads[0].Name)
}

// A collector whose service account lacks a rule of the install's role can't list a kind, and the informer of that kind
// never syncs. The Watch waits for the informers for Options.SyncTimeout, and then fails with Unavailable, naming the
// kind, rather than never sending its snapshot while the collector's health check says SERVING.
func TestAWatchWhoseInformerNeverSyncsFailsWithUnavailable(t *testing.T) {
	w := limitedWatcher(t, "cronjobs")
	ctx, stop := context.WithCancel(context.Background())
	t.Cleanup(stop)

	done := make(chan error, 1)
	go func() {
		done <- w.Watch(ctx, collector.WatchRequest{Role: collector.RoleSpoke,
			Context: contextFor("vexplain-system", everything, "")}, newRecordingSink())
	}()

	select {
	case err := <-done:
		require.Equal(t, codes.Unavailable, status.Code(err), "%v", err)
		require.ErrorContains(t, err, "CronJob.batch")
	case <-time.After(wait):
		require.FailNow(t, "the Watch still waits for an informer that never syncs")
	}
}

// A context that the collector can't read fully is refused before the snapshot: a scope applied in part could report
// pods that it leaves out.
func TestAWatchRefusesAContextThatItCantRead(t *testing.T) {
	for name, c := range map[string]collector.Context{
		"a context without a cluster": func() collector.Context {
			c := contextFor("vexplain-system", everything, "")
			c.Cluster = ""
			return c
		}(),
		"a scope that isn't JSON": contextFor("vexplain-system", json.RawMessage(`{"includePods":`), ""),
		"a scope with a field that a scope lacks": contextFor("vexplain-system",
			json.RawMessage(`{"excludeNodes": {"matchLabels": {"pool": "gpu"}}}`), ""),
		"an empty exclude":            contextFor("vexplain-system", json.RawMessage(`{"excludePods": {}}`), ""),
		"allowlists that aren't JSON": contextFor("vexplain-system", everything, `{"namespaceLabels":`),
		"allowlists with a field that they lack": contextFor("vexplain-system", everything,
			`{"podAnnotations": ["contact"]}`),
	} {
		t.Run(name, func(t *testing.T) {
			sink := newRecordingSink()
			err := newWatcher(t, nil).Watch(t.Context(), collector.WatchRequest{Role: collector.RoleSpoke, Context: c}, sink)

			require.Equal(t, codes.InvalidArgument, status.Code(err), "%v", err)
			require.Empty(t, sink.snapshot)
			select {
			case <-sink.ended:
				require.Fail(t, "the initial records don't end")
			default:
			}
		})
	}
}

// vexplain_containers_without_digest counts, while a Watch runs, the containers in its scope whose images have no
// digest, by why, for the cluster that its context names. Once the Watch ends, the collector knows nothing about them,
// and the gauge says nothing.
func TestTheGaugeOfContainersWithoutADigestFollowsTheWatch(t *testing.T) {
	token := rand.String(6)
	ns := newNamespace(t, map[string]string{"run": token}, nil).Name
	tagged := pod{namespace: ns, name: taggedPod, node: nodeAMD64}.runReporting(t, byTag)
	withoutDigest := NewWithoutDigest()
	registry := prometheus.NewRegistry()
	require.NoError(t, registry.Register(withoutDigest))
	scope := json.RawMessage(`{"includeNamespaces": {"matchLabels": {"run": "` + token + `"}}}`)

	_, stop := startWatch(t, newWatcher(t, withoutDigest), contextFor("vexplain-system", scope, ""))

	require.NoError(t, testutil.GatherAndCompare(registry, strings.NewReader(`
# HELP vexplain_containers_without_digest The containers in scope whose image has no digest, which presence keeps as images without one, by the cluster that its context names and by why: Unparsable for an image ID that isn't a digest, Pending for a container that has no image ID yet.
# TYPE vexplain_containers_without_digest gauge
vexplain_containers_without_digest{cluster="cluster-a",reason="Pending"} 0
vexplain_containers_without_digest{cluster="cluster-a",reason="Unparsable"} 1
`), "vexplain_containers_without_digest"))

	// The container starts to report a digest.
	c, _ := startAPI(t)
	tagged.Status.ContainerStatuses[0].ImageID = repository + "@" + newDigest()
	require.NoError(t, c.Status().Update(t.Context(), tagged))
	require.Eventually(t, func() bool { return gaugeValue(t, registry, reasonUnparsable) == 0 }, wait, tick)

	stop()
	count, err := testutil.GatherAndCount(registry, "vexplain_containers_without_digest")
	require.NoError(t, err)
	require.Zero(t, count, "no series once the Watch has ended")
	require.NoError(t, client.IgnoreNotFound(c.Delete(context.Background(), tagged)))
}

// vexplain_cronjobs_without_image counts the CronJobs in the scope of which no run is known whose images all have an
// ID: they have no findings, which would read as clean. The log names each once.
func TestACronJobWithoutACompletePodIsCounted(t *testing.T) {
	ns, c := ownScope(t)
	newCronJobNamed(t, ns, "never-ran", false)
	newCronJobNamed(t, ns, "suspended", true)
	half := newCronJobNamed(t, ns, "half", false)
	job := newJob(t, ns, "half-00000001", controlledBy(half, batchVersion, cronJobKind.Kind))
	incomplete := pod{namespace: ns, name: job.Name + "-x2k4p", node: nodeAMD64,
		owner: controlledBy(job, batchVersion, jobKind.Kind), sidecar: repository + "-proxy:1.0"}.create(t)
	known, kept := newDigest(), newDigest()
	report(t, incomplete, corev1.PodPending, known, "")
	cronJobPod(t, newCronJob(t, ns), 1, kept, corev1.PodSucceeded)
	newCronJob(t, newNamespace(t, nil, nil).Name)
	withoutImage := NewWithoutDigest()
	registry := prometheus.NewRegistry()
	require.NoError(t, registry.Register(withoutImage))
	logs := recordLogs(t)
	expect := func() {
		t.Helper()
		require.NoError(t, testutil.GatherAndCompare(registry, strings.NewReader(`
# HELP vexplain_cronjobs_without_image The CronJobs in the namespaces in scope of which no run is known whose images all have an ID, by the cluster that its context names. They have no findings.
# TYPE vexplain_cronjobs_without_image gauge
vexplain_cronjobs_without_image{cluster="cluster-a"} 3
`), "vexplain_cronjobs_without_image"))
	}

	sink, stop := startWatch(t, newWatcher(t, withoutImage), c)

	expect()
	require.Contains(t, sink.latest(), known, "what the pod says counts while it exists")
	require.Contains(t, sink.latest(), kept)
	deletePod(t, incomplete)
	require.Eventually(t, func() bool { _, ok := sink.latest()[known]; return !ok }, wait, tick)
	expect()

	stop()
	count, err := testutil.GatherAndCount(registry, "vexplain_cronjobs_without_image")
	require.NoError(t, err)
	require.Zero(t, count, "no series once the Watch has ended")
	require.Equal(t, 3, strings.Count(logs.String(), "so it has no findings"), "each is named once: %s", logs)
	for _, name := range []string{"never-ran", "suspended", "half"} {
		require.Contains(t, logs.String(), "cronjob="+ns+"/"+name)
	}
}

// gaugeValue returns the value of vexplain_containers_without_digest for the cluster of the tests and the reason, or -1
// when the registry has no such series.
func gaugeValue(t *testing.T, registry *prometheus.Registry, reason string) float64 {
	t.Helper()
	families, err := registry.Gather()
	require.NoError(t, err)
	for _, family := range families {
		if family.GetName() != "vexplain_containers_without_digest" {
			continue
		}
		for _, m := range family.GetMetric() {
			if labelValue(m, "cluster") == cluster && labelValue(m, "reason") == reason {
				return m.GetGauge().GetValue()
			}
		}
	}
	return -1
}

// labelValue returns the value of the metric's label of the name, or "".
func labelValue(m *dto.Metric, name string) string {
	for _, label := range m.GetLabel() {
		if label.GetName() == name {
			return label.GetValue()
		}
	}
	return ""
}

// A cut of the resources is logged once for each put of the record: the digest and the two counts.
func TestACutOfTheResourcesIsLoggedOncePerPut(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	sink := newRecordingSink()
	b := built{data: []byte(`{}`), resources: make([]collector.Ref, maxResources), running: maxResources + 5}

	require.NoError(t, put(sink, "sha256:abc", b))
	require.NoError(t, put(sink, "sha256:def", built{data: []byte(`{}`), resources: make([]collector.Ref, 1), running: 1}))

	require.Equal(t, 1, strings.Count(logs.String(), "level=WARN"), "only the cut put logs")
	require.Contains(t, logs.String(), "image=sha256:abc")
	require.Contains(t, logs.String(), "workloads=4101")
	require.Contains(t, logs.String(), "named=4096")
}
