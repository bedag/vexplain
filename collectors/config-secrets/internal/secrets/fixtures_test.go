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

package secrets

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	utilrand "k8s.io/apimachinery/pkg/util/rand"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/bedag/vexplain/sdk/collector"
)

// The tests run the collector against an API server of envtest, through a cache of informers of its own, as the
// collector's main runs it against its cluster. No controller runs: a test creates what a controller would, such as a
// Deployment's ReplicaSet and a CronJob's Job, with the owner references that it would set. Each test makes namespaces
// of its own, and reads only what the collector says about their ConfigMaps.

const (
	// wait bounds how long a test waits for what must happen, and tick is how often it looks.
	wait = 20 * time.Second
	tick = 20 * time.Millisecond
	// settle is how long the watchers of the tests wait for more changes after one: short, so that a test sees a change
	// within a moment.
	settle = 10 * time.Millisecond

	// cluster is the cluster that the context of the tests names, and operatorNamespace the namespace of vexplain.
	cluster, operatorNamespace = "cluster-a", "vexplain-system"
	// taskLabel is the label of vexplain's own pods, as vexplain's context names it.
	taskLabel = "vexplain.bedag.ch/task"
	// image is what the containers of the tests run.
	image = "artifacts.example/team-a/app:1.0"
	// appConfig is the ConfigMap that most tests look at.
	appConfig = "app-config"
	// The keys of the tests: dbPassword and dbPass are named like a credential, and logLevel and awsKey aren't.
	dbPassword, dbPass, logLevel, awsKey = "DB_PASSWORD", "DB_PASS", "log_level", "AWS_KEY"
	// The values of the tests that hold no credential.
	notSet, info = "not-set", "info"
	// awsRule is the ID of gitleaks' rule that finds an AWS access key ID, and genericRule of its rule that finds a
	// credential where a name such as key is assigned it.
	awsRule, genericRule = "aws-access-token", "generic-api-key"
	// The API groups and the kinds of the workloads of the tests, and web the name of the Deployment of most.
	apps, batch                      = "apps", "batch"
	deployment, statefulSet, cronJob = "Deployment", "StatefulSet", "CronJob"
	web                              = "web"
)

// api is the API server of the tests, with a direct client and the cache that the watchers read through. It starts
// when the first test needs it, and TestMain stops it.
var api struct {
	once      sync.Once
	env       *envtest.Environment
	client    client.Client
	informers cache.Cache
	stop      context.CancelFunc
	err       error
}

func TestMain(m *testing.M) {
	code := m.Run()
	if api.stop != nil {
		api.stop()
	}
	if api.env != nil {
		if err := api.env.Stop(); err != nil {
			fmt.Fprintln(os.Stderr, "stopping the API server:", err)
			code = 1
		}
	}
	os.Exit(code)
}

// startAPI returns a client of the API server, and the cache of informers that reads it, which it starts once.
func startAPI(t *testing.T) (client.Client, cache.Cache) {
	t.Helper()
	api.once.Do(func() {
		api.env = &envtest.Environment{BinaryAssetsDirectory: assetsDirectory()}
		cfg, err := api.env.Start()
		if err != nil {
			api.err = err
			return
		}
		if api.client, err = client.New(cfg, client.Options{Scheme: clientgoscheme.Scheme}); err != nil {
			api.err = err
			return
		}
		if api.informers, err = cache.New(cfg, CacheOptions()); err != nil {
			api.err = err
			return
		}
		ctx, stop := context.WithCancel(context.Background())
		api.stop = stop
		go func() { _ = api.informers.Start(ctx) }()
	})
	require.NoError(t, api.err,
		"start the API server: KUBEBUILDER_ASSETS names its binaries, which `make setup-envtest` fetches")
	return api.client, api.informers
}

// assetsDirectory is where the binaries of the API server are when KUBEBUILDER_ASSETS, which `make test` sets, is
// not: the repository's bin/k8s, which `make setup-envtest` fills. The tests then also run from an editor.
func assetsDirectory() string {
	if os.Getenv("KUBEBUILDER_ASSETS") != "" {
		return ""
	}
	root := filepath.Join("..", "..", "..", "..", "bin", "k8s")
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

// newWatcher returns a watcher of the tests, which reads the cache of the API server.
func newWatcher(t *testing.T) *Watcher {
	t.Helper()
	_, informers := startAPI(t)
	return NewWatcher(informers, Options{Version: "0.1.0", Settle: settle})
}

// credential returns a value in the format of an AWS access key ID, built at run time from random characters, so that
// no credential-like text sits in the repository: the prefix, and 16 characters of A to Z and 2 to 7.
func credential(t *testing.T) string {
	t.Helper()
	return "AKIA" + random(t, 16, runes('A', 'Z'), runes('2', '7'))
}

// randomValue returns 24 random characters, a value that gitleaks' generic rule takes for a credential where a name
// such as key is assigned it: digits and consonants that spell none of the words by which the rule lets a value pass,
// such as data or http.
func randomValue(t *testing.T) string {
	t.Helper()
	return random(t, 24, []byte("2346789bcdfgjkqrwzBCDFGJKQRWZ"))
}

// runes returns the characters from first to last.
func runes(first, last byte) []byte {
	var out []byte
	for c := first; c <= last; c++ {
		out = append(out, c)
	}
	return out
}

// random returns n distinct characters of the alphabets, in an order that crypto/rand shuffles. They are distinct so
// that the value's entropy is above the threshold of gitleaks' rules whatever the draw: characters picked one by one
// repeat often enough, about once in ten thousand draws, for a rule to skip the value.
func random(t *testing.T, n int, alphabets ...[]byte) string {
	t.Helper()
	alphabet := slices.Concat(alphabets...)
	require.LessOrEqual(t, n, len(alphabet))
	for i := len(alphabet) - 1; i > 0; i-- {
		j, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		require.NoError(t, err)
		alphabet[i], alphabet[j.Int64()] = alphabet[j.Int64()], alphabet[i]
	}
	return string(alphabet[:n])
}

// newNamespace creates a namespace with a name of its own and the labels, deletes it when the test ends, and returns
// its name once the cache holds it.
func newNamespace(t *testing.T, labels map[string]string) string {
	t.Helper()
	c, _ := startAPI(t)
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "team-" + utilrand.String(6), Labels: labels}}
	require.NoError(t, c.Create(t.Context(), ns))
	t.Cleanup(func() { assert.NoError(t, client.IgnoreNotFound(c.Delete(context.Background(), ns))) })
	cached(t, ns)
	return ns.Name
}

// create creates each object, and returns once the cache holds those of the kinds that the collector reads.
func create(t *testing.T, objs ...client.Object) {
	t.Helper()
	c, _ := startAPI(t)
	for _, obj := range objs {
		require.NoError(t, c.Create(t.Context(), obj))
		cached(t, obj)
	}
}

// update writes obj, and returns once the cache holds it.
func update(t *testing.T, obj client.Object) {
	t.Helper()
	c, _ := startAPI(t)
	require.NoError(t, c.Update(t.Context(), obj))
	cached(t, obj)
}

// remove deletes obj at once, and returns once the cache no longer holds it.
func remove(t *testing.T, obj client.Object) {
	t.Helper()
	c, informers := startAPI(t)
	require.NoError(t, c.Delete(t.Context(), obj, client.GracePeriodSeconds(0)))
	into := cachedForm(t, obj)
	require.Eventually(t, func() bool {
		return apierrors.IsNotFound(informers.Get(t.Context(), client.ObjectKeyFromObject(obj), into))
	}, wait, tick, "the cache lets go of %s", client.ObjectKeyFromObject(obj))
}

// cachedForm returns an empty object of obj's kind as the collector reads it: ConfigMaps and pods whole, and
// namespaces, ReplicaSets and Jobs as metadata. It is nil for a kind that the collector doesn't read.
func cachedForm(t *testing.T, obj client.Object) client.Object {
	t.Helper()
	switch obj.(type) {
	case *corev1.ConfigMap:
		return &corev1.ConfigMap{}
	case *corev1.Pod:
		return &corev1.Pod{}
	case *corev1.Namespace, *appsv1.ReplicaSet, *batchv1.Job:
		gvk, err := api.client.GroupVersionKindFor(obj)
		require.NoError(t, err)
		metadata := &metav1.PartialObjectMetadata{}
		metadata.SetGroupVersionKind(gvk)
		return metadata
	}
	return nil
}

// cached waits until the cache holds obj as the API server last returned it, when the collector reads its kind.
func cached(t *testing.T, obj client.Object) {
	t.Helper()
	_, informers := startAPI(t)
	into := cachedForm(t, obj)
	if into == nil {
		return
	}
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		if assert.NoError(c, informers.Get(t.Context(), client.ObjectKeyFromObject(obj), into)) {
			assert.Equal(c, obj.GetResourceVersion(), into.GetResourceVersion())
		}
	}, wait, tick, "the cache holds %s", client.ObjectKeyFromObject(obj))
}

// configMap returns a ConfigMap of the namespace with data.
func configMap(namespace, name string, data map[string]string) *corev1.ConfigMap {
	return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name}, Data: data}
}

// podSpec returns the spec of a pod whose one container runs image, changed by each change.
func podSpec(changes ...func(*corev1.PodSpec)) corev1.PodSpec {
	spec := corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: image}}}
	for _, change := range changes {
		change(&spec)
	}
	return spec
}

// readsKey has the pod's container read the key of appConfig through env.
func readsKey(key string) func(*corev1.PodSpec) {
	return func(spec *corev1.PodSpec) {
		spec.Containers[0].Env = append(spec.Containers[0].Env, corev1.EnvVar{
			Name: "FROM_CONFIG",
			ValueFrom: &corev1.EnvVarSource{ConfigMapKeyRef: &corev1.ConfigMapKeySelector{
				LocalObjectReference: corev1.LocalObjectReference{Name: appConfig}, Key: key,
			}},
		})
	}
}

// readsAll has the pod's container read every key of appConfig through envFrom.
func readsAll() func(*corev1.PodSpec) {
	return func(spec *corev1.PodSpec) {
		spec.Containers[0].EnvFrom = append(spec.Containers[0].EnvFrom, corev1.EnvFromSource{
			ConfigMapRef: &corev1.ConfigMapEnvSource{LocalObjectReference: corev1.LocalObjectReference{Name: appConfig}},
		})
	}
}

// mountsProjected has the pod mount every key of appConfig through a projected volume.
func mountsProjected() func(*corev1.PodSpec) {
	return func(spec *corev1.PodSpec) {
		spec.Volumes = append(spec.Volumes, corev1.Volume{Name: "projected", VolumeSource: corev1.VolumeSource{
			Projected: &corev1.ProjectedVolumeSource{Sources: []corev1.VolumeProjection{{
				ConfigMap: &corev1.ConfigMapProjection{LocalObjectReference: corev1.LocalObjectReference{Name: appConfig}},
			}}},
		}})
	}
}

// mountsKey has the pod mount the key of appConfig alone through a ConfigMap volume.
func mountsKey(key string) func(*corev1.PodSpec) {
	return func(spec *corev1.PodSpec) {
		spec.Volumes = append(spec.Volumes, corev1.Volume{Name: "config", VolumeSource: corev1.VolumeSource{
			ConfigMap: &corev1.ConfigMapVolumeSource{
				LocalObjectReference: corev1.LocalObjectReference{Name: appConfig},
				Items:                []corev1.KeyToPath{{Key: key, Path: "value"}},
			},
		}})
	}
}

// controlledBy is an owner reference to obj, of the kind in apiVersion, as its controller.
func controlledBy(obj client.Object, apiVersion, kind string) metav1.OwnerReference {
	return metav1.OwnerReference{APIVersion: apiVersion, Kind: kind, Name: obj.GetName(), UID: obj.GetUID(),
		Controller: ptr.To(true)}
}

// pod returns a pod of the namespace with the spec, its labels, and the owner as its controller when one is given.
func pod(namespace, name string, labels map[string]string, spec corev1.PodSpec,
	owners ...metav1.OwnerReference) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name, Labels: labels, OwnerReferences: owners},
		Spec:       spec,
	}
}

// selected are the labels by which a workload of the tests selects its pods.
func selected(name string) map[string]string { return map[string]string{"app": name} }

// deploymentPod creates a Deployment, its ReplicaSet and a pod of it with the spec, as the Deployment's controller
// would.
func deploymentPod(t *testing.T, namespace, name string, spec corev1.PodSpec) {
	t.Helper()
	template := corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: selected(name)}, Spec: spec}
	d := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
		Spec:       appsv1.DeploymentSpec{Selector: &metav1.LabelSelector{MatchLabels: selected(name)}, Template: template},
	}
	create(t, d)
	rs := &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name + "-5d8f9",
			OwnerReferences: []metav1.OwnerReference{controlledBy(d, "apps/v1", deployment)}},
		Spec: appsv1.ReplicaSetSpec{Selector: &metav1.LabelSelector{MatchLabels: selected(name)}, Template: template},
	}
	create(t, rs)
	create(t, pod(namespace, name+"-5d8f9-x2k4p", selected(name), spec, controlledBy(rs, "apps/v1", "ReplicaSet")))
}

// statefulSetPod creates a StatefulSet and its first pod with the spec, as its controller would.
func statefulSetPod(t *testing.T, namespace, name string, spec corev1.PodSpec) {
	t.Helper()
	s := &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
		Spec: appsv1.StatefulSetSpec{
			ServiceName: name, Selector: &metav1.LabelSelector{MatchLabels: selected(name)},
			Template: corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: selected(name)}, Spec: spec},
		},
	}
	create(t, s)
	create(t, pod(namespace, name+"-0", selected(name), spec, controlledBy(s, "apps/v1", statefulSet)))
}

// cronJobPod creates a CronJob, a Job of it and the Job's pod with the spec, as their controllers would.
func cronJobPod(t *testing.T, namespace, name string, spec corev1.PodSpec) {
	t.Helper()
	spec.RestartPolicy = corev1.RestartPolicyNever
	template := corev1.PodTemplateSpec{Spec: spec}
	cj := &batchv1.CronJob{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
		Spec: batchv1.CronJobSpec{Schedule: "0 * * * *",
			JobTemplate: batchv1.JobTemplateSpec{Spec: batchv1.JobSpec{Template: template}}},
	}
	create(t, cj)
	job := &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name + "-29000000",
			OwnerReferences: []metav1.OwnerReference{controlledBy(cj, "batch/v1", cronJob)}},
		Spec: batchv1.JobSpec{Template: template},
	}
	create(t, job)
	create(t, pod(namespace, job.Name+"-q7w2k", nil, spec, controlledBy(job, "batch/v1", "Job")))
}

// everything is the scope that selects every pod, as the context carries it.
var everything = json.RawMessage(`{}`)

// contextWith is the context of a Watch with the scope, for vexplain in operatorNamespace.
func contextWith(scope json.RawMessage) collector.Context {
	return collector.Context{Cluster: cluster, OperatorNamespace: operatorNamespace, OwnPodLabel: taskLabel, Scope: scope}
}

// recordingSink is the sink of a Watch of the tests. It records what the Watch sends, checks each record as the SDK's
// checker does, and closes ended at Synced. refuse, when set, picks the records that it refuses as too large, as the
// SDK refuses a record larger than vexplain takes.
type recordingSink struct {
	mu        sync.Mutex
	snapshot  []collector.Record
	changes   []change
	ended     chan struct{}
	endedOnce sync.Once
	problems  []string
	checker   *collector.Checker
	refuse    func(collector.Record) bool
}

// change is a record or a deletion after the initial records.
type change struct {
	record  *collector.Record
	deleted *types.NamespacedName // the ConfigMap whose record was deleted
}

func newRecordingSink() *recordingSink {
	checker, err := collector.NewChecker((&Watcher{}).Capabilities().Produces)
	if err != nil {
		panic(err)
	}
	return &recordingSink{ended: make(chan struct{}), checker: checker}
}

func (s *recordingSink) Put(r collector.Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checker.Check(r); err != nil {
		s.problems = append(s.problems, fmt.Sprintf("the record about %s is refused: %v", r.Subject.Name, err))
	}
	if s.refuse != nil && s.refuse(r) {
		return collector.ErrTooLarge
	}
	select {
	case <-s.ended:
		s.changes = append(s.changes, change{record: &r})
	default:
		s.snapshot = append(s.snapshot, r)
	}
	return nil
}

func (s *recordingSink) Delete(evidenceType string, about collector.Ref) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if evidenceType != Type || about.GroupKind() != configMapKind {
		s.problems = append(s.problems, fmt.Sprintf("a deletion of %s about %s", evidenceType, about.Name))
	}
	s.changes = append(s.changes, change{deleted: &types.NamespacedName{Namespace: about.Namespace, Name: about.Name}})
	return nil
}

func (s *recordingSink) Synced() error {
	s.endedOnce.Do(func() { close(s.ended) })
	return nil
}

func (s *recordingSink) FeedChanged(collector.Feed, ...collector.Ref) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.problems = append(s.problems, "the collector sent FeedChanged, and it has no feed of its own")
	return nil
}

// watch runs a Watch of w with the context and sink until the test ends, and returns once its initial records have
// ended. The test fails when the Watch returns before, or with anything but the end of its context, or when the sink
// recorded a problem.
func watch(t *testing.T, w *Watcher, c collector.Context, sink *recordingSink) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	// done closes when the Watch has returned, with what it returned in err.
	var err error
	done := make(chan struct{})
	go func() {
		defer close(done)
		err = w.Watch(ctx, collector.WatchRequest{Role: collector.RoleSpoke, Context: c}, sink)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
			assert.ErrorIs(t, err, context.Canceled, "the Watch ends with its context")
		case <-time.After(wait):
			assert.Fail(t, "the Watch didn't end with its context")
		}
		sink.mu.Lock()
		defer sink.mu.Unlock()
		assert.Empty(t, sink.problems)
	})
	select {
	case <-sink.ended:
	case <-done:
		require.FailNow(t, "the Watch ended before its initial records", "%v", err)
	case <-time.After(wait):
		require.FailNow(t, "the Watch sent no Synced")
	}
}

// watchAll runs a Watch of a new watcher over everything, and returns its sink once its initial records have ended.
func watchAll(t *testing.T) *recordingSink {
	t.Helper()
	sink := newRecordingSink()
	watch(t, newWatcher(t), contextWith(everything), sink)
	return sink
}

// about names the ConfigMap name of namespace.
func about(namespace, name string) types.NamespacedName {
	return types.NamespacedName{Namespace: namespace, Name: name}
}

// inSnapshot returns the record of the initial records that is about the ConfigMap, and false when there is none.
func (s *recordingSink) inSnapshot(cm types.NamespacedName) (collector.Record, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.snapshot {
		if r.Subject == configMapRef(cm) {
			return r, true
		}
	}
	return collector.Record{}, false
}

// snapshotOf returns the record of the initial records that is about the ConfigMap, and fails the test when there is
// none.
func (s *recordingSink) snapshotOf(t *testing.T, cm types.NamespacedName) collector.Record {
	t.Helper()
	r, ok := s.inSnapshot(cm)
	require.True(t, ok, "the initial records hold one about %s", cm)
	return r
}

// changesAbout returns the changes about the ConfigMap, in order.
func (s *recordingSink) changesAbout(cm types.NamespacedName) []change {
	s.mu.Lock()
	defer s.mu.Unlock()
	var found []change
	for _, ch := range s.changes {
		if (ch.deleted != nil && *ch.deleted == cm) || (ch.record != nil && ch.record.Subject == configMapRef(cm)) {
			found = append(found, ch)
		}
	}
	return found
}

// nextChange waits for the change about the ConfigMap that follows the n changes about it so far, and returns it.
func (s *recordingSink) nextChange(t *testing.T, cm types.NamespacedName, n int) change {
	t.Helper()
	require.Eventually(t, func() bool { return len(s.changesAbout(cm)) > n }, wait, tick, "a change about %s", cm)
	return s.changesAbout(cm)[n]
}

// secretsOf returns the data of a record.
func secretsOf(t *testing.T, r collector.Record) ConfigSecrets {
	t.Helper()
	var data ConfigSecrets
	require.NoError(t, json.Unmarshal(r.Data, &data))
	return data
}

// changedRecord returns the record of a change, and fails the test when the change is a deletion.
func changedRecord(t *testing.T, ch change) collector.Record {
	t.Helper()
	require.NotNil(t, ch.record, "the change is a record, not a deletion")
	return *ch.record
}
