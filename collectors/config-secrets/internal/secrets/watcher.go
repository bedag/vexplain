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

// Package secrets is the config-secrets collector: it reports, for each ConfigMap of its cluster, the keys that look
// like credentials and the workloads that read them, one record of Type about each ConfigMap. A key looks like a
// credential when a rule of gitleaks' default configuration matches its value, or when its name alone looks like a
// credential's. The built-in view role reads ConfigMaps but not Secrets, which is why a credential in a ConfigMap is
// exposed.
//
// No value leaves Detect: the cache of the collector keeps, in place of each value, the IDs of the rules that matched
// it, and of each pod its references to ConfigMaps alone, so that no value, nor an environment variable's, reaches a
// record, a log, an error or a metric.
//
// gitleaks scans each value with its key, as one assignment, key=value: its rules that look for a credential where a
// name such as key, token or secret is assigned it read a ConfigMap's key as they read a line of a file.
//
// It applies the scope that vexplain's context gives each Watch: a ConfigMap is in scope when the namespace selectors
// select its namespace, since a ConfigMap has no pod labels, and a pod reads it when the scope selects the pod and the
// pod isn't one of vexplain's own.
package secrets

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	toolscache "k8s.io/client-go/tools/cache"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/bedag/vexplain/sdk/collector"
	"github.com/bedag/vexplain/sdk/evidence"
	"github.com/bedag/vexplain/sdk/scope"
	"github.com/bedag/vexplain/sdk/workloads"
)

const (
	// collectorName is the name that GetInfo reports.
	collectorName = "config-secrets"
	// defaultSettle is how long a Watch waits after a change for more, when Options don't say: the changes of a
	// rollout come in bursts, and one build serves a burst.
	defaultSettle = time.Second
	// defaultSyncTimeout is how long a Watch waits for the informers to sync, when Options don't say. The first list
	// of a large cluster's ConfigMaps takes seconds, and gitleaks scans each of their values.
	defaultSyncTimeout = time.Minute
	// maxResources is the most resources that a record names, which the SDK's checker refuses to exceed.
	maxResources = 4096
	// everyKey stands for every key of a ConfigMap in an access: a ConfigMap's key is never empty.
	everyKey = ""
)

// settingsSchema is the schema of the collector's settings: it has none. What it reports follows vexplain's context
// alone.
const settingsSchema = `{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "description": "The config-secrets collector has no settings: what it reports follows vexplain's scope.",
  "type": "object",
  "additionalProperties": false
}`

// The kinds that the collector reads, in the version that it reads them in. It reads namespaces, ReplicaSets and Jobs
// as metadata: their labels and owner references are all it needs, and workloads.ResolveOwner reads ReplicaSets and
// Jobs as metadata too.
var (
	configMapKind  = schema.GroupKind{Kind: "ConfigMap"}
	podKind        = corev1.SchemeGroupVersion.WithKind("Pod")
	namespaceKind  = corev1.SchemeGroupVersion.WithKind("Namespace")
	replicaSetKind = appsv1.SchemeGroupVersion.WithKind("ReplicaSet")
	jobKind        = batchv1.SchemeGroupVersion.WithKind("Job")
)

// listAndWatch are the verbs that an informer needs: it lists, and then watches.
var listAndWatch = []string{"list", "watch"}

// permissions are what the collector reads in the whole cluster: the ConfigMaps and the pods, and the namespaces,
// whose labels the scope selects by, and the ReplicaSets and Jobs that workloads.ResolveOwner looks through, as
// metadata. It reads no other kind, and writes nothing.
var permissions = []collector.Permission{
	{APIGroups: []string{corev1.GroupName}, Resources: []string{"configmaps", "pods"},
		Verbs: append([]string{"get"}, listAndWatch...)},
	{APIGroups: []string{corev1.GroupName}, Resources: []string{"namespaces"}, Verbs: listAndWatch},
	{APIGroups: []string{appsv1.GroupName}, Resources: []string{"replicasets"}, Verbs: listAndWatch},
	{APIGroups: []string{batchv1.GroupName}, Resources: []string{"jobs"}, Verbs: listAndWatch},
}

// Options configure a Watcher.
type Options struct {
	// Version is the version that GetInfo reports.
	Version string
	// Settle is how long a Watch waits after a change for more before it builds the records again. Zero means a
	// second.
	Settle time.Duration
	// SyncTimeout is how long a Watch waits for the informers to sync before its first build. Zero means a minute.
	SyncTimeout time.Duration
}

// Watcher is the config-secrets collector. It reads the cluster through informers that it shares between its
// Watches, and each Watch applies its own context.
type Watcher struct {
	informers cache.Cache
	opts      Options
}

// NewWatcher returns the collector, which reads the cluster through informers of a cache with CacheOptions.
func NewWatcher(informers cache.Cache, opts Options) *Watcher {
	if opts.Settle == 0 {
		opts.Settle = defaultSettle
	}
	if opts.SyncTimeout == 0 {
		opts.SyncTimeout = defaultSyncTimeout
	}
	return &Watcher{informers: informers, opts: opts}
}

// CacheOptions are the options of the cache that a Watcher reads. Its transform scans each ConfigMap's values as they
// arrive and keeps what Detect found in their place, keeps of each pod its references to ConfigMaps, and drops the
// managed fields of every other object.
func CacheOptions() cache.Options {
	return cache.Options{Scheme: clientgoscheme.Scheme, DefaultTransform: transform}
}

// transform keeps what the collector reads of a ConfigMap or a pod, and strips the managed fields of any other object.
// It leaves alone what isn't an object, such as the tombstone of a deletion. client-go can apply it twice to one
// object, as when a watch-list hands the objects that it streamed, transformed, to the informer's Replace, so each of
// its parts gives back what it returned.
func transform(obj any) (any, error) {
	switch o := obj.(type) {
	case *corev1.ConfigMap:
		return scanned(o), nil
	case *corev1.Pod:
		return trimPod(o), nil
	}
	return cache.TransformStripManagedFields()(obj)
}

// scannedMark is the annotation by which scanned marks what it returned. The API server refuses the key, which holds
// a space, on every object, so a ConfigMap that the API server sends never carries it: no one can have a ConfigMap
// pass for scanned.
const scannedMark = "config-secrets scanned"

// scanned keeps what the collector reads of a ConfigMap: what the informers need of its metadata; in place of each
// value of data, the IDs of the rules that Detect finds in it with its key, joined by commas; and the keys of
// binaryData without their values, which the collector doesn't read. So the cache holds no value, and gitleaks scans a
// value once, when it arrives, however many builds read it. A ConfigMap that it returned, which scannedMark marks, it
// gives back as it is: scanned again, the IDs would read as values that match no rule.
func scanned(cm *corev1.ConfigMap) *corev1.ConfigMap {
	if _, done := cm.Annotations[scannedMark]; done {
		return cm
	}
	out := &corev1.ConfigMap{
		TypeMeta: cm.TypeMeta,
		ObjectMeta: metav1.ObjectMeta{
			Name: cm.Name, Namespace: cm.Namespace, UID: cm.UID, ResourceVersion: cm.ResourceVersion,
			Generation: cm.Generation, Annotations: map[string]string{scannedMark: ""},
		},
		Data: make(map[string]string, len(cm.Data)),
	}
	for key, value := range cm.Data {
		// The key goes with its value, as an assignment: gitleaks' generic rule finds a credential only where a name
		// such as key, token or secret is assigned it, and a value alone, such as ENCRYPTION_KEY's, would pass as clean.
		out.Data[key] = strings.Join(Detect(key+"="+value), ",")
	}
	if len(cm.BinaryData) > 0 {
		out.BinaryData = make(map[string][]byte, len(cm.BinaryData))
		for key := range cm.BinaryData {
			out.BinaryData[key] = nil
		}
	}
	return out
}

// trimPod keeps what the collector reads of a pod: what the informers need of its metadata, its labels, which the
// scope selects it by, and its owner references and whether it is a mirror pod, which say its workload; and its
// references to ConfigMaps: in one container, the variables of every container's env that take a key of a ConfigMap,
// and the sources of their envFrom that take a ConfigMap whole, and the volumes that mount ConfigMaps, directly or in a
// projection. Nothing else stays, an environment variable's value least of all.
func trimPod(pod *corev1.Pod) *corev1.Pod {
	trimmed := &corev1.Pod{
		TypeMeta: pod.TypeMeta,
		ObjectMeta: metav1.ObjectMeta{
			Name: pod.Name, Namespace: pod.Namespace, UID: pod.UID, ResourceVersion: pod.ResourceVersion,
			Generation: pod.Generation, Labels: pod.Labels, OwnerReferences: pod.OwnerReferences,
		},
	}
	if mirror, ok := pod.Annotations[corev1.MirrorPodAnnotationKey]; ok {
		trimmed.Annotations = map[string]string{corev1.MirrorPodAnnotationKey: mirror}
	}
	var refs corev1.Container
	keep := func(env []corev1.EnvVar, envFrom []corev1.EnvFromSource) {
		for _, v := range env {
			if v.ValueFrom != nil && v.ValueFrom.ConfigMapKeyRef != nil {
				refs.Env = append(refs.Env, corev1.EnvVar{ValueFrom: &corev1.EnvVarSource{
					ConfigMapKeyRef: &corev1.ConfigMapKeySelector{
						LocalObjectReference: v.ValueFrom.ConfigMapKeyRef.LocalObjectReference,
						Key:                  v.ValueFrom.ConfigMapKeyRef.Key,
					},
				}})
			}
		}
		for _, from := range envFrom {
			if from.ConfigMapRef != nil {
				refs.EnvFrom = append(refs.EnvFrom, corev1.EnvFromSource{
					ConfigMapRef: &corev1.ConfigMapEnvSource{LocalObjectReference: from.ConfigMapRef.LocalObjectReference},
				})
			}
		}
	}
	for _, c := range slices.Concat(pod.Spec.InitContainers, pod.Spec.Containers) {
		keep(c.Env, c.EnvFrom)
	}
	for _, c := range pod.Spec.EphemeralContainers {
		keep(c.Env, c.EnvFrom)
	}
	if len(refs.Env)+len(refs.EnvFrom) > 0 {
		trimmed.Spec.Containers = []corev1.Container{refs}
	}
	for _, v := range pod.Spec.Volumes {
		var source corev1.VolumeSource
		switch {
		case v.ConfigMap != nil:
			source.ConfigMap = &corev1.ConfigMapVolumeSource{LocalObjectReference: v.ConfigMap.LocalObjectReference,
				Items: v.ConfigMap.Items}
		case v.Projected != nil:
			for _, projected := range v.Projected.Sources {
				if projected.ConfigMap == nil {
					continue
				}
				if source.Projected == nil {
					source.Projected = &corev1.ProjectedVolumeSource{}
				}
				source.Projected.Sources = append(source.Projected.Sources, corev1.VolumeProjection{
					ConfigMap: &corev1.ConfigMapProjection{LocalObjectReference: projected.ConfigMap.LocalObjectReference,
						Items: projected.ConfigMap.Items},
				})
			}
		}
		if source.ConfigMap != nil || source.Projected != nil {
			trimmed.Spec.Volumes = append(trimmed.Spec.Volumes, corev1.Volume{Name: v.Name, VolumeSource: source})
		}
	}
	return trimmed
}

// Info says that the collector is config-secrets, at its version.
func (w *Watcher) Info() collector.Info {
	return collector.Info{Name: collectorName, Version: w.opts.Version}
}

// Capabilities say that the collector takes the spoke role, where the ConfigMaps are, and watches. It produces Type
// about ConfigMaps: the resources of a record are the ConfigMap and the workloads that read it, and the record stays
// until the ConfigMap goes. It has no operations and no settings.
func (w *Watcher) Capabilities() collector.Capabilities {
	return collector.Capabilities{
		Roles: []collector.Role{collector.RoleSpoke},
		Produces: []collector.EvidenceType{{
			Type: Type, Subjects: []schema.GroupKind{configMapKind},
			Resources: append([]schema.GroupKind{configMapKind}, evidence.WorkloadKinds...), Schema: typeSchema,
		}},
		Watches:        true,
		SettingsSchema: []byte(settingsSchema),
		Permissions:    permissions,
	}
}

// Watch sends the record of every ConfigMap in the scope of its context, calls Synced, and then sends each change
// until ctx ends: a record for a ConfigMap whose record changed, whole, and a deletion for a ConfigMap that is gone or
// out of scope. A context whose scope it can't read fully gets InvalidArgument, before the first record. A Watch whose
// informers don't sync within Options.SyncTimeout gets Unavailable, naming the kind that didn't, as when the
// collector's service account lacks the right to list it.
//
// Each change of a ConfigMap, a pod, a namespace, a ReplicaSet or a Job that can change a record builds the records
// again, after the Watch waits for more changes for Options.Settle, and the Watch sends what differs from what it sent.
func (w *Watcher) Watch(ctx context.Context, req collector.WatchRequest, sink collector.Sink) error {
	rl, err := rulesOf(req.Context)
	if err != nil {
		return status.Error(codes.InvalidArgument, "the context: "+err.Error())
	}
	// The Watch hears of the changes from the start, so that none between its first build and its first change is
	// lost. Subscribing waits until each informer has synced, so the build sees the whole cluster, for
	// Options.SyncTimeout at most.
	changes := make(chan struct{}, 1)
	unsubscribe, err := w.subscribe(ctx, changes)
	if err != nil {
		return err
	}
	defer unsubscribe()

	// What the informers held before this build is in it.
	drain(changes)
	sent, err := build(ctx, w.informers, rl)
	if err != nil {
		return err
	}
	if err := sendChanges(sink, nil, sent); err != nil {
		return err
	}
	if err := sink.Synced(); err != nil {
		return err
	}
	for {
		if err := w.settle(ctx, changes); err != nil {
			return err
		}
		next, err := build(ctx, w.informers, rl)
		if err != nil {
			return err
		}
		if err := sendChanges(sink, sent, next); err != nil {
			return err
		}
		sent = next
	}
}

// settle waits for a change, and then for Options.Settle more, until ctx ends.
func (w *Watcher) settle(ctx context.Context, changes chan struct{}) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-changes:
	}
	timer := time.NewTimer(w.opts.Settle)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
	}
	drain(changes)
	return nil
}

// drain takes a change that waits, if one does.
func drain(changes chan struct{}) {
	select {
	case <-changes:
	default:
	}
}

// notify tells a Watch of a change without waiting: one change that waits stands for any number of them.
func notify(changes chan struct{}) {
	select {
	case changes <- struct{}{}:
	default:
	}
}

// watchedKind is a kind whose changes can change a record: its group and kind, an object of it, as the informers read
// it, and which of its updates can.
type watchedKind struct {
	kind    schema.GroupKind
	object  client.Object
	changed func(old, updated any) bool
}

// watchedKinds are the kinds whose changes can change a record: ConfigMaps and pods whole, as the transform keeps them,
// and the rest as metadata, each with what the collector reads of its updates.
func watchedKinds() []watchedKind {
	asMetadata := func(kind schema.GroupVersionKind, changed func(old, updated any) bool) watchedKind {
		metadata := &metav1.PartialObjectMetadata{}
		metadata.SetGroupVersionKind(kind)
		return watchedKind{kind: kind.GroupKind(), object: metadata, changed: changed}
	}
	return []watchedKind{
		{kind: configMapKind, object: &corev1.ConfigMap{}, changed: configMapChanged},
		{kind: podKind.GroupKind(), object: &corev1.Pod{}, changed: podChanged},
		asMetadata(namespaceKind, namespaceChanged),
		asMetadata(replicaSetKind, controllerChanged),
		asMetadata(jobKind, controllerChanged),
	}
}

// subscribe has the informers tell changes of each kind that can change a record, and returns the function that ends
// that. It waits until each informer has synced, for Options.SyncTimeout at most. An informer that can't list its kind,
// as when the collector's service account lacks the right, never syncs: subscribe then fails with Unavailable, naming
// the kind, where the Watch would never send its first records while the collector's health check says SERVING. The
// informer keeps trying, and a later Watch finds it synced once the right is there.
func (w *Watcher) subscribe(ctx context.Context, changes chan struct{}) (func(), error) {
	var registered []func()
	unsubscribe := func() {
		for _, remove := range registered {
			remove()
		}
	}
	type syncing struct {
		kind   schema.GroupKind
		synced toolscache.InformerSynced
	}
	var waits []syncing
	for _, kind := range watchedKinds() {
		informer, err := w.informers.GetInformer(ctx, kind.object, cache.BlockUntilSynced(false))
		if err != nil {
			unsubscribe()
			return nil, fmt.Errorf("watch the %s objects: %w", kind.kind, err)
		}
		changed := kind.changed
		registration, err := informer.AddEventHandler(toolscache.ResourceEventHandlerFuncs{
			AddFunc: func(any) { notify(changes) },
			UpdateFunc: func(old, updated any) {
				if changed(old, updated) {
					notify(changes)
				}
			},
			DeleteFunc: func(any) { notify(changes) },
		})
		if err != nil {
			unsubscribe()
			return nil, fmt.Errorf("watch the %s objects: %w", kind.kind, err)
		}
		registered = append(registered, func() { _ = informer.RemoveEventHandler(registration) })
		waits = append(waits, syncing{kind: kind.kind, synced: informer.HasSynced})
	}
	syncCtx, cancel := context.WithTimeout(ctx, w.opts.SyncTimeout)
	defer cancel()
	for _, wait := range waits {
		if toolscache.WaitForCacheSync(syncCtx.Done(), wait.synced) {
			continue
		}
		unsubscribe()
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return nil, status.Errorf(codes.Unavailable, "the cache of the %s objects didn't sync within %s: the "+
			"collector's service account may lack the right to list and watch them", wait.kind, w.opts.SyncTimeout)
	}
	return unsubscribe, nil
}

// configMapChanged says whether an update of a ConfigMap can change its record: what Detect found in a value, or a key
// that came or went.
func configMapChanged(old, updated any) bool {
	before, ok := old.(*corev1.ConfigMap)
	after, alsoOK := updated.(*corev1.ConfigMap)
	return !ok || !alsoOK || !maps.Equal(before.Data, after.Data) ||
		!maps.EqualFunc(before.BinaryData, after.BinaryData, func([]byte, []byte) bool { return true })
}

// podChanged says whether an update of a pod can change a record: what the transform keeps of it. A pod's status
// changes often, as its probes pass or fail, and none of those changes does.
func podChanged(old, updated any) bool {
	before, ok := old.(*corev1.Pod)
	after, alsoOK := updated.(*corev1.Pod)
	return !ok || !alsoOK || !maps.Equal(before.Labels, after.Labels) ||
		!maps.Equal(before.Annotations, after.Annotations) ||
		!equality.Semantic.DeepEqual(before.OwnerReferences, after.OwnerReferences) ||
		!equality.Semantic.DeepEqual(before.Spec, after.Spec)
}

// namespaceChanged says whether an update of a namespace can change a record: its labels, which the scope selects by.
func namespaceChanged(old, updated any) bool {
	before, after, ok := metadataOf(old, updated)
	return !ok || !maps.Equal(before.Labels, after.Labels)
}

// controllerChanged says whether an update of a ReplicaSet or a Job can change a record: its owner references, which
// say its workload. Its annotations and status change often, as a ReplicaSet's at every scale, and the collector reads
// none of them.
func controllerChanged(old, updated any) bool {
	before, after, ok := metadataOf(old, updated)
	return !ok || !equality.Semantic.DeepEqual(before.OwnerReferences, after.OwnerReferences)
}

// metadataOf returns the objects of an update as metadata, and false when they aren't, which counts as a change.
func metadataOf(old, updated any) (*metav1.PartialObjectMetadata, *metav1.PartialObjectMetadata, bool) {
	before, ok := old.(*metav1.PartialObjectMetadata)
	after, alsoOK := updated.(*metav1.PartialObjectMetadata)
	return before, after, ok && alsoOK
}

// rules are what the context of a Watch says: which pods count, which ConfigMaps count, and which pods are vexplain's
// own.
type rules struct {
	// pods is the whole scope, and configMaps its namespace selectors alone, since a ConfigMap has no pod labels.
	pods, configMaps *scope.Matcher
	// ownPodLabel marks vexplain's own pods, and counts only in operatorNamespace.
	ownPodLabel, operatorNamespace string
}

// rulesOf reads the rules from the context of a Watch. It refuses a scope that it can't read fully, as scope.Parse
// does.
func rulesOf(c collector.Context) (rules, error) {
	pods, err := scope.Parse(c.Scope)
	if err != nil {
		return rules{}, err
	}
	var s scope.Scope
	if len(bytes.TrimSpace(c.Scope)) > 0 {
		if err := json.Unmarshal(c.Scope, &s); err != nil {
			return rules{}, fmt.Errorf("read the scope: %w", err)
		}
	}
	configMaps, err := scope.New(&scope.Scope{
		IncludeNamespaces: s.IncludeNamespaces, ExcludeNamespaces: s.ExcludeNamespaces,
	})
	if err != nil {
		return rules{}, err
	}
	return rules{pods: pods, configMaps: configMaps, ownPodLabel: c.OwnPodLabel, operatorNamespace: c.OperatorNamespace},
		nil
}

// reader is a workload that reads ConfigMaps, in its namespace: its API group, its kind and its name.
type reader struct{ group, kind, name string }

// compareReaders orders readers by group, kind and name.
func compareReaders(a, b reader) int {
	return cmp.Or(cmp.Compare(a.group, b.group), cmp.Compare(a.kind, b.kind), cmp.Compare(a.name, b.name))
}

// access is how a workload reads a ConfigMap: the ways, ViaEnv, ViaEnvFrom or ViaVolume, by the key that each way
// reads, everyKey for a way that reads every key.
type access map[string]map[string]bool

// add adds a way that reads key, or every key.
func (a access) add(key, via string) {
	if a[key] == nil {
		a[key] = map[string]bool{}
	}
	a[key][via] = true
}

// built is the record of one ConfigMap, encoded: its data, its resources, its coverage, and how many workloads read
// the ConfigMap, of which the resources name the first maxResources-1.
type built struct {
	data      []byte
	resources []collector.Ref
	coverage  int32
	readers   int
}

// same says whether b and other are the same record.
func (b built) same(other built) bool {
	return bytes.Equal(b.data, other.data) && slices.Equal(b.resources, other.resources) && b.coverage == other.coverage
}

// build returns the record of each ConfigMap in scope, by its namespace and name, from what r holds. A ConfigMap or a
// pod whose namespace r doesn't hold yet waits for it.
func build(ctx context.Context, r client.Reader, rl rules) (map[types.NamespacedName]built, error) {
	namespaces := &metav1.PartialObjectMetadataList{}
	namespaces.SetGroupVersionKind(namespaceKind.GroupVersion().WithKind("NamespaceList"))
	if err := r.List(ctx, namespaces, client.UnsafeDisableDeepCopy); err != nil {
		return nil, fmt.Errorf("list the namespaces: %w", err)
	}
	nsLabels := make(map[string]map[string]string, len(namespaces.Items))
	for _, ns := range namespaces.Items {
		nsLabels[ns.Name] = ns.Labels
	}
	var pods corev1.PodList
	// The objects are only read, so the cache needn't copy them.
	if err := r.List(ctx, &pods, client.UnsafeDisableDeepCopy); err != nil {
		return nil, fmt.Errorf("list the pods: %w", err)
	}
	readers, err := readersOf(ctx, r, rl, nsLabels, pods.Items)
	if err != nil {
		return nil, err
	}
	var configMaps corev1.ConfigMapList
	if err := r.List(ctx, &configMaps, client.UnsafeDisableDeepCopy); err != nil {
		return nil, fmt.Errorf("list the ConfigMaps: %w", err)
	}
	records := make(map[types.NamespacedName]built, len(configMaps.Items))
	for i := range configMaps.Items {
		cm := &configMaps.Items[i]
		labels, known := nsLabels[cm.Namespace]
		if !known || !rl.configMaps.Matches(labels, nil) {
			continue
		}
		key := types.NamespacedName{Namespace: cm.Namespace, Name: cm.Name}
		b, err := recordOf(cm, readers[key])
		if err != nil {
			return nil, err
		}
		records[key] = b
	}
	return records, nil
}

// readersOf returns how the workloads of the pods in scope read ConfigMaps, by the ConfigMap's namespace and name, and
// then by the workload: the one that workloads.ResolveOwner names, or the pod itself when that is of a kind that the
// built-in collectors don't name.
func readersOf(ctx context.Context, r client.Reader, rl rules, nsLabels map[string]map[string]string,
	pods []corev1.Pod) (map[types.NamespacedName]map[reader]access, error) {
	found := map[types.NamespacedName]map[reader]access{}
	owners := map[types.UID]workloads.WorkloadRef{}
	for i := range pods {
		pod := &pods[i]
		labels, known := nsLabels[pod.Namespace]
		if !known || !rl.pods.Matches(labels, pod.Labels) ||
			workloads.IsOwnPod(pod, rl.ownPodLabel, rl.operatorNamespace) {
			continue
		}
		reads := readsOf(pod)
		if len(reads) == 0 {
			continue
		}
		owner, err := ownerOf(ctx, r, pod, owners)
		if err != nil {
			return nil, err
		}
		who := reader{group: owner.APIGroup, kind: owner.Kind, name: owner.Name}
		if !slices.Contains(evidence.WorkloadKinds, schema.GroupKind{Group: owner.APIGroup, Kind: owner.Kind}) {
			// A workload of a kind that the built-in collectors don't name: its pod is the reader.
			who = reader{kind: podKind.Kind, name: pod.Name}
		}
		for name, a := range reads {
			cm := types.NamespacedName{Namespace: pod.Namespace, Name: name}
			if found[cm] == nil {
				found[cm] = map[reader]access{}
			}
			if found[cm][who] == nil {
				found[cm][who] = access{}
			}
			for key, ways := range a {
				for via := range ways {
					found[cm][who].add(key, via)
				}
			}
		}
	}
	return found, nil
}

// readsOf returns how a pod reads ConfigMaps of its namespace, by the ConfigMap's name: through env, a key; through
// envFrom, every key; and through a volume, a projected one included, the keys that its items name, or every key.
func readsOf(pod *corev1.Pod) map[string]access {
	reads := map[string]access{}
	read := func(configMap, key, via string) {
		if reads[configMap] == nil {
			reads[configMap] = access{}
		}
		reads[configMap].add(key, via)
	}
	fromEnv := func(env []corev1.EnvVar, envFrom []corev1.EnvFromSource) {
		for _, v := range env {
			if v.ValueFrom != nil && v.ValueFrom.ConfigMapKeyRef != nil {
				read(v.ValueFrom.ConfigMapKeyRef.Name, v.ValueFrom.ConfigMapKeyRef.Key, ViaEnv)
			}
		}
		for _, from := range envFrom {
			if from.ConfigMapRef != nil {
				read(from.ConfigMapRef.Name, everyKey, ViaEnvFrom)
			}
		}
	}
	for _, c := range slices.Concat(pod.Spec.InitContainers, pod.Spec.Containers) {
		fromEnv(c.Env, c.EnvFrom)
	}
	for _, c := range pod.Spec.EphemeralContainers {
		fromEnv(c.Env, c.EnvFrom)
	}
	fromVolume := func(configMap string, items []corev1.KeyToPath) {
		if len(items) == 0 {
			read(configMap, everyKey, ViaVolume)
		}
		for _, item := range items {
			read(configMap, item.Key, ViaVolume)
		}
	}
	for _, v := range pod.Spec.Volumes {
		if v.ConfigMap != nil {
			fromVolume(v.ConfigMap.Name, v.ConfigMap.Items)
		}
		if v.Projected != nil {
			for _, projected := range v.Projected.Sources {
				if projected.ConfigMap != nil {
					fromVolume(projected.ConfigMap.Name, projected.ConfigMap.Items)
				}
			}
		}
	}
	return reads
}

// ownerOf returns the workload of a pod, through workloads.ResolveOwner, once for the pods of one controller in a
// build.
func ownerOf(ctx context.Context, r client.Reader, pod *corev1.Pod, owners map[types.UID]workloads.WorkloadRef) (
	workloads.WorkloadRef, error) {
	controller := metav1.GetControllerOfNoCopy(pod)
	_, mirror := pod.Annotations[corev1.MirrorPodAnnotationKey]
	if controller == nil || mirror {
		return workloads.ResolveOwner(ctx, r, pod)
	}
	if owner, ok := owners[controller.UID]; ok {
		return owner, nil
	}
	owner, err := workloads.ResolveOwner(ctx, r, pod)
	if err != nil {
		return workloads.WorkloadRef{}, err
	}
	owners[controller.UID] = owner
	return owner, nil
}

// recordOf returns the record of a ConfigMap, as the cache holds it, that the readers read.
//
// shortcut: a ConfigMap that more than 4095 workloads read names the first of them, by group, kind and name, as its
// record's resources, though its data names every reader of a suspicious key: the workloads beyond the cut miss the
// ConfigMap's results in their reports. put logs each such cut. Upgrade by raising the SDK's limit on both sides, the
// SDK and the hub, which checks with the same Checker, or by another model, once a namespace holds more workloads that
// read one ConfigMap.
func recordOf(cm *corev1.ConfigMap, readers map[reader]access) (built, error) {
	who := slices.SortedFunc(maps.Keys(readers), compareReaders)
	keys := slices.Collect(maps.Keys(cm.Data))
	keys = slices.AppendSeq(keys, maps.Keys(cm.BinaryData))
	slices.Sort(keys)
	data := ConfigSecrets{Keys: []SuspiciousKey{}}
	for _, key := range keys {
		detectors := []string{}
		if found := cm.Data[key]; found != "" {
			detectors = strings.Split(found, ",")
		}
		suspicious := SuspiciousName(key)
		if len(detectors) == 0 && !suspicious {
			continue
		}
		data.Keys = append(data.Keys, SuspiciousKey{
			Key: key, Detectors: detectors, SuspiciousName: suspicious, ReadBy: readBy(who, readers, cm.Namespace, key),
		})
	}
	encoded, err := json.Marshal(data)
	if err != nil {
		return built{}, fmt.Errorf("encode the record of ConfigMap %s/%s: %w", cm.Namespace, cm.Name, err)
	}
	named := who[:min(len(who), maxResources-1)]
	resources := make([]collector.Ref, 0, len(named)+1)
	resources = append(resources, configMapRef(types.NamespacedName{Namespace: cm.Namespace, Name: cm.Name}))
	for _, r := range named {
		resources = append(resources, collector.Ref{Group: r.group, Kind: r.kind, Namespace: cm.Namespace, Name: r.name})
	}
	return built{data: encoded, resources: resources, coverage: coverageOf(cm), readers: len(who)}, nil
}

// readBy returns the readers among who that read key, each with how it reads it, in who's order.
func readBy(who []reader, readers map[reader]access, namespace, key string) []Reader {
	found := []Reader{}
	for _, r := range who {
		via := slices.Collect(maps.Keys(readers[r][everyKey]))
		via = slices.AppendSeq(via, maps.Keys(readers[r][key]))
		if len(via) == 0 {
			continue
		}
		slices.Sort(via)
		found = append(found, Reader{Group: r.group, Kind: r.kind, Namespace: namespace, Name: r.name,
			Via: slices.Compact(via)})
	}
	return found
}

// coverageOf returns the share of a ConfigMap's keys whose value the collector read, in percent: those of binaryData
// count as unread, and an empty ConfigMap is covered whole. It rounds down, so that a ConfigMap with a key unread is
// never covered whole.
func coverageOf(cm *corev1.ConfigMap) int32 {
	total := len(cm.Data) + len(cm.BinaryData)
	if total == 0 {
		return 100
	}
	return int32(len(cm.Data) * 100 / total) //nolint:gosec // a share in percent, from 0 to 100
}

// configMapRef is the subject of the record of a ConfigMap.
func configMapRef(cm types.NamespacedName) collector.Ref {
	return collector.Ref{Kind: configMapKind.Kind, Namespace: cm.Namespace, Name: cm.Name}
}

// sendChanges sends what differs between the records that a Watch sent and the next: a record for each ConfigMap whose
// record is new or changed, and a deletion for each ConfigMap that has none any more. The first call, with nothing
// sent, sends every record.
func sendChanges(sink collector.Sink, sent, next map[types.NamespacedName]built) error {
	order := func(a, b types.NamespacedName) int {
		return cmp.Or(cmp.Compare(a.Namespace, b.Namespace), cmp.Compare(a.Name, b.Name))
	}
	for _, cm := range slices.SortedFunc(maps.Keys(next), order) {
		if before, ok := sent[cm]; !ok || !before.same(next[cm]) {
			if err := put(sink, cm, next[cm]); err != nil {
				return err
			}
		}
	}
	for _, cm := range slices.SortedFunc(maps.Keys(sent), order) {
		if _, ok := next[cm]; !ok {
			if err := sink.Delete(Type, configMapRef(cm)); err != nil {
				return err
			}
		}
	}
	return nil
}

// put sends the record of a ConfigMap, and logs it when its resources leave readers out. A record that is too large
// for the server is logged and left out, and the ConfigMap's earlier record goes, so that it reads as missing rather
// than as what it held before: the other ConfigMaps go on. A log names the ConfigMap, and never a key or a value.
func put(sink collector.Sink, cm types.NamespacedName, b built) error {
	if named := len(b.resources) - 1; b.readers > named {
		slog.Warn("The record of a ConfigMap names only the first of the workloads that read it",
			"namespace", cm.Namespace, "name", cm.Name, "readers", b.readers, "named", named)
	}
	err := sink.Put(collector.Record{
		Type: Type, Subject: configMapRef(cm), Resources: b.resources, Time: time.Now(),
		CoveragePercent: ptr.To(b.coverage), Data: b.data,
	})
	if errors.Is(err, collector.ErrTooLarge) {
		slog.Warn("The record of a ConfigMap is larger than vexplain takes: it is left out, and its earlier record goes",
			"namespace", cm.Namespace, "name", cm.Name)
		return sink.Delete(Type, configMapRef(cm))
	}
	return err
}
