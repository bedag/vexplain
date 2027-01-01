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
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/bedag/vexplain/sdk/attribution"
	"github.com/bedag/vexplain/sdk/collector"
	"github.com/bedag/vexplain/sdk/evidence"
	"github.com/bedag/vexplain/sdk/scope"
	"github.com/bedag/vexplain/sdk/workloads"
)

// Why a container in scope has no digest: the collector keeps its image as a Reference image.
const (
	// reasonUnparsable is a container whose image ID is set and is no digest.
	reasonUnparsable = "Unparsable"
	// reasonPending is a container that has no image ID yet, as while its image is pulled.
	reasonPending = "Pending"
)

// reasons are the reasons for which a container has no digest, sorted.
var reasons = []string{reasonPending, reasonUnparsable}

// maxPodsPerWorkload is the most pods of a workload that a record lists, unless the workload runs on more platforms:
// one of each platform that it runs on, and then the others by name. What reads the pods needs no more. The spoke's
// executor names at most 16 pods of an image in a request, one of each platform first, and the inventory and the
// reports read the platforms only. So a workload of many replicas, such as a DaemonSet on every node of a large
// cluster, adds to a record no more than one of 16 does.
const maxPodsPerWorkload = 16

// maxContainersPerPod is the most containers that a record names for one pod and one image, which the schema of
// presence bounds. A pod with more names the first of them by name, and leaves the others out of its list: the pod and
// its image stay in presence.
const maxContainersPerPod = 32

// The kinds that the collector reads as metadata only: it needs their labels, annotations and owner references, and
// a cache of the whole objects would hold what it never reads, such as the pod templates of every ReplicaSet and Job
// of the cluster. ResolveOwner reads ReplicaSets and Jobs as metadata too.
var (
	namespaceKind   = corev1.SchemeGroupVersion.WithKind("Namespace")
	podKind         = corev1.SchemeGroupVersion.WithKind("Pod")
	nodeKind        = corev1.SchemeGroupVersion.WithKind("Node")
	replicaSetKind  = appsv1.SchemeGroupVersion.WithKind("ReplicaSet")
	jobKind         = batchv1.SchemeGroupVersion.WithKind("Job")
	deploymentKind  = appsv1.SchemeGroupVersion.WithKind("Deployment")
	statefulSetKind = appsv1.SchemeGroupVersion.WithKind("StatefulSet")
	daemonSetKind   = appsv1.SchemeGroupVersion.WithKind("DaemonSet")
	cronJobKind     = batchv1.SchemeGroupVersion.WithKind("CronJob")
)

// labelledKinds are the kinds of workload whose own labels a record copies, by their API group and kind, in the
// version that the collector reads them in: the workloads that people deploy and label. Kubernetes copies none of
// their own labels to their pods, only the labels of their pod templates, so the pods can't say them. Any other
// workload's labels are its pods': those of a bare pod or a mirror pod are its own, and the collector reads no kind
// of a custom controller.
var labelledKinds = map[schema.GroupKind]schema.GroupVersionKind{
	deploymentKind.GroupKind():  deploymentKind,
	statefulSetKind.GroupKind(): statefulSetKind,
	daemonSetKind.GroupKind():   daemonSetKind,
	cronJobKind.GroupKind():     cronJobKind,
	jobKind.GroupKind():         jobKind,
}

// rules are what the context of a Watch says about the pods: which count, which are vexplain's own, and what a record
// copies of them: the labels and annotations that the allowlists of owner attribution name.
type rules struct {
	scope *scope.Matcher
	// ownPodLabel marks vexplain's own pods, and counts only in operatorNamespace.
	ownPodLabel, operatorNamespace string
	allow                          attribution.Allowlists
}

// rulesOf reads the rules from the context of a Watch. It refuses a scope or allowlists that it can't read fully, as
// scope.Parse and attribution.Parse do, and a context without a cluster, which the gauge of containers without a digest
// would count under no name.
func rulesOf(c collector.Context) (rules, error) {
	if c.Cluster == "" {
		return rules{}, fmt.Errorf("the context names no cluster, which the gauge of containers without a digest names")
	}
	matcher, err := scope.Parse(c.Scope)
	if err != nil {
		return rules{}, err
	}
	allow, err := attribution.Parse(c.OwnerAttribution)
	if err != nil {
		return rules{}, err
	}
	return rules{scope: matcher, ownPodLabel: c.OwnPodLabel, operatorNamespace: c.OperatorNamespace, allow: allow}, nil
}

// maxResources is the most resources that a record names, which the SDK's checker refuses to exceed.
const maxResources = 4096

// state is what a build finds: the presence of each digest that a pod in scope runs, by digest, the workloads that
// name it as the resources of its record, how many
// containers in scope without a digest, by why, and the pods that run more containers of one image than a record names,
// as namespace/name, sorted. It also finds the CronJobs of which no run is known whose images all have an ID, in the
// namespaces in scope, as namespace/name, sorted.
type state struct {
	images map[string]evidence.Presence
	// resources are the resources of each image's record: its workloads of the kinds in evidence.WorkloadKinds, and the
	// pods whose controller is of another kind, each by name, sorted, and at most maxResources.
	resources map[string][]collector.Ref
	// running counts the resources that each image has before the cut to maxResources.
	running       map[string]int
	withoutDigest map[string]int
	truncated     []string

	cronJobsWithoutImage []string
}

// build reads the pods, the CronJobs, the namespaces and the nodes of the cluster through r, and returns the presence
// of each digest that a pod in scope runs, as the rules say, with every workload that runs it.
//
//   - A pod is in scope when the scope selects it and its namespace, and it isn't one of vexplain's own. A pod whose
//     namespace r doesn't hold yet waits for it.
//   - A workload is the pod's top-level workload, with its UID, as workloads.ResolveOwner reads it: a mirror pod is a
//     workload of its own. It lists its pods that run the digest, each with its node and the platform that the
//     node's labels kubernetes.io/os and kubernetes.io/arch say: at most 16 of them, one of each platform first
//     (maxPodsPerWorkload).
//   - A record copies the labels and the annotations that the allowlists name, and no others. A workload's labels are
//     its own object's for a Deployment, a StatefulSet, a DaemonSet, a CronJob or a Job (labelledKinds), read as
//     metadata, and none while r doesn't hold the object yet. Any other workload's labels are its pods': when they
//     differ in an allowlisted label, the first pod by name decides.
//
// Every pod counts, whatever its phase, so that the image of a finished Job doesn't come and go. Only of a CronJob, a
// pod that has ended and is older than the last one with all its images doesn't count, and that last one still counts
// once it is gone from the cluster, as last keeps it. The order of what build returns depends on the cluster and on
// last alone, so that the same cluster gives the same records.
func build(ctx context.Context, r client.Reader, rl rules, last *LastPods) (state, error) {
	namespaces, err := listMetadata(ctx, r, namespaceKind)
	if err != nil {
		return state{}, err
	}
	nodes, err := listMetadata(ctx, r, nodeKind)
	if err != nil {
		return state{}, err
	}
	platforms := make(map[string]string, len(nodes))
	for i := range nodes {
		if platform, ok := platformOf(&nodes[i]); ok {
			platforms[nodes[i].Name] = platform
		}
	}
	pods, without, err := last.count(ctx, r, platforms)
	if err != nil {
		return state{}, err
	}
	b := &builder{
		rules:         rl,
		namespaces:    make(map[string]*metav1.PartialObjectMetadata, len(namespaces)),
		owners:        map[workloads.WorkloadRef]ownLabels{},
		images:        map[string]*image{},
		withoutDigest: map[string]int{},
		truncated:     map[string]bool{},
	}
	for i := range namespaces {
		b.namespaces[namespaces[i].Name] = &namespaces[i]
	}
	for _, pod := range pods {
		if err := b.add(ctx, r, pod); err != nil {
			return state{}, err
		}
	}
	found := b.state()
	// A CronJob whose namespace r doesn't hold yet waits for it, as a pod does.
	for _, cronJob := range without {
		if namespace, known := b.namespaces[cronJob.Namespace]; known && rl.scope.MatchesNamespace(namespace.Labels) {
			found.cronJobsWithoutImage = append(found.cronJobsWithoutImage, cronJob.String())
		}
	}
	slices.Sort(found.cronJobsWithoutImage)
	return found, nil
}

// listMetadata lists the objects of a kind through r, as metadata only.
func listMetadata(ctx context.Context, r client.Reader, kind schema.GroupVersionKind) (
	[]metav1.PartialObjectMetadata, error) {
	list := &metav1.PartialObjectMetadataList{}
	list.SetGroupVersionKind(kind.GroupVersion().WithKind(kind.Kind + "List"))
	if err := r.List(ctx, list, client.UnsafeDisableDeepCopy); err != nil {
		return nil, fmt.Errorf("list the %s objects: %w", kind.Kind, err)
	}
	return list.Items, nil
}

// platformOf returns the platform that a node's labels say, as os/arch. A node names no variant of its
// architecture.
func platformOf(node *metav1.PartialObjectMetadata) (string, bool) {
	osName, arch := node.Labels[corev1.LabelOSStable], node.Labels[corev1.LabelArchStable]
	if osName == "" || arch == "" {
		return "", false
	}
	return osName + "/" + arch, true
}

// builder collects the presence of the digests, one pod at a time.
type builder struct {
	rules      rules
	namespaces map[string]*metav1.PartialObjectMetadata
	// owners holds the labels of the workloads that the build read them of, so that each is read once.
	owners        map[workloads.WorkloadRef]ownLabels
	images        map[string]*image
	withoutDigest map[string]int
	// truncated holds the pods, as namespace/name, that run more containers of one image than maxContainersPerPod.
	truncated map[string]bool
}

// ownLabels are the labels of a workload, as a record copies them.
type ownLabels struct {
	// read says whether the labels are the workload's own object's, which its kind has (labelledKinds), and not its
	// pods'.
	read bool
	// labels are the allowlisted labels of the object.
	labels []evidence.KeyValue
}

// image is the presence of one digest while the build collects it.
type image struct {
	// reference is set for an image that has no digest, and repositories holds its reference.
	reference    bool
	repositories map[string]bool
	// references are the images as the pods write them, without a digest.
	references map[string]bool
	workloads  map[workloads.WorkloadRef]*evidence.PresenceWorkload
	resources  map[collector.Ref]bool
}

// add adds what a pod runs, when it is in scope, and counts the containers of it whose image has no digest, by why. An
// image without a digest is kept as a Reference image, so that the workload that runs it isn't left out.
func (b *builder) add(ctx context.Context, r client.Reader, c counted) error {
	pod := c.pod
	namespace, known := b.namespaces[pod.Namespace]
	if !known || !b.rules.scope.Matches(namespace.Labels, pod.Labels) ||
		workloads.IsOwnPod(pod, b.rules.ownPodLabel, b.rules.operatorNamespace) {
		return nil
	}
	images, unparsable := workloads.PodImages(pod)
	b.withoutDigest[reasonUnparsable] += len(unparsable)
	b.withoutDigest[reasonPending] += pending(pod)
	if len(images) == 0 {
		return nil
	}
	var owner workloads.WorkloadRef
	if c.owner != nil {
		owner = *c.owner
	} else {
		var err error
		if owner, err = workloads.ResolveOwner(ctx, r, pod); err != nil {
			return err
		}
	}
	own, err := b.labelsOf(ctx, r, owner)
	if err != nil {
		return err
	}
	resource := collector.Ref{Group: owner.APIGroup, Kind: owner.Kind, Namespace: owner.Namespace, Name: owner.Name}
	if !slices.Contains(evidence.WorkloadKinds, resource.GroupKind()) {
		// A workload of a kind that the built-in collectors don't name stays in the data, and its pod is the resource.
		resource = collector.Ref{Kind: podKind.Kind, Namespace: pod.Namespace, Name: pod.Name}
	}
	for _, ref := range images {
		running := evidence.PresencePod{Name: pod.Name, Node: pod.Spec.NodeName, Platform: c.platform}
		containers := ref.Containers
		if len(containers) > maxContainersPerPod {
			b.truncated[pod.Namespace+"/"+pod.Name] = true
			containers = containers[:maxContainersPerPod]
		}
		for _, container := range containers {
			running.Containers = append(running.Containers, evidence.PresenceContainer{Name: container.Name, Kind: container.Kind})
		}
		img := b.images[ref.Digest]
		if img == nil {
			img = &image{reference: ref.Reference, repositories: map[string]bool{}, references: map[string]bool{},
				workloads: map[workloads.WorkloadRef]*evidence.PresenceWorkload{}, resources: map[collector.Ref]bool{}}
			b.images[ref.Digest] = img
		}
		img.resources[resource] = true
		for _, reference := range ref.References {
			img.references[reference] = true
		}
		if !ref.IsImageID() {
			// For a Reference image the repository is the reference itself.
			img.repositories[ref.Repository] = true
		}
		workload := img.workloads[owner]
		if workload == nil {
			workload = &evidence.PresenceWorkload{
				APIGroup: owner.APIGroup, Kind: owner.Kind, Namespace: owner.Namespace, Name: owner.Name,
				UID:                  string(owner.UID),
				Labels:               slices.Clone(own.labels),
				NamespaceLabels:      allowed(b.rules.allow.NamespaceLabels, namespace.Labels, nil),
				NamespaceAnnotations: allowed(b.rules.allow.NamespaceAnnotations, namespace.Annotations, nil),
			}
			img.workloads[owner] = workload
		}
		workload.Pods = append(workload.Pods, running)
		if !own.read {
			workload.Labels = allowed(b.rules.allow.WorkloadLabels, pod.Labels, workload.Labels)
		}
	}
	return nil
}

// labelsOf returns the labels of a workload whose kind has its own (labelledKinds), read through r as metadata, once
// per build. The object must be the workload's, by its UID: one of the same name that took its place has labels of
// its own. While r holds no such object, the workload has none, and the object's change builds again once it comes.
// Any other workload's labels are its pods', which add reports.
func (b *builder) labelsOf(ctx context.Context, r client.Reader, owner workloads.WorkloadRef) (ownLabels, error) {
	if known, ok := b.owners[owner]; ok {
		return known, nil
	}
	kind, hasLabels := labelledKinds[schema.GroupKind{Group: owner.APIGroup, Kind: owner.Kind}]
	if !hasLabels {
		b.owners[owner] = ownLabels{}
		return ownLabels{}, nil
	}
	object := &metav1.PartialObjectMetadata{}
	object.SetGroupVersionKind(kind)
	key := client.ObjectKey{Namespace: owner.Namespace, Name: owner.Name}
	own := ownLabels{read: true}
	switch err := r.Get(ctx, key, object); {
	case apierrors.IsNotFound(err):
	case err != nil:
		return ownLabels{}, fmt.Errorf("read %s %s: %w", owner.Kind, key, err)
	case object.UID == owner.UID:
		own.labels = allowed(b.rules.allow.WorkloadLabels, object.Labels, nil)
	}
	b.owners[owner] = own
	return own, nil
}

// pending counts the containers of a pod that have no image ID yet, as while their images are pulled. A pod that has
// ended never gets one, so none of its containers counts.
func pending(pod *corev1.Pod) int {
	if ended(pod) {
		return 0
	}
	return withoutImageID(pod)
}

// ended says whether a pod has run to its end, whether it succeeded or failed.
func ended(pod *corev1.Pod) bool {
	return pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed
}

// withoutImageID counts the init containers and the containers of a pod whose status has no image ID.
func withoutImageID(pod *corev1.Pod) int {
	reported := map[string]bool{}
	for _, status := range slices.Concat(pod.Status.InitContainerStatuses, pod.Status.ContainerStatuses) {
		if status.ImageID != "" {
			reported[status.Name] = true
		}
	}
	n := 0
	for _, container := range slices.Concat(pod.Spec.InitContainers, pod.Spec.Containers) {
		if !reported[container.Name] {
			n++
		}
	}
	return n
}

// allowed adds to kept the labels or annotations of from whose keys are in allowlist and not in kept yet, and returns
// them sorted by key.
func allowed(allowlist []string, from map[string]string, kept []evidence.KeyValue) []evidence.KeyValue {
	for _, key := range allowlist {
		value, ok := from[key]
		if ok && !slices.ContainsFunc(kept, func(kv evidence.KeyValue) bool { return kv.Key == key }) {
			kept = append(kept, evidence.KeyValue{Key: key, Value: value})
		}
	}
	slices.SortFunc(kept, func(a, b evidence.KeyValue) int { return cmp.Compare(a.Key, b.Key) })
	return kept
}

// compareNames orders pods by name.
func compareNames(a, b evidence.PresencePod) int { return cmp.Compare(a.Name, b.Name) }

// boundPods returns the pods of a workload, sorted by name, that a record lists: all of them up to
// maxPodsPerWorkload, and else the first of each platform, and then the others in their order until there are
// maxPodsPerWorkload, sorted by name. A workload on more platforms than that keeps one pod of each.
func boundPods(pods []evidence.PresencePod) []evidence.PresencePod {
	if len(pods) <= maxPodsPerWorkload {
		return pods
	}
	kept := make([]evidence.PresencePod, 0, maxPodsPerWorkload)
	taken := make([]bool, len(pods))
	platforms := map[string]bool{}
	for i, pod := range pods {
		if !platforms[pod.Platform] {
			platforms[pod.Platform], taken[i] = true, true
			kept = append(kept, pod)
		}
	}
	for i, pod := range pods {
		if len(kept) >= maxPodsPerWorkload {
			break
		}
		if !taken[i] {
			kept = append(kept, pod)
		}
	}
	slices.SortFunc(kept, compareNames)
	return kept
}

// boundResources sorts the resources of a record by kind, namespace and name, and keeps the first maxResources.
//
// shortcut: an image run by more workloads than that names the first of them, though the data lists every one. The
// workloads beyond the first 4096 by kind, namespace and name miss the image's results in their reports, so a
// vulnerable image can be missing from their reports. Upgrade by raising the SDK's limit on both sides (the SDK and
// the hub, which checks with the same Checker), or by another model, once a cluster runs an image in more workloads.
func boundResources(refs []collector.Ref) []collector.Ref {
	slices.SortFunc(refs, func(a, b collector.Ref) int {
		return cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Group, b.Group), cmp.Compare(a.Namespace, b.Namespace),
			cmp.Compare(a.Name, b.Name))
	})
	return refs[:min(len(refs), maxResources)]
}

// state returns what the builder collected, in an order that depends on the cluster alone: the repositories sorted,
// and the workloads by namespace, kind, name, API group and UID, each with its pods by name, as many as boundPods
// keeps.
func (b *builder) state() state {
	images := make(map[string]evidence.Presence, len(b.images))
	resources := make(map[string][]collector.Ref, len(b.images))
	running := make(map[string]int, len(b.images))
	for digest, img := range b.images {
		running[digest] = len(img.resources)
		resources[digest] = boundResources(slices.Collect(maps.Keys(img.resources)))
		presence := evidence.Presence{
			DigestKind:   evidence.DigestKindImageID,
			Repositories: slices.Sorted(maps.Keys(img.repositories)),
			References:   slices.Sorted(maps.Keys(img.references)),
		}
		switch {
		case img.reference:
			presence.DigestKind = evidence.DigestKindReference
		case len(presence.Repositories) > 0:
			presence.DigestKind = evidence.DigestKindRepoDigest
		}
		for _, workload := range img.workloads {
			slices.SortFunc(workload.Pods, compareNames)
			workload.Pods = boundPods(workload.Pods)
			presence.Workloads = append(presence.Workloads, *workload)
		}
		slices.SortFunc(presence.Workloads, func(a, b evidence.PresenceWorkload) int {
			return cmp.Or(cmp.Compare(a.Namespace, b.Namespace), cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Name, b.Name),
				cmp.Compare(a.APIGroup, b.APIGroup), cmp.Compare(a.UID, b.UID))
		})
		images[digest] = presence
	}
	return state{images: images, resources: resources, running: running, withoutDigest: maps.Clone(b.withoutDigest), truncated: slices.Sorted(maps.Keys(b.truncated))}
}
