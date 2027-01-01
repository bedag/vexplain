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
	"sync"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/bedag/vexplain/sdk/workloads"
)

// LastPods keeps the last pod of each CronJob of the cluster. Kubernetes deletes the pods of a CronJob soon after each
// run, and only a pod says which digest ran: without its last pod, a CronJob would have no findings between two runs,
// which reads as clean. It is safe for concurrent use.
type LastPods struct {
	mu sync.Mutex
	// kept holds the last pod of each CronJob that exists, by the UID of the CronJob.
	kept map[types.UID]lastPod
	// cronJobs holds the CronJob of each pod of one that the last count found in the cluster, by the UID of the pod.
	cronJobs map[types.UID]workloads.WorkloadRef
}

// lastPod is the last pod of a CronJob: what presence reads of it, and the platform of its node. Nothing changes it: a
// count replaces it whole.
type lastPod struct {
	cronJob  workloads.WorkloadRef
	platform string
	pod      *corev1.Pod
}

// NewLastPods returns a LastPods that keeps them in memory alone.
func NewLastPods() *LastPods {
	return &LastPods{}
}

// counted is a pod that counts for presence, the workload that it counts for when that is known already, and its
// platform.
type counted struct {
	pod      *corev1.Pod
	owner    *workloads.WorkloadRef
	platform string
}

// count lists the pods and the CronJobs of the cluster, keeps the last pod of each CronJob, and returns the pods that
// count, by namespace and name, and the CronJobs of which it keeps none. platforms are the platforms of the nodes, by
// name.
//
//   - The last pod of a CronJob is the newest whose every container has an image ID, whether its run succeeded or
//     failed. It stays until a newer one replaces it or the CronJob is gone. One of the same name with another UID is
//     another CronJob.
//   - Every pod counts, except one that has ended and is older than the last pod of its CronJob: an old image would
//     otherwise keep its findings for as long as Kubernetes keeps the pods of earlier runs.
//   - What is kept of a last pod counts in its place, whether the pod is still there or not, so that the records are
//     the same with it and without it.
//
// It looks at the whole cluster, whatever the scope of the Watch that builds, so that a namespace that comes back into
// the scope has the images of its CronJobs. When it fails, what it kept stays as it was.
func (l *LastPods) count(ctx context.Context, r client.Reader, platforms map[string]string) (
	[]counted, []client.ObjectKey, error) {
	// The lock covers the lists too, so that a Watch with an older list can't undo what another one kept.
	l.mu.Lock()
	defer l.mu.Unlock()
	existing, err := listMetadata(ctx, r, cronJobKind)
	if err != nil {
		return nil, nil, err
	}
	var pods corev1.PodList
	// The pods are only read, so the cache needn't copy them.
	if err := r.List(ctx, &pods, client.UnsafeDisableDeepCopy); err != nil {
		return nil, nil, fmt.Errorf("list the pods: %w", err)
	}

	keys := make(map[types.UID]client.ObjectKey, len(existing))
	for i := range existing {
		keys[existing[i].UID] = client.ObjectKeyFromObject(&existing[i])
	}
	// An owner reference can name any UID. The name and the namespace have to be the CronJob's as well, or a Job of
	// another namespace could replace the last pod of this one.
	exists := func(w workloads.WorkloadRef) bool {
		return w.APIGroup == cronJobKind.Group && w.Kind == cronJobKind.Kind &&
			keys[w.UID] == client.ObjectKey{Namespace: w.Namespace, Name: w.Name}
	}
	// Kubernetes can delete a Job before its pods, which then no longer say their CronJob. So a pod keeps the one that
	// an earlier count found.
	known := make(map[types.UID]workloads.WorkloadRef, len(l.kept)+len(l.cronJobs))
	kept := make(map[types.UID]lastPod, len(l.kept))
	for uid, last := range l.kept {
		if exists(last.cronJob) {
			kept[uid] = last
			known[last.pod.UID] = last.cronJob
		}
	}
	maps.Copy(known, l.cronJobs)

	cronJobs := make(map[types.UID]workloads.WorkloadRef, len(l.cronJobs))
	all := make([]counted, 0, len(pods.Items)+len(kept))
	for i := range pods.Items {
		pod := &pods.Items[i]
		c := counted{pod: pod, platform: platforms[pod.Spec.NodeName]}
		cronJob, ok := known[pod.UID]
		if (!ok || !exists(cronJob)) && controlledByJob(pod) {
			if cronJob, err = workloads.ResolveOwner(ctx, r, pod); err != nil {
				return nil, nil, err
			}
			c.owner = &cronJob
		}
		if exists(cronJob) {
			c.owner = &cronJob
			cronJobs[pod.UID] = cronJob
			// The node of the last pod can go before the pod does, and its labels are all that says the platform.
			if before, ok := l.kept[cronJob.UID]; ok && pod.UID == before.pod.UID && c.platform == "" {
				c.platform = before.platform
			}
			if last, ok := kept[cronJob.UID]; withoutImageID(pod) == 0 &&
				(!ok || pod.UID == last.pod.UID || newer(pod, last.pod)) {
				kept[cronJob.UID] = lastPod{cronJob: cronJob, platform: c.platform, pod: cutDown(pod)}
			}
		}
		all = append(all, c)
	}

	counts := slices.DeleteFunc(all, func(c counted) bool {
		last, ok := kept[cronJobs[c.pod.UID].UID]
		return ok && (c.pod.UID == last.pod.UID || ended(c.pod) && newer(last.pod, c.pod))
	})
	for _, last := range kept {
		counts = append(counts, counted{pod: last.pod, owner: &last.cronJob, platform: last.platform})
	}
	slices.SortFunc(counts, func(a, b counted) int {
		return cmp.Or(cmp.Compare(a.pod.Namespace, b.pod.Namespace), cmp.Compare(a.pod.Name, b.pod.Name))
	})
	var without []client.ObjectKey
	for uid, key := range keys {
		if _, ok := kept[uid]; !ok {
			without = append(without, key)
		}
	}
	l.kept, l.cronJobs = kept, cronJobs
	return counts, without, nil
}

// controlledByJob says whether the controller of a pod is a Job, which a CronJob may have started.
func controlledByJob(pod *corev1.Pod) bool {
	controller := metav1.GetControllerOfNoCopy(pod)
	return controller != nil &&
		schema.FromAPIVersionAndKind(controller.APIVersion, controller.Kind).GroupKind() == jobKind.GroupKind()
}

// newer says whether a was created after b, and of two of the same second, whether a's name is the later one.
func newer(a, b *corev1.Pod) bool {
	return cmp.Or(a.CreationTimestamp.Compare(b.CreationTimestamp.Time), cmp.Compare(a.Name, b.Name)) > 0
}

// cutDown returns what is kept of a last pod, as an object of its own: what presence reads of it and what tells which
// of two pods is newer. It leaves out the resource version, the generation, the owner references and the phase, which
// change without changing presence.
func cutDown(pod *corev1.Pod) *corev1.Pod {
	trimmed := trimPod(pod)
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name: pod.Name, Namespace: pod.Namespace, UID: pod.UID, CreationTimestamp: pod.CreationTimestamp,
			Labels: maps.Clone(pod.Labels),
		},
		Spec: trimmed.Spec,
		Status: corev1.PodStatus{
			InitContainerStatuses: trimmed.Status.InitContainerStatuses,
			ContainerStatuses:     trimmed.Status.ContainerStatuses,
		},
	}
}
