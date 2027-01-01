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
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/bedag/vexplain/sdk/workloads"
)

// LastPods keeps the last pod of each CronJob of the cluster. Kubernetes deletes the pods of a CronJob soon after each
// run, and only a pod says which digest ran: without its last pod, a CronJob would have no findings between two runs,
// which reads as clean. OpenLastPods also keeps them in a file, which Save writes, so that they outlive a restart of the
// collector. It is safe for concurrent use.
type LastPods struct {
	// path is the file that holds them, and empty when they stay in memory alone.
	path string
	// write writes the file, and slow is how long that may take before Save logs it. The tests set both.
	write func(path string, state []byte) error
	slow  time.Duration
	// changed wakes Save after a count.
	changed chan struct{}
	// saved is the state that the file holds, as far as it is known. Only Save uses it once it runs.
	saved []byte

	// mu guards what follows. Save never holds it while it writes, so that no count waits for the file.
	mu sync.Mutex
	// kept holds the last pod of each CronJob that exists, by the UID of the CronJob.
	kept map[types.UID]lastPod
	// cronJobs holds the CronJob of each pod of one that the last count found in the cluster, by the UID of the pod.
	cronJobs map[types.UID]workloads.WorkloadRef
	// newest is the state of the last count, as the file is to hold it.
	newest []byte
}

// lastPod is the last pod of a CronJob: what presence reads of it, and the platform of its node. Nothing changes it: a
// count replaces it whole.
type lastPod struct {
	cronJob  workloads.WorkloadRef
	platform string
	pod      *corev1.Pod
}

// stateVersion is the version of the file's format. A file of any other version isn't read.
const stateVersion = 1

// slowWrite is how long a write of the file may take before Save logs it.
const slowWrite = time.Minute

// stateFile is what the file holds.
type stateFile struct {
	Version int `json:"version"`
	// Runs are sorted by the namespace, the name and the UID of the CronJob, so that the same state is the same file.
	Runs []stateRun `json:"runs"`
}

// stateRun is the last pod of one CronJob in the file.
type stateRun struct {
	CronJob  stateCronJob `json:"cronJob"`
	Platform string       `json:"platform"`
	Pod      *corev1.Pod  `json:"pod"`
}

// stateCronJob names a CronJob in the file.
type stateCronJob struct {
	Namespace string    `json:"namespace"`
	Name      string    `json:"name"`
	UID       types.UID `json:"uid"`
}

// NewLastPods returns a LastPods that keeps them in memory alone.
func NewLastPods() *LastPods {
	return &LastPods{}
}

// OpenLastPods returns a LastPods with what the file at path holds. It starts empty, and says so in the log, when the
// file is missing or can't be read. Without the directory of path it keeps the pods in memory alone.
func OpenLastPods(path string) *LastPods {
	l := &LastPods{path: path, write: writeFile, slow: slowWrite, changed: make(chan struct{}, 1)}
	state, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		if _, err := os.Stat(filepath.Dir(path)); errors.Is(err, fs.ErrNotExist) {
			slog.Info("The last pods of the CronJobs stay in memory alone, since the directory of their file doesn't "+
				"exist: after a restart of the collector, a CronJob without a pod has no image until its next run",
				"path", path)
			return NewLastPods()
		}
		slog.Info("The file of the last pods of the CronJobs doesn't exist yet: a CronJob without a pod has no image "+
			"until its next run", "path", path)
		return l
	}
	var kept map[types.UID]lastPod
	if err == nil {
		kept, err = decode(state)
	}
	if err != nil {
		slog.Warn("The file of the last pods of the CronJobs can't be read, and the next write replaces it: a CronJob "+
			"without a pod has no image until its next run", "path", path, "error", err)
		return l
	}
	l.kept, l.saved = kept, state
	return l
}

// decode returns the last pods that the content of the file holds, by the UID of their CronJob. It refuses the whole
// file when one run lacks what a count needs of it: that CronJob's image would otherwise be lost without a word. Its
// errors quote nothing of the content, which the errors of encoding/json and of the times in it do.
func decode(content []byte) (map[types.UID]lastPod, error) {
	errFormat := errors.New("it isn't JSON of the format that the collector writes")
	// The version comes first, since another version can have any other fields.
	var format struct {
		Version int `json:"version"`
	}
	if json.Unmarshal(content, &format) != nil {
		return nil, errFormat
	}
	if format.Version != stateVersion {
		return nil, fmt.Errorf("its version is %d, and the collector reads version %d alone", format.Version, stateVersion)
	}
	var state stateFile
	if json.Unmarshal(content, &state) != nil {
		return nil, errFormat
	}
	// The collector writes an empty list when it keeps none.
	if state.Runs == nil {
		return nil, errors.New("it lacks its runs")
	}
	kept := make(map[types.UID]lastPod, len(state.Runs))
	for i, run := range state.Runs {
		cronJob, pod := run.CronJob, run.Pod
		if cronJob.Namespace == "" || cronJob.Name == "" || cronJob.UID == "" || pod == nil || pod.Name == "" ||
			pod.UID == "" || pod.Namespace != cronJob.Namespace || len(pod.Spec.Containers) == 0 || withoutImageID(pod) > 0 {
			return nil, fmt.Errorf("run %d of it lacks its CronJob, its pod or an image ID", i)
		}
		kept[cronJob.UID] = lastPod{platform: run.Platform, pod: pod, cronJob: workloads.WorkloadRef{
			APIGroup: cronJobKind.Group, Kind: cronJobKind.Kind,
			Namespace: cronJob.Namespace, Name: cronJob.Name, UID: cronJob.UID,
		}}
	}
	return kept, nil
}

// Save writes the file after each change, always the newest state, until ctx ends. A write that fails is tried again
// after the next count. One that never returns holds up the later writes alone, and no count.
func (l *LastPods) Save(ctx context.Context) {
	if l.path == "" {
		return
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-l.changed:
		}
		l.mu.Lock()
		state := l.newest
		l.mu.Unlock()
		if bytes.Equal(state, l.saved) {
			continue
		}
		slow := time.AfterFunc(l.slow, func() {
			slog.Warn("A write of the last pods of the CronJobs hasn't finished: the collector goes on from its memory",
				"path", l.path, "after", l.slow)
		})
		err := l.write(l.path, state)
		slow.Stop()
		if err != nil {
			slog.Warn("The last pods of the CronJobs can't be written: the collector goes on from its memory, and tries "+
				"again at the next change", "path", l.path, "error", err)
			continue
		}
		l.saved = state
	}
}

// writeFile replaces the file at path with one that holds state. It writes a new file beside it and renames that, so
// that a crash never leaves half a file.
func writeFile(path string, state []byte) error {
	temporary := path + ".tmp"
	file, err := os.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = file.Write(state)
	if err := errors.Join(err, file.Sync(), file.Close()); err != nil {
		return err
	}
	return os.Rename(temporary, path)
}

// wakeSave encodes what is kept, as the file is to hold it, and wakes Save without waiting for it. Its caller holds mu.
func (l *LastPods) wakeSave() {
	if l.path == "" {
		return
	}
	state := stateFile{Version: stateVersion, Runs: make([]stateRun, 0, len(l.kept))}
	for _, last := range l.kept {
		state.Runs = append(state.Runs, stateRun{
			CronJob:  stateCronJob{Namespace: last.cronJob.Namespace, Name: last.cronJob.Name, UID: last.cronJob.UID},
			Platform: last.platform, Pod: last.pod,
		})
	}
	slices.SortFunc(state.Runs, func(a, b stateRun) int {
		return cmp.Or(cmp.Compare(a.CronJob.Namespace, b.CronJob.Namespace), cmp.Compare(a.CronJob.Name, b.CronJob.Name),
			cmp.Compare(a.CronJob.UID, b.CronJob.UID))
	})
	encoded, err := json.Marshal(state)
	if err != nil {
		slog.Warn("The last pods of the CronJobs can't be encoded for their file", "path", l.path, "error", err)
		return
	}
	l.newest = encoded
	notify(l.changed)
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
	l.wakeSave()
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
