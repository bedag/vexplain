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

package workers

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/go-logr/logr"
	"github.com/go-logr/logr/funcr"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/util/workqueue"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/event"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	"github.com/bedag/vexplain/internal/controller/hub/clusters"
	"github.com/bedag/vexplain/internal/remote"
)

// runner is a worker of a test.
type runner func(ctx context.Context) error

func (f runner) Start(ctx context.Context) error { return f(ctx) }

// receive waits for a value of c.
func receive[T any](t *testing.T, c <-chan T) T {
	t.Helper()
	select {
	case v := <-c:
		return v
	case <-time.After(10 * time.Second):
		require.FailNow(t, "nothing came")
		var zero T
		return zero
	}
}

const (
	failing       = "failing"
	testSpoke     = "cluster-b"
	testClusterID = "11111111-2222-4333-8444-555555555555"
)

// newTestReconciler returns a Reconciler of a Ready Spoke cluster-b, with its finalizer, whose cluster is a fake client
// that holds its identity and objects, under parent, and the Spoke and the client; a set's workers are those that
// workers gives.
func newTestReconciler(t *testing.T, parent context.Context, workers func(string, remote.Clients) []worker,
	objects ...client.Object) (*Reconciler, *configv1beta1.Spoke, client.Client) {
	t.Helper()
	scheme := runtime.NewScheme()
	require.NoError(t, clientgoscheme.AddToScheme(scheme))
	require.NoError(t, configv1alpha1.AddToScheme(scheme))
	require.NoError(t, configv1beta1.AddToScheme(scheme))
	spoke := &configv1beta1.Spoke{ObjectMeta: metav1.ObjectMeta{Name: testSpoke, Finalizers: []string{Finalizer}},
		Spec: configv1beta1.SpokeSpec{
			CredentialsSecretRef: configv1beta1.SecretReference{Name: testSpoke + "-credentials"}},
		Status: configv1beta1.SpokeStatus{ClusterID: ptr.To(testClusterID), Conditions: []metav1.Condition{{
			Type: configv1beta1.ConditionReady, Status: metav1.ConditionTrue, Reason: configv1beta1.ReasonConnected,
			LastTransitionTime: metav1.Now()}}}}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(append(objects, spoke,
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: metav1.NamespaceSystem, UID: testClusterID}})...).Build()
	r := &Reconciler{Client: c, APIReader: c, OperatorNamespace: "vexplain-hub", Registry: clusters.NewRegistry(),
		parent: parent, sets: map[string]*set{}, ended: make(chan event.GenericEvent),
		backoff: workqueue.NewTypedItemExponentialFailureRateLimiter[string](50*time.Millisecond, time.Second),
		Connect: func(context.Context, *configv1beta1.Spoke) (remote.Clients, error) {
			return remote.Clients{Kube: c}, nil
		},
		newWorkers: workers}
	t.Cleanup(func() { r.stopAll(t.Context()) })
	return r, spoke, c
}

// reconcile reconciles the Spoke cluster-b.
func reconcile(t *testing.T, r *Reconciler) {
	t.Helper()
	_, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKey{Name: testSpoke}})
	require.NoError(t, err)
}

// A worker of a part that can't say when it was last up to date would leave its part at the time the hub first saw the
// Spoke: each part has a worker, and each worker of a part says it.
func TestEachPartHasWorkersThatSayWhenItWasUpToDate(t *testing.T) {
	r := &Reconciler{Registry: clusters.NewRegistry()}
	parts := map[clusters.Part]bool{}
	for _, w := range r.workersOf(testSpoke, remote.Clients{}) {
		if w.part != "" {
			_, ok := w.run.(upToDate)
			require.True(t, ok, w.name)
			parts[w.part] = true
		}
	}
	require.Equal(t, map[clusters.Part]bool{clusters.PartEvidence: true, clusters.PartReports: true}, parts)
}

// A worker whose Start fails ends its set: the set's other worker stops, the Spoke comes back after its back-off,
// which grows with each failure, and its set starts again. A set that ran longer than the last retry interval failed
// anew, and so does a Spoke that is gone: their back-off starts over.
func TestAFailedWorkerEndsItsSetWhichStartsAgainAfterItsBackOff(t *testing.T) {
	const name = testSpoke
	fail := make(chan error)         // what the failing worker of the running set returns
	stopped := make(chan string, 10) // the steady workers that returned, by their set's round
	var rounds atomic.Int32
	r, spoke, c := newTestReconciler(t, t.Context(), func(string, remote.Clients) []worker {
		round := rounds.Add(1)
		return []worker{
			{"steady", "", runner(func(ctx context.Context) error {
				<-ctx.Done()
				stopped <- fmt.Sprint("steady ", round)
				return nil
			})},
			{failing, "", runner(func(ctx context.Context) error {
				select {
				case err := <-fail:
					return err
				case <-ctx.Done():
					return nil
				}
			})},
		}
	})
	// fails fails the running set's failing worker, and returns how long the Spoke took to come back.
	fails := func(round int) time.Duration {
		t.Helper()
		failed := time.Now()
		fail <- errors.New("the worker broke")
		require.Equal(t, fmt.Sprint("steady ", round), receive(t, stopped), "the set's other worker stops")
		require.Equal(t, name, receive(t, r.ended).Object.GetName())
		return time.Since(failed)
	}

	reconcile(t, r)
	require.GreaterOrEqual(t, fails(1), 50*time.Millisecond)
	reconcile(t, r)
	require.EqualValues(t, 2, rounds.Load(), "the set starts again")
	require.GreaterOrEqual(t, fails(2), 100*time.Millisecond, "the back-off grows")
	require.Equal(t, 2, r.backoff.NumRequeues(name))

	reconcile(t, r)
	r.mu.Lock()
	s := r.sets[name]
	r.mu.Unlock()
	s.mu.Lock()
	s.started = s.started.Add(-2 * lastRetry)
	s.mu.Unlock()
	fails(3)
	require.Equal(t, 1, r.backoff.NumRequeues(name), "a set that ran that long failed anew")

	spoke.Finalizers = nil
	require.NoError(t, c.Update(t.Context(), spoke))
	require.NoError(t, c.Delete(t.Context(), spoke))
	reconcile(t, r)
	require.Zero(t, r.backoff.NumRequeues(name), "a Spoke that is gone forgets its back-off")
	require.NotContains(t, r.sets, name)
}

// A set's workers log through a logger that withholds the Spoke's tokens: a cluster's error that echoes the token the
// hub sent comes out without it.
func TestASetWithholdsTheSpokesTokensFromItsWorkersLogs(t *testing.T) {
	const token = "header.payload-of-the-token.signature-of-the-token"
	var mu sync.Mutex
	var lines []string
	parent := logr.NewContext(t.Context(), funcr.New(func(prefix, args string) {
		mu.Lock()
		defer mu.Unlock()
		lines = append(lines, prefix+" "+args)
	}, funcr.Options{}))
	logged := make(chan struct{})
	r, _, _ := newTestReconciler(t, parent, func(string, remote.Clients) []worker {
		return []worker{{"echo", "", runner(func(ctx context.Context) error {
			logf.FromContext(ctx).Error(errors.New("the cluster refused the token "+token), "Could not copy a record")
			close(logged)
			<-ctx.Done()
			return nil
		})}}
	}, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "vexplain-hub", Name: testSpoke + "-credentials"},
		Data: map[string][]byte{remote.TokenKey: []byte(token)}})

	reconcile(t, r)
	receive(t, logged)
	mu.Lock()
	defer mu.Unlock()
	// The set's start, and the worker's line, in either order.
	require.Len(t, lines, 2)
	for _, line := range lines {
		require.Contains(t, line, testSpoke, "the line names its Spoke")
		require.NotContains(t, line, "payload-of-the-token")
	}
	all := strings.Join(lines, "\n")
	require.Contains(t, all, "Started the workers of the Spoke's cluster")
	require.Contains(t, all, "[withheld]")
}

// The Collectors that the registry holds of a cluster go when its Spoke is not Ready, and come back with its set.
func TestTheCollectorsOfASpokeGoWhenItsSetStops(t *testing.T) {
	var r *Reconciler
	r, spoke, c := newTestReconciler(t, t.Context(), func(name string, _ remote.Clients) []worker {
		return []worker{{"heartbeats", "", runner(func(ctx context.Context) error {
			noteWorkloads(r, name)
			<-ctx.Done()
			return nil
		})}}
	})
	reconcile(t, r)
	require.Eventually(t, func() bool { return len(r.Registry.Collectors()) == 1 }, 10*time.Second, 10*time.Millisecond)

	ready := spoke.Status.Conditions[0]
	spoke.Status.Conditions[0].Status = metav1.ConditionFalse
	require.NoError(t, c.Update(t.Context(), spoke))
	reconcile(t, r)
	require.Empty(t, r.Registry.Collectors())

	spoke.Status.Conditions[0] = ready
	require.NoError(t, c.Update(t.Context(), spoke))
	reconcile(t, r)
	require.Eventually(t, func() bool { return len(r.Registry.Collectors()) == 1 }, 10*time.Second, 10*time.Millisecond)
}

// A note that is still in flight as the workers end can't put a Collector back after the cluster stopped.
func TestALateNoteDoesNotRestoreACollectorOfAStoppedSet(t *testing.T) {
	var r *Reconciler
	r, spoke, c := newTestReconciler(t, t.Context(), func(name string, _ remote.Clients) []worker {
		return []worker{{"late-note", "", runner(func(ctx context.Context) error {
			<-ctx.Done()
			noteWorkloads(r, name)
			return nil
		})}}
	})
	reconcile(t, r)
	spoke.Status.Conditions[0].Status = metav1.ConditionFalse
	require.NoError(t, c.Update(t.Context(), spoke))
	reconcile(t, r)
	require.Empty(t, r.Registry.Collectors())
}

// behind is a worker of the part evidence whose time the test sets, and which catches up as it stops, as a copier that
// drains its queue.
type behind struct {
	mu sync.Mutex
	at time.Time
}

func (b *behind) Start(ctx context.Context) error {
	<-ctx.Done()
	b.set(time.Now())
	return nil
}

func (b *behind) UpToDate() time.Time {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.at
}

func (b *behind) set(at time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.at = at
}

// A set that stops while its copier is behind, as when the cluster's token is renewed in the middle of
// a backlog, or as a worker's error ends it, leaves the time where it was, though the stopped copier drains its queue.
// The time moves once the next set's copier is through.
func TestASetThatStopsBehindStaysBehind(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fail := make(chan error)
		copiers := make(chan *behind, 3)
		r, spoke, c := newTestReconciler(t, t.Context(), func(string, remote.Clients) []worker {
			b := &behind{}
			copiers <- b
			return []worker{{"copier", clusters.PartEvidence, b},
				{failing, "", runner(func(ctx context.Context) error {
					select {
					case err := <-fail:
						return err
					case <-ctx.Done():
						return nil
					}
				})}}
		})
		evidence := func() time.Time { return r.Registry.UpToDate()[testSpoke][clusters.PartEvidence] }
		// through has the copier of the running set catch up now, a minute after the set started.
		through := func() time.Time {
			b := receive(t, copiers)
			time.Sleep(time.Minute)
			at := time.Now()
			b.set(at)
			require.Equal(t, at, evidence(), "the copier is through")
			return at
		}

		reconcile(t, r)
		caughtUp := through()
		time.Sleep(10 * time.Minute)
		spoke.Status.TokenExpirationTime = &metav1.Time{Time: time.Now().Add(time.Hour)}
		require.NoError(t, c.Update(t.Context(), spoke))
		reconcile(t, r)
		synctest.Wait()
		require.Equal(t, caughtUp, evidence(), "after the renewed token")
		caughtUp = through()

		time.Sleep(10 * time.Minute)
		fail <- errors.New("the worker broke")
		synctest.Wait()
		require.Equal(t, caughtUp, evidence(), "after the worker's error")
		require.Equal(t, testSpoke, receive(t, r.ended).Object.GetName())
		reconcile(t, r)
		synctest.Wait()
		require.Equal(t, caughtUp, evidence(), "after the set started again")
		through()
	})
}

// A note that is still in flight as the workers of a set that a worker's error ended stop can't put a Collector back.
func TestALateNoteDoesNotRestoreACollectorOfAFailedSet(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var r *Reconciler
		fail := make(chan error)
		r, _, _ = newTestReconciler(t, t.Context(), func(name string, _ remote.Clients) []worker {
			return []worker{{"late-note", "", runner(func(ctx context.Context) error {
				<-ctx.Done()
				noteWorkloads(r, name)
				return nil
			})}, {failing, "", runner(func(context.Context) error { return <-fail })}}
		})
		reconcile(t, r)
		fail <- errors.New("the worker broke")
		synctest.Wait()
		require.Empty(t, r.Registry.Collectors())
	})
}

// noteWorkloads holds a Collector workloads of the cluster named in r's registry, as the writer of its heartbeats notes
// it.
func noteWorkloads(r *Reconciler, name string) {
	r.Registry.SetCollector(name, configv1beta1.CollectorRoleSpoke, "workloads",
		&configv1beta1.Collector{ObjectMeta: metav1.ObjectMeta{Name: "workloads"}})
}

// A worker that returns at once, while the set still starts the following ones, can't race them for the set's record
// of the workers that run, which -race tells.
func TestAWorkerThatReturnsAtOnceDoesNotRaceTheSetsStart(t *testing.T) {
	r, _, _ := newTestReconciler(t, t.Context(), func(string, remote.Clients) []worker {
		ws := []worker{{"quick", "", runner(func(context.Context) error { return nil })}}
		for i := range 20 {
			ws = append(ws, worker{fmt.Sprintf("steady-%d", i), "", runner(func(ctx context.Context) error {
				<-ctx.Done()
				return nil
			})})
		}
		return ws
	})
	reconcile(t, r)
}
