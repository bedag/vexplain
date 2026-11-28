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

package hub

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/apiserver/server"
	"github.com/bedag/vexplain/internal/apiserver/server/servertest"
	"github.com/bedag/vexplain/internal/apiserver/store"
	"github.com/bedag/vexplain/internal/playbook"
)

const (
	cves, roleReview       = "cves", "role-review" // playbooks
	clusterA               = "cluster-a"
	cve1, cve2, cve3, cve4 = "CVE-2026-1111", "CVE-2026-2222", "CVE-2026-3333", "CVE-2026-4444"
	pass, fail, warn       = fleetv1alpha1.OutcomePass, fleetv1alpha1.OutcomeFail, fleetv1alpha1.OutcomeWarn
)

var (
	image = playbook.Ref{Group: "vexplain.bedag.ch", Kind: "Image", Name: "sha256:aa11"}
	shop  = playbook.Ref{Cluster: clusterA, Group: "apps", Kind: "Deployment", Namespace: "team-a", Name: "shop"}
	made  = time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC) // when the fixtures were made
)

func TestReplaceCreatesUpdatesAndDeletes(t *testing.T) {
	first := []fleetv1alpha1.Result{
		result(cves, image, cve1, pass),
		result(cves, image, cve2, fail),
		result(cves, image, cve3, warn),
	}
	kept, gone := first[0], first[2]
	changed, added := result(cves, image, cve2, pass), result(cves, image, cve4, warn)
	// The names sort as the CVEs do: the update of changed comes before the creation of added, whatever the order of the
	// second call.
	for _, tc := range []struct {
		name   string
		writes func(t *testing.T) interceptor.Funcs // what the second call's writes meet; nil: the server alone
		err    func(error) bool                     // nil: none
		want   map[string]fleetv1alpha1.Outcome     // the results that the server holds then, by name
	}{{
		name: "the server holds the results of the second call",
		want: map[string]fleetv1alpha1.Outcome{kept.Name: pass, changed.Name: pass, added.Name: warn},
	}, {
		name:   "an update or a delete that answers NotFound is not an error",
		writes: deletedFirst,
		want:   map[string]fleetv1alpha1.Outcome{kept.Name: pass, added.Name: warn},
	}, {
		name:   "an update that answers Conflict fails the run",
		writes: changedFirst,
		err:    apierrors.IsConflict,
		want:   map[string]fleetv1alpha1.Outcome{kept.Name: pass, changed.Name: fail, gone.Name: warn},
	}, {
		name:   "a create that answers AlreadyExists fails the run before its deletions",
		writes: createdFirst,
		err:    apierrors.IsAlreadyExists,
		want:   map[string]fleetv1alpha1.Outcome{kept.Name: pass, changed.Name: pass, gone.Name: warn, added.Name: warn},
	}} {
		t.Run(tc.name, func(t *testing.T) {
			c := newHub(t)
			require.NoError(t, newResults(c, c).Replace(t.Context(), cves, image, first))
			var writes interceptor.Funcs
			if tc.writes != nil {
				writes = tc.writes(t)
			}
			err := newResults(c, interceptor.NewClient(c, writes)).Replace(t.Context(), cves, image,
				[]fleetv1alpha1.Result{added, kept, changed})
			if tc.err == nil {
				require.NoError(t, err)
			} else {
				require.True(t, tc.err(err), "%v", err)
			}
			got := map[string]fleetv1alpha1.Outcome{}
			for name, r := range held(t, c) {
				got[name] = r.Outcome
			}
			require.Equal(t, tc.want, got)
		})
	}
}

// A run of an unchanged subject, as after every restart, writes nothing, so that neither the store nor any watcher of
// the hub churns. The subject has more results than a page lists, so that the list reads two pages, and their
// properties are empty, which the server drops.
func TestReplaceWritesNothingForUnchangedResults(t *testing.T) {
	c := newHub(t)
	r := newResults(c, c)
	want := make([]fleetv1alpha1.Result, pageSize+1)
	for i := range want {
		want[i] = result(cves, image, fmt.Sprintf("CVE-2026-%05d", i), fail)
		want[i].Properties = map[string]string{}
	}
	require.NoError(t, r.Replace(t.Context(), cves, image, want))
	before := versions(held(t, c))
	require.Len(t, before, pageSize+1)
	for i := range want {
		want[i].Time = metav1.NewTime(made.Add(time.Hour))
	}
	require.NoError(t, r.Replace(t.Context(), cves, image, want))
	require.Equal(t, before, versions(held(t, c)))
}

func TestReplaceLeavesOtherSubjectsAlone(t *testing.T) {
	c := newHub(t)
	r := newResults(c, c)
	own := result(cves, image, cve1, fail)
	otherImage := playbook.Ref{Group: "vexplain.bedag.ch", Kind: "Image", Name: "sha256:bb22"}
	for _, res := range []fleetv1alpha1.Result{own, result(cves, otherImage, cve1, fail), result(roleReview, image, cve1, fail)} {
		require.NoError(t, r.Replace(t.Context(), res.Playbook, playbook.RefOf(res.Subject), []fleetv1alpha1.Result{res}))
	}
	stay := held(t, c)
	require.Len(t, stay, 3)
	delete(stay, own.Name)
	require.NoError(t, r.Replace(t.Context(), cves, image, nil))
	require.Equal(t, stay, held(t, c))
}

// The engine cuts what it writes to what a Result takes. The hub must take a result at each of those bounds, or a run
// that writes one fails again on every retry.
func TestTheServerAcceptsWhatTheEngineWrites(t *testing.T) {
	c := newHub(t)
	pb := strings.Repeat("p", 63) // the longest name of a Playbook
	r := result(pb, image, cve1, fail)
	r.Name = pb + "-" + strings.Repeat("ab", 20) // and the first 40 hex digits of a SHA-256
	r.Rule = ptr.To(strings.Repeat("r", 63))
	r.Message = ptr.To(strings.Repeat("m", 1024))
	r.Finding, r.Properties = map[string]string{}, map[string]string{}
	for i := range 8 {
		r.Finding[fmt.Sprintf("%063d", i)] = strings.Repeat("f", 1024)
	}
	for i := range 512 {
		r.Properties[fmt.Sprintf("%063d", i)] = strings.Repeat("v", 1024)
	}
	require.NoError(t, newResults(c, c).Replace(t.Context(), pb, image, []fleetv1alpha1.Result{r}))
	got, ok := held(t, c)[r.Name]
	require.True(t, ok)
	require.Equal(t, r.Finding, got.Finding)
	require.Equal(t, r.Properties, got.Properties)
	require.Equal(t, r.Message, got.Message)
}

// newHub returns a client of a hub API server over a memory store, which runs until the test ends. Its scheme holds the
// fleet group at v1alpha1 alone: the server's own also holds the internal version, and a typed client can't tell from
// it which version an object is.
func newHub(t *testing.T) client.WithWatch {
	t.Helper()
	scheme := runtime.NewScheme()
	require.NoError(t, fleetv1alpha1.AddToScheme(scheme))
	config := servertest.Start(t, server.ModeHub, store.NewMemory(store.Options{History: 100, Buffer: 100}))
	c, err := client.NewWithWatch(config, client.Options{Scheme: scheme})
	require.NoError(t, err)
	return c
}

// result returns the Result of the playbook pb for the vulnerability id of subject on shop, as the engine writes it:
// with a name of its own, its labels and its owner.
func result(pb string, subject playbook.Ref, id string, outcome fleetv1alpha1.Outcome) fleetv1alpha1.Result {
	s, r := subject.ObjectRef(), shop.ObjectRef()
	return fleetv1alpha1.Result{
		ObjectMeta: metav1.ObjectMeta{
			Name: pb + "-" + s.LabelValue()[:8] + "-" + strings.ToLower(id),
			Labels: map[string]string{
				fleetv1alpha1.LabelPlaybook: pb, fleetv1alpha1.LabelSubject: s.LabelValue(), fleetv1alpha1.LabelResource: r.LabelValue(),
			},
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: configv1alpha1.GroupVersion.String(), Kind: "Playbook", Name: pb, UID: types.UID(pb + "-uid"),
			}},
		},
		Playbook: pb,
		Subject:  s,
		Finding:  map[string]string{"vulnerabilityID": id},
		Resource: r,
		Outcome:  outcome,
		Time:     metav1.NewTime(made),
	}
}

// held returns the results that the hub holds, by name.
func held(t *testing.T, c client.Reader) map[string]fleetv1alpha1.Result {
	t.Helper()
	var list fleetv1alpha1.ResultList
	require.NoError(t, c.List(t.Context(), &list))
	byName := make(map[string]fleetv1alpha1.Result, len(list.Items))
	for _, r := range list.Items {
		byName[r.Name] = r
	}
	return byName
}

// versions returns the resource version and the time of each of results, by name: a diff of the results themselves
// would take testify minutes.
func versions(results map[string]fleetv1alpha1.Result) map[string]string {
	v := make(map[string]string, len(results))
	for name, r := range results {
		v[name] = r.ResourceVersion + " " + r.Time.UTC().Format(time.RFC3339)
	}
	return v
}

// deletedFirst returns writes whose updates and deletes meet their object deleted, as when the garbage collection of a
// Playbook deletes it after the list.
func deletedFirst(t *testing.T) interceptor.Funcs {
	return interceptor.Funcs{
		Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			require.NoError(t, c.Delete(ctx, obj))
			return c.Update(ctx, obj, opts...)
		},
		Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			require.NoError(t, c.Delete(ctx, obj))
			return c.Delete(ctx, obj, opts...)
		},
	}
}

// changedFirst returns writes whose updates meet their object changed since the list, as by another writer.
func changedFirst(t *testing.T) interceptor.Funcs {
	return interceptor.Funcs{
		Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			patch := client.RawPatch(types.MergePatchType, []byte(`{"metadata":{"labels":{"changed":"yes"}}}`))
			require.NoError(t, c.Patch(ctx, obj.DeepCopyObject().(client.Object), patch))
			return c.Update(ctx, obj, opts...)
		},
	}
}

// createdFirst returns writes whose creates meet their object created, as when a page of the list missed it.
func createdFirst(t *testing.T) interceptor.Funcs {
	return interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			require.NoError(t, c.Create(ctx, obj.DeepCopyObject().(client.Object))) // a create sets the version of what it sends
			return c.Create(ctx, obj, opts...)
		},
	}
}
