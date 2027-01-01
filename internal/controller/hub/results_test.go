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
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	fleetv1beta1 "github.com/bedag/vexplain/api/fleet/v1beta1"
	"github.com/bedag/vexplain/internal/apiserver/server"
	"github.com/bedag/vexplain/internal/apiserver/server/servertest"
	"github.com/bedag/vexplain/internal/apiserver/sqlstore"
	"github.com/bedag/vexplain/internal/apiserver/store"
	"github.com/bedag/vexplain/internal/engine"
	"github.com/bedag/vexplain/internal/fleetclient"
	"github.com/bedag/vexplain/internal/playbook"
	"github.com/bedag/vexplain/internal/playbook/playbooktest"
)

const (
	cves, roleReview       = "cves", "role-review" // playbooks
	clusterA               = "cluster-a"
	cve1, cve2, cve3, cve4 = "CVE-2026-1111", "CVE-2026-2222", "CVE-2026-3333", "CVE-2026-4444"
	pass, fail, warn       = fleetv1beta1.OutcomePass, fleetv1beta1.OutcomeFail, fleetv1beta1.OutcomeWarn
)

var (
	image      = playbook.Ref{Group: "vexplain.bedag.ch", Kind: "Image", Name: "sha256:aa11"}
	otherImage = playbook.Ref{Group: "vexplain.bedag.ch", Kind: "Image", Name: "sha256:bb22"}
	shop       = playbook.Ref{Cluster: clusterA, Group: "apps", Kind: "Deployment", Namespace: "team-a", Name: "shop"}
	made       = time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC) // when the fixtures were made
)

func TestReplaceCreatesUpdatesAndDeletes(t *testing.T) {
	first := []fleetv1beta1.Result{
		result(cves, image, cve1, pass),
		judged(result(cves, image, cve2, fail), "affected", "the vulnerable function is called", "affected"),
		result(cves, image, cve3, warn),
	}
	kept, gone := first[0], first[2]
	// changed says something else in all but its finding: its outcome, rule, message and property.
	changed := judged(result(cves, image, cve2, pass), "mitigated-by-config", "the vulnerable feature is turned off", "not_affected")
	added := result(cves, image, cve4, warn)
	// changed's name sorts before added's, 4cbfffaf against 9d4769bd: the update of changed comes before the creation of
	// added, whatever the order of the second call.
	require.Less(t, changed.Name, added.Name)
	for _, tc := range []struct {
		name   string
		writes func(t *testing.T) interceptor.Funcs // what the second call's writes meet; nil: the server alone
		err    func(error) bool                     // nil: none
		want   []fleetv1beta1.Result                // what the server holds then
	}{{
		name: "the server holds the results of the second call",
		want: []fleetv1beta1.Result{kept, changed, added},
	}, {
		// The update of changed answers NotFound, so it is created instead: a run must leave no wanted result out.
		name:   "an update or a delete that answers NotFound is not an error",
		writes: deletedFirst,
		want:   []fleetv1beta1.Result{kept, changed, added},
	}, {
		name:   "an update that answers Conflict fails the run",
		writes: changedFirst,
		err:    apierrors.IsConflict,
		want:   []fleetv1beta1.Result{kept, first[1], gone},
	}, {
		name:   "a create that answers AlreadyExists adopts the result",
		writes: createdFirst,
		want:   []fleetv1beta1.Result{kept, changed, added},
	}} {
		t.Run(tc.name, func(t *testing.T) {
			c := newHub(t)
			require.NoError(t, newResults(c, c, &counts{}).Replace(t.Context(), cves, image, first, nil, made))
			var writes interceptor.Funcs
			if tc.writes != nil {
				writes = tc.writes(t)
			}
			err := newResults(c, interceptor.NewClient(c, writes), &counts{}).Replace(t.Context(), cves, image,
				[]fleetv1beta1.Result{added, kept, changed}, nil, made)
			requireError(t, tc.err, err)
			require.Equal(t, said(tc.want...), said(held(t, c)...))
		})
	}
}

// A result that the list missed, as one created after the list had read past its name, answers its create with
// AlreadyExists. The run adopts it. An adoption that fails fails the run, whose retry lists again and leaves the wanted
// result.
func TestReplaceAdoptsAResultThatItsListMissed(t *testing.T) {
	want := result(cves, image, cve1, fail)
	stray := *want.DeepCopy()
	stray.Outcome = pass
	for _, tc := range []struct {
		name   string
		writes func(t *testing.T) interceptor.Funcs // nil: the server alone
		err    func(error) bool                     // nil: none
		holds  []fleetv1beta1.Result                // what the server holds then
	}{
		{name: "it is updated to the wanted result", holds: []fleetv1beta1.Result{want}},
		{name: "a Conflict on its update fails the run", writes: changedFirst, err: apierrors.IsConflict,
			holds: []fleetv1beta1.Result{stray}},
		// The garbage collector can remove it between the read and the update, as the result of a Playbook deleted
		// and created again under its name.
		{name: "its update finding the result gone fails the run", writes: deletedFirst, err: apierrors.IsNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newHub(t)
			require.NoError(t, c.Create(t.Context(), stray.DeepCopy()))
			var writes interceptor.Funcs
			if tc.writes != nil {
				writes = tc.writes(t)
			}
			err := newResults(blind(c), interceptor.NewClient(c, writes), &counts{}).Replace(t.Context(), cves, image, []fleetv1beta1.Result{want}, nil, made)
			requireError(t, tc.err, err)
			require.Equal(t, said(tc.holds...), said(held(t, c)...))

			require.NoError(t, newResults(c, c, &counts{}).Replace(t.Context(), cves, image, []fleetv1beta1.Result{want}, nil, made), "the retry")
			require.Equal(t, said(want), said(held(t, c)...))
		})
	}
}

// ownOn is the image's own result on the resource, one without a finding, with the outcome.
func ownOn(resource string, outcome fleetv1beta1.Outcome) fleetv1beta1.Result {
	r := result(cves, image, cve1, outcome)
	r.Finding, r.Resource.Name = nil, resource
	r.Name, r.Labels = fleetv1beta1.ResultName(cves, r.Subject, nil, r.Resource), r.DerivedLabels()
	return r
}

// byName sorts rs by name.
func byName(rs ...fleetv1beta1.Result) []fleetv1beta1.Result {
	slices.SortFunc(rs, func(a, b fleetv1beta1.Result) int { return cmp.Compare(a.Name, b.Name) })
	return rs
}

// noting is c, and notes in written each write and the name of its object.
func noting(c client.WithWatch, written *[]string) client.WithWatch {
	return interceptor.NewClient(c, interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			*written = append(*written, "create "+obj.GetName())
			return c.Create(ctx, obj, opts...)
		},
		Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			*written = append(*written, "update "+obj.GetName())
			return c.Update(ctx, obj, opts...)
		},
		Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			*written = append(*written, "delete "+obj.GetName())
			return c.Delete(ctx, obj, opts...)
		},
	})
}

// The subject's own results, those without a finding, are written after the results of its findings, each group in name
// order, and before the deletes: an own result that says that the findings are listed never stands before they do.
func TestReplaceWritesTheSubjectsOwnResultsLast(t *testing.T) {
	own := byName(ownOn("shop", pass), ownOn("shop-canary", pass))
	found := byName(result(cves, image, cve1, warn), result(cves, image, cve2, warn), result(cves, image, cve3, warn))
	gone := result(cves, image, cve4, warn)
	require.Less(t, own[0].Name, found[len(found)-1].Name, "in name order, an own result would come before a finding's")
	c := newHub(t)
	require.NoError(t, newResults(c, c, &counts{}).Replace(t.Context(), cves, image, []fleetv1beta1.Result{gone}, nil, made))
	var written []string

	require.NoError(t, newResults(c, noting(c, &written), &counts{}).Replace(t.Context(), cves, image,
		slices.Concat(own, found), nil, made))

	want := make([]string, 0, len(found)+len(own)+1)
	for _, r := range slices.Concat(found, own) {
		want = append(want, "create "+r.Name)
	}
	require.Equal(t, append(want, "delete "+gone.Name), written)
}

// Of the subject's own results on several resources, the one that takes a pass back is written before the findings'
// results, and the others, a new pass and one that stays among them, after them.
func TestReplaceTakesAPassBackFirstAmongOwnResults(t *testing.T) {
	own := byName(ownOn("shop", pass), ownOn("shop-canary", pass), ownOn("shop-jobs", pass))
	fresh, stays, back := own[0], own[1], own[2] // back comes last by name
	was := fresh
	was.Outcome = fleetv1beta1.OutcomeError
	c := newHub(t)
	require.NoError(t, newResults(c, c, &counts{}).Replace(t.Context(), cves, image,
		[]fleetv1beta1.Result{was, stays, back}, nil, made))
	stays.Message, back.Outcome = ptr.To("no finding is open"), warn
	found := result(cves, image, cve1, warn)
	var written []string

	require.NoError(t, newResults(c, noting(c, &written), &counts{}).Replace(t.Context(), cves, image,
		[]fleetv1beta1.Result{fresh, stays, back, found}, nil, made))

	require.Equal(t, []string{"update " + back.Name, "create " + found.Name, "update " + fresh.Name,
		"update " + stays.Name}, written)
}

// While the write of a finding's result fails at every try, the subject's own result is no pass: a stored pass that no
// longer holds is taken back before that write, and a new pass waits for it.
func TestReplaceLeavesNoOwnPassWhileAFindingsWriteFails(t *testing.T) {
	for _, tc := range []struct {
		name     string
		from, to fleetv1beta1.Outcome
		want     fleetv1beta1.Outcome
	}{
		{name: "a pass that becomes an error", from: pass, to: fleetv1beta1.OutcomeError,
			want: fleetv1beta1.OutcomeError},
		{name: "a pass that becomes a warn", from: pass, to: warn, want: warn},
		{name: "an error that becomes a pass", from: fleetv1beta1.OutcomeError, to: pass,
			want: fleetv1beta1.OutcomeError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newHub(t)
			require.NoError(t, newResults(c, c, &counts{}).Replace(t.Context(), cves, image,
				[]fleetv1beta1.Result{ownOn("shop", tc.from)}, nil, made))
			refuses := interceptor.NewClient(c, interceptor.Funcs{
				Create: func(context.Context, client.WithWatch, client.Object, ...client.CreateOption) error {
					return errors.New("the finding's result can't be written")
				},
			})

			require.ErrorContains(t, newResults(c, refuses, &counts{}).Replace(t.Context(), cves, image,
				[]fleetv1beta1.Result{result(cves, image, cve1, warn), ownOn("shop", tc.to)}, nil, made),
				"the finding's result can't be written")

			var own fleetv1beta1.Result
			require.NoError(t, c.Get(t.Context(), client.ObjectKey{Name: ownOn("shop", tc.to).Name}, &own))
			require.Equal(t, tc.want, own.Outcome)
		})
	}
}

// unchanged decides which results a run writes: what the engine says counts, its time and the server's metadata don't.
func TestUnchangedComparesAllButTheTime(t *testing.T) {
	base := judged(result(cves, image, cve1, fail), "affected", "the vulnerable function is called", "affected")
	for _, tc := range []struct {
		name      string
		change    func(old, want *fleetv1beta1.Result)
		unchanged bool
	}{
		{"another playbook", func(_, w *fleetv1beta1.Result) { w.Playbook = roleReview }, false},
		{"another subject", func(_, w *fleetv1beta1.Result) { w.Subject = otherImage.ObjectRef() }, false},
		{"another finding", func(_, w *fleetv1beta1.Result) { w.Finding["vulnerabilityID"] = cve2 }, false},
		{"another resource", func(_, w *fleetv1beta1.Result) { w.Resource.Name = canaryName }, false},
		{"another outcome", func(_, w *fleetv1beta1.Result) { w.Outcome = pass }, false},
		{"another rule", func(_, w *fleetv1beta1.Result) { w.Rule = ptr.To("mitigated-by-config") }, false},
		{"another message", func(_, w *fleetv1beta1.Result) { w.Message = ptr.To("the vulnerable feature is turned off") }, false},
		{"another property", func(_, w *fleetv1beta1.Result) { w.Properties["vex.status"] = "not_affected" }, false},
		{"a label less", func(_, w *fleetv1beta1.Result) { delete(w.Labels, fleetv1beta1.LabelResource) }, false},
		{"another owner", func(_, w *fleetv1beta1.Result) { w.OwnerReferences[0].UID = "cves-uid-2" }, false},
		{"another time", func(_, w *fleetv1beta1.Result) { w.Time = metav1.NewTime(made.Add(time.Hour)) }, true},
		{"the metadata that the server sets", func(o, _ *fleetv1beta1.Result) {
			o.ResourceVersion, o.UID, o.CreationTimestamp = "42", "cves-result-uid", metav1.NewTime(made)
		}, true},
		{"empty properties where there were none", func(o, w *fleetv1beta1.Result) {
			o.Properties, w.Properties = nil, map[string]string{}
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old, want := base.DeepCopy(), base.DeepCopy()
			tc.change(old, want)
			require.Equal(t, tc.unchanged, unchanged(old, want))
		})
	}
}

// A run of an unchanged subject, as after every restart, writes nothing, so that neither the store nor any watcher of
// the hub churns. The subject has more results than a page lists, so that the list reads two pages, and their
// properties are empty, which the server drops.
func TestReplaceWritesNothingForUnchangedResults(t *testing.T) {
	c := newHub(t)
	r := newResults(c, c, &counts{})
	want := make([]fleetv1beta1.Result, fleetclient.PageSize+1)
	for i := range want {
		want[i] = result(cves, image, fmt.Sprintf("CVE-2026-%05d", i), fail)
		want[i].Properties = map[string]string{}
	}
	require.NoError(t, r.Replace(t.Context(), cves, image, want, nil, made))
	before := versions(held(t, c))
	require.Len(t, before, fleetclient.PageSize+1)
	for i := range want {
		want[i].Time = metav1.NewTime(made.Add(time.Hour))
	}
	var pages []page
	require.NoError(t, newResults(recording(c, &pages), c, &counts{}).Replace(t.Context(), cves, image, want, nil, made))
	require.Equal(t, before, versions(held(t, c)))
	require.Equal(t, []page{{limit: 500, items: 500, continues: true}, {limit: 500, items: 1}}, pages)
}

// The SQL store selects by labels through its labels table, so the list of a subject's results reads them alone: one
// page, though the results of cves, which sort before role-review's, would fill a page of their own.
func TestReplaceReadsOnlyTheSubjectsResults(t *testing.T) {
	s, err := sqlstore.OpenSQLite(t.Context(), filepath.Join(t.TempDir(), "store.db"), store.Options{History: 100, Buffer: 100})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	c := hubOver(t, s)
	r := newResults(c, c, &counts{})
	others := make([]fleetv1beta1.Result, fleetclient.PageSize)
	for i := range others {
		others[i] = result(cves, otherImage, fmt.Sprintf("CVE-2026-%05d", i), fail)
	}
	require.NoError(t, r.Replace(t.Context(), cves, otherImage, others, nil, made))
	kept, gone := result(roleReview, image, cve1, fail), result(roleReview, image, cve2, fail)
	require.NoError(t, r.Replace(t.Context(), roleReview, image, []fleetv1beta1.Result{kept, gone}, nil, made))
	stay := versions(held(t, c))
	delete(stay, gone.Name)
	var pages []page
	require.NoError(t, newResults(recording(c, &pages), c, &counts{}).Replace(t.Context(), roleReview, image, []fleetv1beta1.Result{kept}, nil, made))
	require.Equal(t, []page{{limit: 500, items: 2}}, pages)
	require.Equal(t, stay, versions(held(t, c)))
}

const heldOpen = "held open: test"

func TestReplaceHoldsOpenThePassAndSkipOfAKeptResource(t *testing.T) {
	c := newHub(t)
	r := newResults(c, c, &counts{})
	other := shop
	other.Namespace = teamB
	at := func(res fleetv1beta1.Result, resource playbook.Ref) fleetv1beta1.Result {
		res.Resource = resource.ObjectRef()
		res.Name, res.Labels = fleetv1beta1.ResultName(cves, res.Subject, res.Finding, res.Resource), res.DerivedLabels()
		return res
	}
	passed := judged(result(cves, image, cve1, pass), "mitigated", "fine", "not_affected")
	passed.Properties[fleetv1beta1.PropertyUrgency] = string(configv1beta1.RuleUrgencyImmediate) // which a pass isn't labelled with
	passed = at(passed, other)
	skipped := at(result(cves, image, cve2, fleetv1beta1.OutcomeSkip), other)
	own := result(cves, image, cve1, pass)
	own.Finding = nil
	own = at(own, other)
	failed := at(result(cves, image, cve3, fail), other)
	warned := at(result(cves, image, cve4, warn), other)
	errored := at(result(cves, image, "CVE-2026-5555", fleetv1beta1.OutcomeError), other)
	elsewhere := result(cves, image, cve1, pass) // shop, which is not kept
	all := []fleetv1beta1.Result{passed, skipped, own, failed, warned, errored, elsewhere}
	require.NoError(t, r.Replace(t.Context(), cves, image, all, nil, made))
	before := versions(held(t, c))

	later := made.Add(time.Hour)
	require.NoError(t, r.Replace(t.Context(), cves, image, []fleetv1beta1.Result{elsewhere},
		[]engine.Kept{{Resource: other, HeldOpen: heldOpen, MissingEvidence: playbooktest.Presence}}, later))
	now := map[string]fleetv1beta1.Result{}
	for _, res := range held(t, c) {
		now[res.Name] = res
	}
	require.Len(t, now, len(all), "nothing of a kept resource is deleted")
	for _, res := range []fleetv1beta1.Result{passed, skipped, own} {
		got := now[res.Name]
		require.Equal(t, warn, got.Outcome)
		require.Nil(t, got.Rule)
		properties := map[string]string{"missingEvidence": playbooktest.Presence}
		if res.Name == own.Name {
			properties["reason"] = "LabelsUnknown" // the subject's own result alone says why in a word
		}
		require.Equal(t, properties, got.Properties)
		require.Equal(t, heldOpen, *got.Message)
		require.True(t, got.Time.Time.Equal(later), "the run's time")
		require.Equal(t, res.Labels, got.Labels)
		require.Equal(t, res.OwnerReferences, got.OwnerReferences)
	}
	for _, res := range []fleetv1beta1.Result{failed, warned, errored, elsewhere} {
		require.Equal(t, before[res.Name], now[res.Name].ResourceVersion+" "+now[res.Name].Time.UTC().Format(time.RFC3339), "untouched")
	}

	// A second run finds them held open already, and writes nothing.
	held2 := versions(held(t, c))
	require.NoError(t, r.Replace(t.Context(), cves, image, []fleetv1beta1.Result{elsewhere},
		[]engine.Kept{{Resource: other, HeldOpen: heldOpen}}, later.Add(time.Hour)))
	require.Equal(t, held2, versions(held(t, c)))
}

func TestReplaceHoldsOpenAPassBesideAKeptResultThatTheServerRefuses(t *testing.T) {
	s := store.NewMemory(store.Options{History: 100, Buffer: 100})
	c := hubOver(t, s)
	refused, open := shop, shop
	refused.Namespace, open.Namespace = teamB, "team-c"
	at := func(res fleetv1beta1.Result, resource playbook.Ref) fleetv1beta1.Result {
		res.Resource = resource.ObjectRef()
		res.Name, res.Labels = fleetv1beta1.ResultName(cves, res.Subject, res.Finding, res.Resource), res.DerivedLabels()
		return res
	}
	judgedNow, gone := shop, shop
	judgedNow.Namespace, gone.Namespace = "team-d", "team-e"
	failed := at(result(cves, image, cve2, fail), refused)
	passed := at(judged(result(cves, image, cve1, pass), "mitigated", "fine", "not_affected"), open)
	stale := at(result(cves, image, cve3, fail), gone)
	fresh := at(result(cves, image, cve3, fail), judgedNow)
	storeAsBefore(t, s, failed)
	storeAsBefore(t, s, passed)
	storeAsBefore(t, s, stale)
	invalid := apierrors.NewInvalid(fleetv1beta1.SchemeGroupVersion.WithKind("Result").GroupKind(), failed.Name, nil)
	writes := interceptor.Funcs{Update: func(ctx context.Context, c client.WithWatch, obj client.Object,
		opts ...client.UpdateOption) error {
		if obj.GetName() == failed.Name {
			return invalid
		}
		return c.Update(ctx, obj, opts...)
	}}
	later := made.Add(time.Hour)
	// The refused result comes first among the kept resources, and the pass after it.
	err := newResults(c, interceptor.NewClient(c, writes), &counts{}).Replace(t.Context(), cves, image,
		[]fleetv1beta1.Result{fresh},
		[]engine.Kept{{Resource: refused, HeldOpen: heldOpen}, {Resource: open, HeldOpen: heldOpen}}, later)
	require.True(t, apierrors.IsInvalid(err), "the refusal is returned: %v", err)
	var refusedErr *engine.RefusedError
	require.ErrorAs(t, err, &refusedErr, "as refusals alone")
	require.Len(t, refusedErr.Refusals, 1)
	var got fleetv1beta1.Result
	require.NoError(t, c.Get(t.Context(), client.ObjectKey{Name: passed.Name}, &got))
	require.Equal(t, warn, got.Outcome, "the pass is held open")
	require.NoError(t, c.Get(t.Context(), client.ObjectKey{Name: fresh.Name}, &got), "the run's result is written")
	require.True(t, apierrors.IsNotFound(c.Get(t.Context(), client.ObjectKey{Name: stale.Name}, &got)),
		"the result that the run no longer makes is deleted")
}

// storeAsBefore writes r into s as a hub held it before a Result carried a label per field of its finding: with the
// four labels of its playbook, subject, resource and cluster alone, which the API server no longer takes.
func storeAsBefore(t *testing.T, s store.Store, r fleetv1beta1.Result) {
	t.Helper()
	old := map[string]string{}
	for _, l := range []string{
		fleetv1beta1.LabelPlaybook, fleetv1beta1.LabelSubject, fleetv1beta1.LabelResource, fleetv1beta1.LabelCluster,
	} {
		old[l] = r.DerivedLabels()[l]
	}
	r.Labels = old
	r.APIVersion, r.Kind = fleetv1beta1.SchemeGroupVersion.String(), "Result"
	data, err := json.Marshal(r)
	require.NoError(t, err)
	_, err = s.Create(t.Context(), store.Object{
		Key:    store.Key{Resource: fleetv1beta1.SchemeGroupVersion.WithResource("results").GroupResource(), Name: r.Name},
		Labels: old, Data: data,
	})
	require.NoError(t, err)
}

func TestReplaceLabelsAnewWhatItKeeps(t *testing.T) {
	other := shop
	other.Namespace = teamB
	at := func(res fleetv1beta1.Result) fleetv1beta1.Result {
		res.Resource = other.ObjectRef()
		res.Name, res.Labels = fleetv1beta1.ResultName(cves, res.Subject, res.Finding, res.Resource), res.DerivedLabels()
		return res
	}
	passed := at(judged(result(cves, image, cve1, pass), "mitigated", "fine", "not_affected"))
	failed := at(judged(result(cves, image, cve2, fail), "affected", "called", "affected"))
	warned := at(result(cves, image, cve3, warn))
	later := made.Add(time.Hour)
	for _, tc := range []struct {
		name string
		kept engine.Kept
		want fleetv1beta1.Result // the pass afterwards
	}{{
		name: "a pass is held open",
		kept: engine.Kept{Resource: other, HeldOpen: heldOpen},
		want: func() fleetv1beta1.Result {
			w := passed
			w.Outcome, w.Rule, w.Properties, w.Message = warn, nil, nil, ptr.To(heldOpen)
			return w
		}(),
	}, {
		name: "a pass stays a pass without a message to hold it open",
		kept: engine.Kept{Resource: other},
		want: passed,
	}} {
		t.Run(tc.name, func(t *testing.T) {
			s := store.NewMemory(store.Options{History: 100, Buffer: 100})
			c := hubOver(t, s)
			// An upgraded hub holds results with the managed fields that it stored them with.
			stale := []metav1.ManagedFieldsEntry{{
				Manager: "kubectl", Operation: metav1.ManagedFieldsOperationUpdate, APIVersion: "fleet.vexplain.bedag.ch/v1alpha1",
				FieldsType: "FieldsV1", FieldsV1: &metav1.FieldsV1{Raw: []byte("{}")},
			}}
			for _, r := range []fleetv1beta1.Result{passed, failed, warned} {
				r.ManagedFields = stale
				storeAsBefore(t, s, r)
			}
			r := newResults(c, c, &counts{})
			require.NoError(t, r.Replace(t.Context(), cves, image, nil, []engine.Kept{tc.kept}, later))
			require.Equal(t, said(tc.want, failed, warned), said(held(t, c)...), "every result has its labels")
			for _, got := range held(t, c) {
				if got.Name != passed.Name || tc.kept.HeldOpen == "" {
					require.True(t, got.Time.Time.Equal(made), "the time of %s", got.Name)
				} else {
					require.True(t, got.Time.Time.Equal(later), "the held-open pass has the run's time")
				}
				for _, m := range got.ManagedFields {
					require.NotEqual(t, "kubectl", m.Manager, "the stored managed fields of %s are gone", got.Name)
				}
			}
			again := versions(held(t, c))
			require.NoError(t, r.Replace(t.Context(), cves, image, nil, []engine.Kept{tc.kept}, later.Add(time.Hour)))
			require.Equal(t, again, versions(held(t, c)), "a second run writes nothing")
		})
	}
}

func TestReplaceLeavesTheTimeWhereOnlyLabelsAreNew(t *testing.T) {
	s := store.NewMemory(store.Options{History: 100, Buffer: 100})
	c := hubOver(t, s)
	same, other := result(cves, image, cve1, pass), result(cves, image, cve2, pass)
	storeAsBefore(t, s, same)
	storeAsBefore(t, s, other)
	later := made.Add(time.Hour)
	// The engine builds what it wants with the run's time.
	renewed, other := same, other
	renewed.Time, other.Time, other.Message = metav1.NewTime(later), metav1.NewTime(later), ptr.To("another message")
	require.NoError(t, newResults(c, c, &counts{}).Replace(t.Context(), cves, image, []fleetv1beta1.Result{renewed, other}, nil, later))
	got := said(held(t, c)...)
	require.Equal(t, said(renewed, other), got, "both have their labels")
	for _, res := range held(t, c) {
		if res.Name == same.Name {
			require.True(t, res.Time.Time.Equal(made), "the first keeps its time")
		} else {
			require.True(t, res.Time.Time.Equal(later), "the second has the run's")
		}
	}
}

func TestReplaceLeavesOtherSubjectsAlone(t *testing.T) {
	c := newHub(t)
	r := newResults(c, c, &counts{})
	own := result(cves, image, cve1, fail)
	for _, res := range []fleetv1beta1.Result{own, result(cves, otherImage, cve1, fail), result(roleReview, image, cve1, fail)} {
		require.NoError(t, r.Replace(t.Context(), res.Playbook, playbook.RefOf(res.Subject), []fleetv1beta1.Result{res}, nil, made))
	}
	stay := versions(held(t, c))
	require.Len(t, stay, 3)
	delete(stay, own.Name)
	require.NoError(t, r.Replace(t.Context(), cves, image, nil, nil, made))
	require.Equal(t, stay, versions(held(t, c)))
}

// The engine cuts what it writes to what a Result takes. The hub must take a result at each of those bounds, or a run
// that writes one fails again on every retry, and a name whose digest isn't of the finding that the result holds, since
// the engine hashes the finding before it cuts it.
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
	r.Labels = r.DerivedLabels()
	require.NoError(t, newResults(c, c, &counts{}).Replace(t.Context(), pb, image, []fleetv1beta1.Result{r}, nil, made))
	require.Equal(t, said(r), said(held(t, c)...))
}

// newHub returns a client of a hub API server over a memory store, which runs until the test ends.
func newHub(t *testing.T) client.WithWatch {
	t.Helper()
	_, c := serveHub(t)
	return c
}

// serveHub starts a hub API server over a memory store, which runs until the test ends, and returns its config and a
// client of it.
func serveHub(t *testing.T) (*rest.Config, client.WithWatch) {
	t.Helper()
	config := servertest.Start(t, server.ModeHub, store.NewMemory(store.Options{History: 100, Buffer: 100}))
	return config, clientOf(t, config)
}

// hubOver returns a client of a hub API server over s, which runs until the test ends.
func hubOver(t *testing.T, s store.Store) client.WithWatch {
	t.Helper()
	return clientOf(t, servertest.Start(t, server.ModeHub, s))
}

// clientOf returns a client of the hub API server of config. Its scheme holds the fleet group at v1alpha1 alone: the
// server's own also holds the internal version, and a typed client can't tell from it which version an object is.
func clientOf(t *testing.T, config *rest.Config) client.WithWatch {
	t.Helper()
	scheme := runtime.NewScheme()
	require.NoError(t, fleetv1alpha1.AddToScheme(scheme))
	require.NoError(t, fleetv1beta1.AddToScheme(scheme))
	c, err := client.NewWithWatch(config, client.Options{Scheme: scheme})
	require.NoError(t, err)
	return c
}

// result returns the Result of the playbook pb for the vulnerability id of subject on shop, as the engine writes it:
// with its name, its labels and its owner.
func result(pb string, subject playbook.Ref, id string, outcome fleetv1beta1.Outcome) fleetv1beta1.Result {
	r := fleetv1beta1.Result{
		ObjectMeta: metav1.ObjectMeta{
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: configv1beta1.GroupVersion.String(), Kind: "Playbook", Name: pb, UID: types.UID(pb + "-uid"),
			}},
		},
		Playbook: pb,
		Subject:  subject.ObjectRef(),
		Finding:  map[string]string{"vulnerabilityID": id},
		Resource: shop.ObjectRef(),
		Outcome:  outcome,
		Time:     metav1.NewTime(made),
	}
	r.Name, r.Labels = fleetv1beta1.ResultName(pb, r.Subject, r.Finding, r.Resource), r.DerivedLabels()
	return r
}

// judged returns r with a rule, a message and the property vex.status, as a rule that decided writes them.
func judged(r fleetv1beta1.Result, rule, message, status string) fleetv1beta1.Result {
	r.Rule, r.Message, r.Properties = ptr.To(rule), ptr.To(message), map[string]string{"vex.status": status}
	return r
}

// held returns the results that the hub holds.
func held(t *testing.T, c client.Reader) []fleetv1beta1.Result {
	t.Helper()
	var list fleetv1beta1.ResultList
	require.NoError(t, c.List(t.Context(), &list))
	return list.Items
}

// said returns what each of results says, by name: all that the engine writes but the time, without the metadata that
// the server sets.
func said(results ...fleetv1beta1.Result) map[string]fleetv1beta1.Result {
	byName := make(map[string]fleetv1beta1.Result, len(results))
	for _, r := range results {
		byName[r.Name] = fleetv1beta1.Result{
			ObjectMeta: metav1.ObjectMeta{Name: r.Name, Labels: r.Labels, OwnerReferences: r.OwnerReferences},
			Playbook:   r.Playbook, Subject: r.Subject, Finding: r.Finding, Resource: r.Resource, Outcome: r.Outcome,
			Rule: r.Rule, Message: r.Message, Properties: r.Properties,
		}
	}
	return byName
}

// versions returns the resource version and the time of each of results, by name: a diff of hundreds of whole results
// would take testify minutes.
func versions(results []fleetv1beta1.Result) map[string]string {
	v := make(map[string]string, len(results))
	for _, r := range results {
		v[r.Name] = r.ResourceVersion + " " + r.Time.UTC().Format(time.RFC3339)
	}
	return v
}

// requireError checks that err is nil when is is, and else that is accepts it.
func requireError(t *testing.T, is func(error) bool, err error) {
	t.Helper()
	if is == nil {
		require.NoError(t, err)
		return
	}
	require.True(t, is(err), "%v", err)
}

// page is what a list of results asked for and got.
type page struct {
	limit     int64
	items     int
	continues bool
}

// recording returns c with each list of results that it makes recorded in pages.
func recording(c client.WithWatch, pages *[]page) client.WithWatch {
	return interceptor.NewClient(c, interceptor.Funcs{
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if err := c.List(ctx, list, opts...); err != nil {
				return err
			}
			got := list.(*fleetv1beta1.ResultList)
			*pages = append(*pages, page{(&client.ListOptions{}).ApplyOptions(opts).Limit, len(got.Items), got.Continue != ""})
			return nil
		},
	})
}

// blind returns c with lists of results that find none, as a list that read past their names before they were created.
func blind(c client.WithWatch) client.WithWatch {
	return interceptor.NewClient(c, interceptor.Funcs{
		List: func(context.Context, client.WithWatch, client.ObjectList, ...client.ListOption) error { return nil },
	})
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

// changedFirst returns writes whose updates meet their object changed since it was read, as by another writer: in an
// annotation, which leaves what it says alone.
func changedFirst(t *testing.T) interceptor.Funcs {
	return interceptor.Funcs{
		Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			patch := client.RawPatch(types.MergePatchType, []byte(`{"metadata":{"annotations":{"changed":"yes"}}}`))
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
