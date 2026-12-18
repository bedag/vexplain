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
	"errors"
	"fmt"
	"maps"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/engine"
	"github.com/bedag/vexplain/internal/playbook"
	"github.com/bedag/vexplain/internal/playbook/playbooktest"
)

const immediate, outOfCycle = string(configv1alpha1.RuleUrgencyImmediate), string(configv1alpha1.RuleUrgencyOutOfCycle)

func TestTheCountsFollowTheResults(t *testing.T) {
	c := newHub(t)
	cs := &counts{}
	r := newResults(c, c, cs)
	other := shop
	other.Namespace = teamB
	elsewhere := shop
	elsewhere.Cluster = "cluster-b"
	urgent := at(urgentOf(judged(result(cves, image, cve1, fail), "affected", "called", "affected"), immediate), shop)
	open := at(result(cves, image, cve2, warn), shop)
	passed := at(judged(result(cves, image, cve3, pass), "mitigated", "fine", "not_affected"), shop)
	away := at(result(cves, image, cve4, fail), elsewhere)
	// A pass with an urgency, which it isn't labelled with: held open, it is a warn without one.
	keptPass := at(urgentOf(judged(result(cves, image, cve1, pass), "mitigated", "fine", "not_affected"), immediate), other)
	keptFail := at(urgentOf(result(cves, image, cve2, fail), outOfCycle), other)
	another := result(cves, otherImage, cve1, fail)
	review := result(roleReview, image, cve1, warn)

	require.NoError(t, r.Replace(t.Context(), cves, otherImage, []fleetv1alpha1.Result{another}, nil, made))
	require.NoError(t, r.Replace(t.Context(), roleReview, image, []fleetv1alpha1.Result{review}, nil, made))
	for _, step := range []struct {
		name string
		want []fleetv1alpha1.Result
		keep []engine.Kept
	}{{
		name: "a run that creates",
		want: []fleetv1alpha1.Result{urgent, open, passed, away, keptPass, keptFail},
	}, {
		name: "a run that changes an outcome, a rule and an urgency",
		want: []fleetv1alpha1.Result{
			at(judged(result(cves, image, cve1, pass), "mitigated", "fine", "not_affected"), shop), // no longer urgent
			at(urgentOf(result(cves, image, cve2, warn), outOfCycle), shop),
			at(judged(result(cves, image, cve3, pass), "mitigated-by-config", "off", "not_affected"), shop),
			away, keptPass, keptFail,
		},
	}, {
		name: "a run that deletes",
		want: []fleetv1alpha1.Result{away, keptPass, keptFail},
	}, {
		name: "a run that keeps a resource and holds its pass open",
		want: []fleetv1alpha1.Result{away},
		keep: []engine.Kept{{Resource: other, HeldOpen: heldOpen}},
	}} {
		require.NoError(t, r.Replace(t.Context(), cves, image, step.want, step.keep, made), step.name)
		require.Equal(t, countsOf(held(t, c)), sums(cs), step.name)
	}
	var got fleetv1alpha1.Result
	require.NoError(t, c.Get(t.Context(), client.ObjectKeyFromObject(&keptPass), &got))
	require.Equal(t, warn, got.Outcome, "the pass is held open")
	require.Equal(t, 1, sums(cs)[cves][Counted{Cluster: clusterA, Outcome: warn}], "and counted without an urgency")
}

// A Replace that fails leaves the count as it was, since the run comes again; the next one sets it right.
func TestAFailedReplaceLeavesTheCount(t *testing.T) {
	c := newHub(t)
	cs := &counts{}
	first := []fleetv1alpha1.Result{result(cves, image, cve1, fail)}
	require.NoError(t, newResults(c, c, cs).Replace(t.Context(), cves, image, first, nil, made))
	before := sums(cs)

	second := []fleetv1alpha1.Result{
		result(cves, image, cve1, pass), result(cves, image, cve2, warn), result(cves, image, cve3, warn),
	}
	errDown := errors.New("the hub API server is down")
	var writes int
	failing := func(write func() error) error { // the second write fails, and isn't made
		if writes++; writes == 2 {
			return errDown
		}
		return write()
	}
	err := newResults(c, interceptor.NewClient(c, interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			return failing(func() error { return c.Create(ctx, obj, opts...) })
		},
		Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			return failing(func() error { return c.Update(ctx, obj, opts...) })
		},
	}), cs).Replace(t.Context(), cves, image, second, nil, made)
	require.ErrorIs(t, err, errDown)
	require.Equal(t, before, sums(cs), "the count is as it was")
	require.NotEqual(t, countsOf(held(t, c)), sums(cs), "though the first result was written")

	require.NoError(t, newResults(c, c, cs).Replace(t.Context(), cves, image, second, nil, made))
	require.Equal(t, countsOf(held(t, c)), sums(cs))
}

// A kept result that the server refuses stays as it was stored, and is counted so, while the run's other results are
// written and counted.
func TestARefusedKeptResultIsCountedAsStored(t *testing.T) {
	c := newHub(t)
	cs := &counts{}
	refused, open := shop, shop
	refused.Namespace, open.Namespace = teamB, "team-c"
	stays := at(judged(result(cves, image, cve1, pass), "mitigated", "fine", "not_affected"), refused)
	heldPass := at(judged(result(cves, image, cve2, pass), "mitigated", "fine", "not_affected"), open)
	fresh := result(cves, image, cve3, fail)
	require.NoError(t, newResults(c, c, cs).Replace(t.Context(), cves, image,
		[]fleetv1alpha1.Result{stays, heldPass}, nil, made))
	err := newResults(c, interceptor.NewClient(c, interceptor.Funcs{
		Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			if obj.GetName() == stays.Name {
				return apierrors.NewInvalid(fleetv1alpha1.SchemeGroupVersion.WithKind("Result").GroupKind(), stays.Name, nil)
			}
			return c.Update(ctx, obj, opts...)
		},
	}), cs).Replace(t.Context(), cves, image, []fleetv1alpha1.Result{fresh},
		[]engine.Kept{{Resource: refused, HeldOpen: heldOpen}, {Resource: open, HeldOpen: heldOpen}}, made.Add(time.Hour))
	var refusedErr *engine.RefusedError
	require.ErrorAs(t, err, &refusedErr)
	require.Equal(t, countsOf(held(t, c)), sums(cs))
	require.Equal(t, map[Counted]int{
		{Cluster: clusterA, Outcome: pass, Rule: "mitigated"}: 1, // the refused one, as stored
		{Cluster: clusterA, Outcome: warn}:                    1, // the pass held open
		{Cluster: clusterA, Outcome: fail}:                    1,
	}, sums(cs)[cves])
}

func TestASubjectIsCountedOnce(t *testing.T) {
	cs := &counts{}
	failed := result(cves, image, cve1, fail)
	cs.hold(cves, otherImage, []fleetv1alpha1.Result{failed})
	cs.hold(cves, image, []fleetv1alpha1.Result{failed, result(cves, image, cve2, warn)})
	once := sums(cs)
	cs.hold(cves, image, []fleetv1alpha1.Result{failed, result(cves, image, cve2, warn)})
	require.Equal(t, once, sums(cs), "the same hold twice changes nothing")
	require.Equal(t, map[Counted]int{{Cluster: clusterA, Outcome: fail}: 2, {Cluster: clusterA, Outcome: warn}: 1},
		once[cves])

	cs.hold(cves, image, nil)
	require.Equal(t, map[Counted]int{{Cluster: clusterA, Outcome: fail}: 1}, sums(cs)[cves], "a sum that falls to 0 goes")
	require.NotContains(t, cs.playbooks[cves].subjects, image, "a hold with no result takes the subject out")

	// The runs of many subjects hold at once.
	var wg sync.WaitGroup
	for i := range 50 {
		wg.Go(func() {
			subject := image
			subject.Name = fmt.Sprintf("sha256:%04d", i)
			cs.hold(roleReview, subject, []fleetv1alpha1.Result{result(roleReview, subject, cve1, warn)})
		})
	}
	wg.Wait()
	require.Equal(t, map[Counted]int{{Cluster: clusterA, Outcome: warn}: 50}, sums(cs)[roleReview])
}

// The hub counts what its runs write, and DeletePlan leaves nothing of the playbook.
func TestTheHubCountsItsRunsUntilDeletePlan(t *testing.T) {
	config, c := serveBeating(t)
	for _, e := range []*fleetv1alpha1.HubEvidence{grantsOf(viewer, viewerGrants), grantsOf(platformView, platformViewGrants)} {
		require.NoError(t, c.Create(t.Context(), e))
	}
	h, _ := startHub(t, config, Options{})
	h.SetPlan(compile(t, playbooktest.RoleReview(), playbooktest.NewCatalog()))
	requireVerdicts(t, c, map[string]verdict{viewer: readOnly, platformView: platformDefault})
	require.Eventually(t, func() bool {
		return len(sums(h.counts)[roleReview]) == 2
	}, 10*time.Second, 20*time.Millisecond)
	require.Equal(t, countsOf(held(t, c)), sums(h.counts))

	h.DeletePlan(roleReview)
	require.NotContains(t, sums(h.counts), roleReview)
}

// at returns res about resource, with its name and labels anew.
func at(res fleetv1alpha1.Result, resource playbook.Ref) fleetv1alpha1.Result {
	res.Resource = resource.ObjectRef()
	res.Name, res.Labels = fleetv1alpha1.ResultName(res.Playbook, res.Subject, res.Finding, res.Resource), res.DerivedLabels()
	return res
}

// urgentOf returns res with the urgency as a rule gives it, and its labels anew.
func urgentOf(res fleetv1alpha1.Result, urgency string) fleetv1alpha1.Result {
	res.Properties = map[string]string{fleetv1alpha1.PropertyUrgency: urgency}
	res.Labels = res.DerivedLabels()
	return res
}

// countsOf counts results by their labels, apart from how the hub counts them by their fields.
func countsOf(results []fleetv1alpha1.Result) map[string]map[Counted]int {
	out := map[string]map[Counted]int{}
	for _, r := range results {
		pb := r.Labels[fleetv1alpha1.LabelPlaybook]
		if out[pb] == nil {
			out[pb] = map[Counted]int{}
		}
		out[pb][Counted{
			Cluster: r.Labels[fleetv1alpha1.LabelCluster], Outcome: r.Outcome, Rule: ptr.Deref(r.Rule, ""),
			Urgency: r.Labels[fleetv1alpha1.LabelNeedsAction],
		}]++
	}
	return out
}

// sums returns a copy of the sums of cs, by playbook.
func sums(cs *counts) map[string]map[Counted]int {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	out := map[string]map[Counted]int{}
	for pb, p := range cs.playbooks {
		out[pb] = maps.Clone(p.sums)
	}
	return out
}
