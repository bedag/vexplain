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

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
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
	cs := expecting(cves, roleReview)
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
	keptPass := at(urgentOf(judged(result(cves, image, cve1, pass), "mitigated", "fine", "not_affected"), immediate),
		other)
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
	cs := expecting(cves)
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
	cs := expecting(cves)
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
	cs := expecting(cves, roleReview)
	failed := result(cves, image, cve1, fail)
	cs.hold(cves, otherImage, []fleetv1alpha1.Result{failed})
	cs.hold(cves, image, []fleetv1alpha1.Result{failed, result(cves, image, cve2, warn)})
	once := sums(cs)
	cs.hold(cves, image, []fleetv1alpha1.Result{failed, result(cves, image, cve2, warn)})
	require.Equal(t, once, sums(cs), "the same hold twice changes nothing")
	require.Equal(t, map[Counted]int{{Cluster: clusterA, Outcome: fail}: 2, {Cluster: clusterA, Outcome: warn}: 1},
		once[cves])

	cs.hold(cves, image, nil)
	require.Equal(t, map[Counted]int{{Cluster: clusterA, Outcome: fail}: 1}, sums(cs)[cves],
		"a sum that falls to 0 goes")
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

// The hub counts what its runs write, and DeletePlan leaves nothing of the playbook: a run that ends after it, which
// holds what it wrote, brings nothing back.
func TestTheHubCountsItsRunsUntilDeletePlan(t *testing.T) {
	config, c := serveBeating(t)
	for _, e := range []*fleetv1alpha1.HubEvidence{
		grantsOf(viewer, viewerGrants), grantsOf(platformView, platformViewGrants),
	} {
		require.NoError(t, c.Create(t.Context(), e))
	}
	h, _ := startHub(t, config, Options{})
	h.SetPlan(compile(t, playbooktest.RoleReview(), playbooktest.NewCatalog()))
	requireVerdicts(t, c, map[string]verdict{viewer: readOnly, platformView: platformDefault})
	requireTold(t, c, h.counts, "the runs' results")

	h.DeletePlan(roleReview)
	h.counts.hold(roleReview, role(viewer), []fleetv1alpha1.Result{result(roleReview, role(viewer), cve1, warn)})
	require.NotContains(t, sums(h.counts), roleReview)
}

// After a start, the hub reads the stored results of each playbook before its runs have gone round: the counts are
// missing until a playbook's are read to their end, and equal them then, while the runs still wait for the load.
func TestTheCountsAreWholeAfterARestart(t *testing.T) {
	config, c := serveHub(t)
	storeResults(t, c, roleReview, 600)
	storeResults(t, c, cves, 600)
	require.NoError(t, c.Create(t.Context(), grantsOf(viewer, viewerGrants)))
	bodies := &stalling{Bodies: NewBodies(c)}
	bodies.envelopes.hold() // the load waits, and so do the runs
	pages := &pausing{pb: roleReview}
	release := pages.gate.hold()
	h, _ := startHub(t, config, Options{Bodies: bodies}, func(h *Hub) {
		pages.Reader = h.reader
		h.reader = pages
	})
	h.SetPlan(compile(t, playbooktest.CVEs(), playbooktest.NewCatalog())) // read first, by the one worker
	h.SetPlan(compile(t, playbooktest.RoleReview(), playbooktest.NewCatalog()))
	require.Eventually(t, func() bool { return pages.gate.waiting.Load() > 0 }, 10*time.Second, 10*time.Millisecond)
	require.Equal(t, countsOf(held(t, c))[cves], told(h.counts)[cves], "the cves are read whole")
	require.NotContains(t, told(h.counts), roleReview, "the role review's second page waits")

	release()
	requireTold(t, c, h.counts, "both are read whole")
	require.Zero(t, h.RunsStarted(), "the runs still wait")
	require.Positive(t, h.runs.Len(), "the runs of the subjects that the results name are queued")
}

// A subject that runs while the read goes on is counted as its run left it, whichever comes first: a page that names
// it, or the run.
func TestARunDuringTheReadIsntCountedTwice(t *testing.T) {
	s := stored{playbook: cves, uid: "cves-uid"}
	other := image
	other.Name = "sha256:cc33"
	first := []fleetv1alpha1.Result{result(cves, image, cve1, fail), result(cves, other, cve1, warn)}
	second := []fleetv1alpha1.Result{result(cves, image, cve2, fail)}
	ran := []fleetv1alpha1.Result{result(cves, image, cve1, pass)}
	changed := map[Counted]int{{Cluster: clusterA, Outcome: pass}: 1, {Cluster: clusterA, Outcome: warn}: 1}
	for _, tc := range []struct {
		name string
		at   int // how many pages come before the run
		run  []fleetv1alpha1.Result
		want map[Counted]int
	}{
		{"the run comes before the pages", 0, ran, changed},
		{"the run comes between the pages", 1, ran, changed},
		{"the pages come first", 2, ran, changed},
		{"the run, which leaves nothing, comes between the pages", 1, nil,
			map[Counted]int{{Cluster: clusterA, Outcome: warn}: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cs := &counts{}
			cs.expect(s)
			cs.begin(s)
			for i, page := range [][]fleetv1alpha1.Result{first, second} {
				if i == tc.at {
					cs.hold(cves, image, tc.run)
				}
				cs.add(s, page)
				require.NotContains(t, told(cs), cves, "before the read is whole")
			}
			if tc.at == 2 {
				cs.hold(cves, image, tc.run)
			}
			cs.whole(s)
			require.Equal(t, tc.want, told(cs)[cves])
			cs.hold(cves, image, tc.run)
			require.Equal(t, tc.want, told(cs)[cves], "the same run after the read")
		})
	}
}

// A read that fails comes again from its beginning, and counts nothing twice.
func TestAReadThatFailsStartsAgain(t *testing.T) {
	config, c := serveHub(t)
	storeResults(t, c, cves, 1100) // three pages
	pages := &pausing{failAt: 3}
	h := idleHub(t, config, Options{})
	pages.Reader = h.reader
	h.reader = pages
	go work(t.Context(), h.stored, "Could not read the stored results, trying again", h.readStored)
	h.SetPlan(compile(t, playbooktest.CVEs(), playbooktest.NewCatalog()))
	requireTold(t, c, h.counts, "the read that came again")
	require.Equal(t, 1, pages.failed(), "the third page failed")
}

// A Playbook created again under its name, as when one reconcile merges its delete and its create, counts its own
// stored results anew: none until they are read to their end, also when it comes in the middle of the read of the one
// before. One that is only deleted is never counted again.
func TestAPlaybookCreatedAgainCountsAnew(t *testing.T) {
	again := playbooktest.RoleReview()
	again.UID = "role-review-uid-2"
	createAgain := func(h *Hub) { h.SetPlan(compile(t, again, playbooktest.NewCatalog())) }
	deletePlan := func(h *Hub) { h.DeletePlan(roleReview) }
	for _, tc := range []struct {
		name    string
		midRead bool         // the change comes before the second page of the first read
		change  func(h *Hub) // after the first plan
		next    *stored      // the read that the change queues; nil for none
	}{
		{"created again", false, createAgain, &stored{playbook: roleReview, uid: again.UID}},
		{"created again during the read", true, createAgain, &stored{playbook: roleReview, uid: again.UID}},
		{"deleted", false, deletePlan, nil},
		{"deleted during the read", true, deletePlan, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config, c := serveHub(t)
			storeResults(t, c, roleReview, 600) // two pages
			h := idleHub(t, config, Options{})
			pages := &pausing{Reader: h.reader}
			h.reader = pages
			h.SetPlan(compile(t, playbooktest.RoleReview(), playbooktest.NewCatalog()))
			first := take(t, h)
			require.Equal(t, stored{playbook: roleReview, uid: playbooktest.RoleReview().UID}, first)
			if tc.midRead {
				pages.before = func() { tc.change(h) }
			}
			_, err := h.readStored(t.Context(), first)
			require.NoError(t, err)
			if !tc.midRead {
				requireTold(t, c, h.counts, "the first Playbook's")
				tc.change(h)
			}
			require.NotContains(t, told(h.counts), roleReview)

			if tc.next == nil {
				require.Zero(t, h.stored.Len(), "no read is queued")
				late := []fleetv1alpha1.Result{result(roleReview, role(viewer), cve1, warn)}
				h.counts.hold(roleReview, role(viewer), late)
				require.NotContains(t, sums(h.counts), roleReview, "a run that ends after the delete")
				return
			}
			next := take(t, h)
			require.Equal(t, *tc.next, next)
			h.counts.begin(first) // what a read of the first Playbook still does changes nothing
			h.counts.add(first, held(t, c))
			h.counts.whole(first)
			require.NotContains(t, told(h.counts), roleReview, "until its own results are read")
			_, err = h.readStored(t.Context(), next)
			require.NoError(t, err)
			requireTold(t, c, h.counts, "the new Playbook's")
		})
	}
}

// A run of the Playbook before, which ends after one created again under its name is expected, counts what it left
// stored for its subject, which a page can show older; what that Playbook held before goes.
func TestARunOfThePlaybookBeforeCountsWhatItLeft(t *testing.T) {
	before, again := stored{playbook: cves, uid: "cves-uid"}, stored{playbook: cves, uid: "cves-uid-2"}
	other := image
	other.Name = "sha256:cc33"
	cs := &counts{}
	cs.expect(before)
	cs.hold(cves, other, []fleetv1alpha1.Result{result(cves, other, cve2, fail)})
	cs.expect(again)
	require.Empty(t, sums(cs)[cves], "expect forgets what the Playbook before held")

	cs.begin(again)
	cs.hold(cves, image, []fleetv1alpha1.Result{result(cves, image, cve1, pass)}) // the run of the one before ends
	cs.add(again, []fleetv1alpha1.Result{result(cves, image, cve1, fail), result(cves, other, cve1, warn)})
	cs.whole(again)
	require.Equal(t, map[Counted]int{{Cluster: clusterA, Outcome: pass}: 1, {Cluster: clusterA, Outcome: warn}: 1},
		told(cs)[cves])
}

// expecting returns counts that expect the stored results of each of playbooks, whose UID is the name's in result.
func expecting(playbooks ...string) *counts {
	cs := &counts{}
	for _, pb := range playbooks {
		cs.expect(stored{playbook: pb, uid: types.UID(pb + "-uid")})
	}
	return cs
}

// storeResults stores n results of the playbook pb in the hub of c, about 20 subjects, with three outcomes.
func storeResults(t *testing.T, c client.Client, pb string, n int) {
	t.Helper()
	outcomes := []fleetv1alpha1.Outcome{pass, fail, warn}
	var wg sync.WaitGroup
	for w := range 10 {
		wg.Go(func() {
			for i := w; i < n; i += 10 {
				subject := role(fmt.Sprintf("role-%02d", i%20))
				r := result(pb, subject, fmt.Sprintf("CVE-2026-%05d", i), outcomes[i%len(outcomes)])
				assert.NoError(t, c.Create(t.Context(), &r))
			}
		})
	}
	wg.Wait()
	require.False(t, t.Failed())
}

// take takes the next read of stored results from h's queue.
func take(t *testing.T, h *Hub) stored {
	t.Helper()
	require.Equal(t, 1, h.stored.Len())
	s, _ := h.stored.Get()
	h.stored.Done(s)
	return s
}

// requireTold waits until the counts that cs tells equal those of the results in the hub of c, for why.
func requireTold(t *testing.T, c client.Reader, cs *counts, why string) {
	t.Helper()
	require.EventuallyWithT(t, func(collect *assert.CollectT) {
		var list fleetv1alpha1.ResultList
		if assert.NoError(collect, c.List(t.Context(), &list)) {
			assert.Equal(collect, countsOf(list.Items), told(cs))
		}
	}, 10*time.Second, 10*time.Millisecond, why)
}

// pausing is a reader whose lists of results fail once at their page failAt, and, for the playbook pb or for every
// one when it is "", call before once at their second page, and wait there while gate is held.
type pausing struct {
	client.Reader
	pb     string
	before func()
	gate   gate
	failAt int // 0: none fails

	mu    sync.Mutex
	page  int // of the list of results that goes on, from 1
	fails int
}

func (p *pausing) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	if _, results := list.(*fleetv1alpha1.ResultList); !results {
		return p.Reader.List(ctx, list, opts...)
	}
	o := (&client.ListOptions{}).ApplyOptions(opts)
	p.mu.Lock()
	if p.page++; o.Continue == "" {
		p.page = 1
	}
	page, fail := p.page, p.page == p.failAt && p.fails == 0
	if fail {
		p.fails++
	}
	before := p.before
	if page == 2 && p.matches(o) {
		p.before = nil
	}
	p.mu.Unlock()
	if fail {
		return errUnavailable
	}
	if page == 2 && p.matches(o) {
		if before != nil {
			before()
		}
		if err := p.gate.pass(ctx); err != nil {
			return err
		}
	}
	return p.Reader.List(ctx, list, opts...)
}

// matches says whether a list of o lists the results of pb.
func (p *pausing) matches(o *client.ListOptions) bool {
	return p.pb == "" || o.LabelSelector.Matches(labels.Set{fleetv1alpha1.LabelPlaybook: p.pb})
}

// failed returns how many lists of results failed.
func (p *pausing) failed() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.fails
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

// told returns a copy of the sums of the playbooks of cs whose stored results were read whole.
func told(cs *counts) map[string]map[Counted]int {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	out := map[string]map[Counted]int{}
	for pb, p := range cs.playbooks {
		if p.whole {
			out[pb] = maps.Clone(p.sums)
		}
	}
	return out
}
