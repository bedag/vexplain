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
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/go-logr/logr"
	"github.com/go-logr/logr/funcr"
	"github.com/stretchr/testify/require"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/engine"
	"github.com/bedag/vexplain/internal/playbook"
)

const (
	canaryName       = "shop-canary"
	brotli, perl     = "pkg-brotli", "pkg-perl"
	scheduled        = "Scheduled"
	vanishedMessage  = "Finding no longer reported, though its subject is still judged"
	uncountedMessage = "More findings no longer reported, though their subject is still judged"
)

var canary = playbook.Ref{Cluster: clusterA, Group: "apps", Kind: "Deployment", Namespace: "team-a", Name: canaryName}

// own returns the result of the subject itself on resource, the one without a finding.
func own(resource playbook.Ref, outcome fleetv1alpha1.Outcome) fleetv1alpha1.Result {
	r := result(cves, image, cve1, outcome)
	r.Finding = nil
	return at(r, resource)
}

// found returns the result of the vulnerability id in the package pkg on resource, with the properties that the line
// about it carries.
func found(resource playbook.Ref, id, pkg string, outcome fleetv1alpha1.Outcome, urgency string) fleetv1alpha1.Result {
	r := result(cves, image, id, outcome)
	r.Finding["packageID"] = pkg
	r.Properties = map[string]string{"package": "brotli v1.2.0", fleetv1alpha1.PropertyUrgency: urgency}
	return at(r, resource)
}

// replaced runs Replace of want over c, and returns the lines that it logged, without their level and logger.
func replaced(t *testing.T, c client.Client, want []fleetv1alpha1.Result,
	keep ...engine.Kept) ([]map[string]any, error) {
	t.Helper()
	lines := []map[string]any{}
	log := funcr.NewJSON(func(s string) {
		line := map[string]any{}
		require.NoError(t, json.Unmarshal([]byte(s), &line))
		delete(line, "level")
		delete(line, "logger")
		lines = append(lines, line)
	}, funcr.Options{})
	err := newResults(c, c, &counts{}).Replace(logr.NewContext(t.Context(), log), cves, image, want, keep, made)
	return lines, err
}

// logged is replaced for a run that must succeed.
func logged(t *testing.T, c client.Client, want []fleetv1alpha1.Result, keep ...engine.Kept) []map[string]any {
	t.Helper()
	lines, err := replaced(t, c, want, keep...)
	require.NoError(t, err)
	return lines
}

// vanished is the line about the brotli finding that failed, with the values in which the rows differ.
func vanished(urgency string, resources int, newForSameKey ...any) map[string]any {
	return map[string]any{
		"msg":      vanishedMessage,
		"playbook": "cves", "subject": "Image.vexplain.bedag.ch/sha256:aa11", "outcome": "fail",
		"finding":    map[string]any{"vulnerabilityID": "CVE-2026-1111", "packageID": "pkg-brotli"},
		"properties": map[string]any{"package": "brotli v1.2.0", "urgency": urgency},
		"resources":  float64(resources), "newForSameKey": append([]any{}, newForSameKey...),
	}
}

func TestReplaceLogsTheFindingsThatVanish(t *testing.T) {
	ownShop, ownCanary := own(shop, pass), own(canary, pass)
	oldShop := found(shop, cve1, brotli, fail, scheduled)
	oldCanary := found(canary, cve1, brotli, fail, immediate)
	first := []fleetv1alpha1.Result{ownShop, ownCanary, oldShop, oldCanary}
	nextShop := found(shop, cve2, brotli, fail, scheduled)
	all := vanished(immediate, 2)
	otherKey := at(result(cves, image, cve1, fail), shop)
	for _, tc := range []struct {
		name string
		want []fleetv1alpha1.Result
		keep []engine.Kept
		log  []map[string]any
	}{
		{name: "all lost it", want: []fleetv1alpha1.Result{ownShop, ownCanary}, log: []map[string]any{all}},
		{name: "a successor", want: []fleetv1alpha1.Result{ownShop, ownCanary, nextShop,
			found(canary, cve2, brotli, fail, scheduled), found(shop, cve3, perl, fail, scheduled)},
			log: []map[string]any{vanished(immediate, 2, cve2)}},
		{name: "only the other one", want: []fleetv1alpha1.Result{ownShop, ownCanary, oldShop, nextShop},
			log: []map[string]any{vanished(immediate, 1)}},
		{name: "another key", want: []fleetv1alpha1.Result{ownShop, ownCanary, otherKey}, log: []map[string]any{all}},
		{name: "low coverage", want: []fleetv1alpha1.Result{own(shop, warn), own(canary, warn)},
			log: []map[string]any{all}},
		{name: "no longer named", want: []fleetv1alpha1.Result{ownShop, oldShop}},
		{name: "only what is judged", want: []fleetv1alpha1.Result{ownShop},
			log: []map[string]any{vanished(scheduled, 1)}},
		{name: "nothing judged"},
		{name: "can't be read", want: []fleetv1alpha1.Result{
			own(shop, fleetv1alpha1.OutcomeError), own(canary, fleetv1alpha1.OutcomeError)}},
		{name: "a resource waits", want: []fleetv1alpha1.Result{ownShop, oldShop},
			keep: []engine.Kept{{Resource: canary}}},
		{name: "unchanged", want: first},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newHub(t)
			require.Empty(t, logged(t, c, first))
			require.ElementsMatch(t, tc.log, logged(t, c, tc.want, tc.keep...))
		})
	}
}

func TestReplaceNamesTwentyVanishedFindingsAndCountsTheOthers(t *testing.T) {
	for _, n := range []int{20, 23} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			c := newHub(t)
			first := []fleetv1alpha1.Result{own(shop, pass)}
			id := func(i int) string { return fmt.Sprintf("CVE-2026-%05d", i) }
			for i := range n {
				urgency := scheduled
				if i == n-1 {
					urgency = immediate
				}
				first = append(first, found(shop, id(i), brotli, fail, urgency))
			}
			logged(t, c, first)
			lines := logged(t, c, first[:1])
			named := func(i int) any { return lines[i]["finding"].(map[string]any)["vulnerabilityID"] }
			require.Equal(t, id(n-1), named(0))
			require.Equal(t, id(0), named(1))
			if n == 20 {
				require.Len(t, lines, 20)
				return
			}
			require.Len(t, lines, 21)
			require.Equal(t, map[string]any{"msg": uncountedMessage, "playbook": cves,
				"subject": "Image.vexplain.bedag.ch/sha256:aa11", "more": float64(3)}, lines[20])
		})
	}
}

func TestAVanishedFindingNamesTenNewOnes(t *testing.T) {
	c := newHub(t)
	logged(t, c, []fleetv1alpha1.Result{own(shop, pass), found(shop, cve1, brotli, fail, scheduled)})
	const n = 12
	want, ids := append(make([]fleetv1alpha1.Result, 0, n+1), own(shop, pass)), make([]any, 0, n)
	for i := range n {
		id := fmt.Sprintf("CVE-2027-%05d", i)
		want, ids = append(want, found(shop, id, brotli, fail, scheduled)), append(ids, id)
	}
	require.Equal(t, []map[string]any{vanished(scheduled, 1, ids[:10]...)}, logged(t, c, want))
}

// The values that differ are joined in the order of their fields' names, path before vulnerabilityID.
func TestAVanishedFindingJoinsTheValuesThatDiffer(t *testing.T) {
	keyed := func(resource playbook.Ref, id, path string) fleetv1alpha1.Result {
		r := found(resource, id, brotli, fail, scheduled)
		r.Finding["path"] = path
		return at(r, resource)
	}
	c := newHub(t)
	logged(t, c, []fleetv1alpha1.Result{own(shop, pass), own(canary, pass),
		keyed(shop, cve1, "/old"), keyed(canary, cve1, "/old")})
	line := vanished(scheduled, 2, "/new CVE-2026-2222")
	line["finding"].(map[string]any)["path"] = "/old"
	require.Equal(t, []map[string]any{line}, logged(t, c, []fleetv1alpha1.Result{own(shop, pass), own(canary, pass),
		keyed(shop, cve2, "/new"), keyed(canary, cve2, "/new")}))
}

// A run that fails comes again, and by then what it found new may be stored, so it has to log before it writes.
func TestAFailedRunHasToldTheFinding(t *testing.T) {
	broken := errors.New("broken")
	for name, writes := range map[string]interceptor.Funcs{
		"a create fails": {Create: func(context.Context, client.WithWatch, client.Object, ...client.CreateOption) error {
			return broken
		}},
		"a delete fails": {Delete: func(context.Context, client.WithWatch, client.Object, ...client.DeleteOption) error {
			return broken
		}},
	} {
		t.Run(name, func(t *testing.T) {
			c := newHub(t)
			logged(t, c, []fleetv1alpha1.Result{own(shop, pass), found(shop, cve1, brotli, fail, scheduled)})
			want := []fleetv1alpha1.Result{own(shop, pass), found(shop, cve2, brotli, fail, scheduled)}
			lines, err := replaced(t, interceptor.NewClient(c, writes), want)
			require.ErrorIs(t, err, broken)
			require.Equal(t, []map[string]any{vanished(scheduled, 1, cve2)}, lines)
			require.Len(t, logged(t, c, want), 1, "the retry")
		})
	}
}

func TestAResourceThatWaitedNamesWhatIsNewForIt(t *testing.T) {
	c := newHub(t)
	logged(t, c, []fleetv1alpha1.Result{own(shop, pass), own(canary, pass),
		found(shop, cve1, brotli, fail, scheduled), found(canary, cve1, brotli, fail, scheduled)})
	line := []map[string]any{vanished(scheduled, 1, cve2)}
	nextShop := found(shop, cve2, brotli, fail, scheduled)
	require.Equal(t, line, logged(t, c, []fleetv1alpha1.Result{own(shop, pass), nextShop},
		engine.Kept{Resource: canary}))
	require.Equal(t, line, logged(t, c, []fleetv1alpha1.Result{own(shop, pass), own(canary, pass), nextShop,
		found(canary, cve2, brotli, fail, scheduled)}))
}

func TestAPassIsNotTheMostUrgent(t *testing.T) {
	c := newHub(t)
	logged(t, c, []fleetv1alpha1.Result{own(shop, pass), own(canary, pass),
		found(canary, cve1, brotli, pass, immediate), found(shop, cve1, brotli, fail, scheduled)})
	require.Equal(t, []map[string]any{vanished(scheduled, 2)},
		logged(t, c, []fleetv1alpha1.Result{own(shop, pass), own(canary, pass)}))
}
