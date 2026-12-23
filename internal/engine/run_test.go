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

package engine_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/utils/ptr"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/engine"
	"github.com/bedag/vexplain/internal/playbook"
	"github.com/bedag/vexplain/internal/playbook/playbooktest"
)

// now is when the runs run.
var now = time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)

// readOnlyGrants are grants that read-only passes, with every field, since a field that untyped data lacks fails a rule.
const readOnlyGrants = `{"platformDefault": false, "rules": [{"verbs": ["get", "list"], "resources": ["pods"]}]}`

// The findings of the image, each a vulnerability in a package.
const (
	cve1, cve2       = "CVE-1", "CVE-2"
	pkgA, pkgB, pkgC = "pkg-a", "pkg-b", "pkg-c"
)

// The runs of the fixtures.
var (
	adminReview = engine.Key{Playbook: roleReview, Subject: admin}
	imageCVEs   = engine.Key{Playbook: cves, Subject: image}
)

// errDown is what a fake fails with.
var errDown = errors.New("the hub API server is down")

// rig is an engine over fakes: the records in the hub, and what the runs store.
type rig struct {
	*engine.Engine
	bodies  *Bodies
	results *Results
}

// newRig returns a rig over playbooktest's catalog and places that know no cluster, which holds the plans of pbs.
func newRig(t *testing.T, pbs ...*configv1alpha1.Playbook) *rig {
	t.Helper()
	return newRigWith(t, engine.Options{Places: playbooktest.Places{}}, pbs...)
}

// newRigWith returns a rig over opts, with the rig's Bodies and Results, and playbooktest's catalog unless opts names
// one, which holds the plans of pbs.
func newRigWith(t *testing.T, opts engine.Options, pbs ...*configv1alpha1.Playbook) *rig {
	t.Helper()
	r := &rig{bodies: &Bodies{}, results: &Results{}}
	opts.Bodies, opts.Results = r.bodies, r.results
	if opts.Catalog == nil {
		opts.Catalog = playbooktest.NewCatalog()
	}
	r.Engine = engine.New(opts)
	for _, pb := range pbs {
		r.SetPlan(compile(t, pb))
	}
	return r
}

// put holds records in the hub and their envelopes in the index, as the hub's record workers put them.
func (r *rig) put(records ...playbook.Record) {
	r.bodies.Put(records...)
	for _, rec := range records {
		r.Put(rec)
	}
}

// run runs k at now and returns the results that it stored, requiring that it stored once, for k.
func (r *rig) run(t *testing.T, k engine.Key) []fleetv1alpha1.Result {
	t.Helper()
	before := len(r.results.Calls())
	_, err := r.Run(t.Context(), k, now)
	require.NoError(t, err)
	calls := r.results.Calls()
	require.Len(t, calls, before+1, "a run stores once")
	require.Equal(t, k.Playbook, calls[before].Playbook)
	require.Equal(t, k.Subject, calls[before].Subject)
	return calls[before].Results
}

// withData returns r holding data, decoded from JSON.
func withData(t *testing.T, r playbook.Record, data string) playbook.Record {
	t.Helper()
	require.NoError(t, json.Unmarshal([]byte(data), &r.Data))
	return r
}

// grantsOf is the record of the grants of the Role name in team-a of cluster-a, with data in JSON.
func grantsOf(t *testing.T, name, data string) playbook.Record {
	t.Helper()
	return withData(t, record("grants-"+name, playbooktest.Grants, ref(clusterA, playbooktest.Role, teamA, name)), data)
}

// presenceOf is the record from cluster-a of where the image runs: in the Deployments of names in team-a there.
func presenceOf(names ...string) playbook.Record {
	r := record("presence", playbooktest.Presence, image)
	r.Cluster = clusterA
	for _, name := range names {
		r.Resources = append(r.Resources, deployment(clusterA, name))
	}
	return r
}

// findingsOf is the record of cves' findings type about the image, covering all of it, that lists entries in JSON.
func findingsOf(t *testing.T, entries ...string) playbook.Record {
	t.Helper()
	r := withData(t, record("findings", playbooktest.VulnerablePackages, image),
		`{"vulnerabilities": [`+strings.Join(entries, ", ")+`]}`)
	r.CoveragePercent = ptr.To[int32](100)
	return r
}

// vulnerable is an entry of a findings record in JSON: the vulnerability id in the package pkg.
func vulnerable(id, pkg string) string {
	return fmt.Sprintf(`{"vulnerabilityID": %q, "packageID": %q}`, id, pkg)
}

// configOf is the workload config of the Deployment name in team-a of cluster-a, which turns the vulnerable feature
// off when disabled.
func configOf(t *testing.T, name string, disabled bool) playbook.Record {
	t.Helper()
	return withData(t, record("config-"+name, playbooktest.WorkloadConfig, deployment(clusterA, name)),
		fmt.Sprintf(`{"featureDisabled": %t}`, disabled))
}

// resultMeta is the metadata of the Result name of the playbook pb, of playbooktest, about the subject and the resource
// in team-a of cluster-a whose LabelValues are given, and about finding.
func resultMeta(name, pb, subject, resource string, finding map[string]string) metav1.ObjectMeta {
	derived := map[string]string{
		fleetv1alpha1.LabelPlaybook: pb, fleetv1alpha1.LabelSubject: subject, fleetv1alpha1.LabelResource: resource,
		fleetv1alpha1.LabelCluster: clusterA, fleetv1alpha1.LabelNamespace: teamA,
	}
	if len(finding) == 0 {
		derived[fleetv1alpha1.LabelFinding] = fleetv1alpha1.FindingNone
	}
	maps.Copy(derived, fleetv1alpha1.FindingLabels(finding))
	return metav1.ObjectMeta{
		Name:   name,
		Labels: derived,
		OwnerReferences: []metav1.OwnerReference{{
			APIVersion: "config.vexplain.bedag.ch/v1alpha1", Kind: "Playbook", Name: pb, UID: types.UID(pb + "-uid"),
		}},
	}
}

func TestARunStoresOneResultPerPlaybookSubjectFindingAndResource(t *testing.T) {
	t.Run("the role review of admin", func(t *testing.T) {
		r := newRig(t, playbooktest.RoleReview())
		r.put(grantsOf(t, "admin", readOnlyGrants))
		r.MarkSynced()

		requeueAfter, err := r.Run(t.Context(), adminReview, now)
		require.NoError(t, err)
		require.Zero(t, requeueAfter, "no record expires")
		const digest = "ba39e4dba806ea1ad72cd15494adb4c8ab294d92" // of admin, the subject and the resource
		require.Equal(t, []Call{{Playbook: roleReview, Subject: admin, Results: []fleetv1alpha1.Result{{
			ObjectMeta: resultMeta("role-review-803b912b6a3f03da0daf783fd35cf6c4ea1c2419", roleReview, digest, digest, nil),
			Playbook:   roleReview, Subject: admin.ObjectRef(), Resource: admin.ObjectRef(),
			Outcome: fleetv1alpha1.OutcomePass, Rule: ptr.To(playbooktest.ReadOnly), Message: ptr.To("only get, list and watch"),
			Time: metav1.NewTime(now),
		}}, Time: now}}, r.results.Calls())
		require.Equal(t, 1, r.bodies.Calls("Record"), "the grants, read whole once, though both rules read them")
		require.Zero(t, r.bodies.Calls("Envelope"), "a run never reads an envelope from the hub")
	})
	t.Run("an image's finding on a Deployment", func(t *testing.T) {
		r := newRig(t, playbooktest.CVEs())
		r.put(presenceOf(shop), findingsOf(t, vulnerable(cve1, pkgA)))
		r.MarkSynced()

		const imageDigest, shopDigest = "5284d4bcb9029d3664c1c7977a51496609b8725a", "00cbd79fcd9f0b70a5d3c88fe7726eb6dbe0af10"
		shopRef := deployment(clusterA, shop).ObjectRef()
		finding := map[string]string{"vulnerabilityID": cve1, "packageID": pkgA}
		require.Equal(t, []fleetv1alpha1.Result{{
			ObjectMeta: resultMeta("cves-52e9db66f0347a8ba62ff2a1fe7ce8517aeb7762", cves, imageDigest, shopDigest, nil),
			Playbook:   cves, Subject: image.ObjectRef(), Resource: shopRef,
			Outcome: fleetv1alpha1.OutcomePass, Message: ptr.To("1 finding; the findings source covers 100% of the subject"),
			Properties: map[string]string{"findings": "1", "coveragePercent": "100"}, Time: metav1.NewTime(now),
		}, {
			ObjectMeta: resultMeta("cves-a77f3c8d7a99f7803e689fab1116909715efd48e", cves, imageDigest, shopDigest, finding),
			Playbook:   cves, Subject: image.ObjectRef(), Finding: finding,
			Resource: shopRef, Outcome: fleetv1alpha1.OutcomeFail, Rule: ptr.To(playbooktest.Affected),
			Message: ptr.To("the image holds " + pkgA), Time: metav1.NewTime(now),
		}}, r.run(t, imageCVEs))
	})
}

func TestResultNamesAreStableDNSSubdomains(t *testing.T) {
	longest := playbooktest.RoleReview()
	longest.Name = "role-review-" + strings.Repeat("x", 51) // 63 characters, the most that a playbook's name has
	r := newRig(t, playbooktest.CVEs(), longest)
	r.put(presenceOf(shop, shopCanary), findingsOf(t, vulnerable(cve1, pkgA), vulnerable(cve2, pkgB)),
		grantsOf(t, "admin", readOnlyGrants))
	r.MarkSynced()
	names := func() []string {
		results := slices.Concat(r.run(t, imageCVEs), r.run(t, engine.Key{Playbook: longest.Name, Subject: admin}))
		out := make([]string, len(results))
		for i, result := range results {
			out[i] = result.Name
		}
		return out
	}

	first := names()
	require.Len(t, first, 7, "the image's own result and its two findings, on each of two Deployments; the Role's")
	require.Len(t, slices.Compact(slices.Sorted(slices.Values(first))), len(first),
		"another finding or resource, another name")
	require.Equal(t, first, names(), "the same run, the same names")
	for _, name := range first {
		require.Empty(t, validation.IsDNS1123Subdomain(name), name)
	}
	require.Len(t, longest.Name, 63)
	require.Empty(t, validation.IsValidLabelValue(longest.Name), "the playbook's name as its results' label")
}

func TestWhatTheAPITakesIsCut(t *testing.T) {
	// echo passes a Role with the message and the note that its grants hold.
	echo := &configv1alpha1.Rule{ObjectMeta: metav1.ObjectMeta{Name: "echo"}, Spec: configv1alpha1.RuleSpec{
		Inputs:               []configv1alpha1.RuleInput{{Name: "role", Type: playbooktest.Grants}},
		Condition:            "true",
		OutcomeExpression:    ptr.To("'Pass'"),
		MessageExpression:    ptr.To("role.message"),
		PropertiesExpression: ptr.To("{'note': role.note}"),
	}}
	echoes := playbooktest.RoleReview()
	echoes.Name = "echoes"
	echoes.Spec.Rules = []configv1alpha1.PlaybookRule{{Rule: echo.Name}}
	rules := playbooktest.Rules()
	rules[echo.Name] = echo
	plan, err := playbook.Compile(echoes, rules, playbooktest.NewCatalog(), 0, playbooktest.NewKinds())
	require.NoError(t, err)
	r := newRig(t, playbooktest.CVEs())
	r.SetPlan(plan)
	r.MarkSynced()
	// echoed runs echoes over grants of the Role name that hold message and note, and returns its one result.
	echoed := func(t *testing.T, name, message, note string) fleetv1alpha1.Result {
		t.Helper()
		data, err := json.Marshal(map[string]string{"message": message, "note": note})
		require.NoError(t, err)
		grants := grantsOf(t, name, string(data))
		r.put(grants)
		results := r.run(t, engine.Key{Playbook: echoes.Name, Subject: grants.Subject})
		require.Len(t, results, 1)
		return results[0]
	}

	t.Run("a message and a property value longer than the API takes", func(t *testing.T) {
		got := echoed(t, "long", strings.Repeat("é", 2000), strings.Repeat("n", 5000))
		require.Equal(t, strings.Repeat("é", 1021)+"...", *got.Message, "1024 characters")
		require.Equal(t, strings.Repeat("n", 1021)+"...", got.Properties["note"], "1024 characters")
	})
	t.Run("values as long as the API takes stay whole", func(t *testing.T) {
		edge := strings.Repeat("é", 1024)
		got := echoed(t, "edge", edge, edge)
		require.Equal(t, edge, *got.Message)
		require.Equal(t, edge, got.Properties["note"])
	})
	t.Run("an empty message is absent", func(t *testing.T) {
		require.Nil(t, echoed(t, "quiet", "", "-").Message)
	})
	t.Run("a line break and an escape character", func(t *testing.T) {
		got := echoed(t, "control", "line one\nline two\x1b[0m", "-")
		require.Equal(t, "line one\uFFFDline two\uFFFD[0m", *got.Message)
	})
	t.Run("a finding value longer than the API takes", func(t *testing.T) {
		long := strings.Repeat("p", 1999)
		r.put(presenceOf(shop), findingsOf(t, vulnerable(cve1, long+"a"), vulnerable(cve1, long+"b")))
		results := r.run(t, imageCVEs)
		require.Len(t, results, 3, "the image's own result and its two findings")
		cut := map[string]string{"vulnerabilityID": cve1, "packageID": strings.Repeat("p", 1021) + "..."}
		require.Equal(t, cut, results[1].Finding)
		require.Equal(t, cut, results[2].Finding)
		require.NotEqual(t, results[1].Name, results[2].Name, "two findings that differ past the cut keep two names")
	})
}

func TestTheLastRecordGoneRemovesTheResults(t *testing.T) {
	r := newRig(t, playbooktest.RoleReview())
	grants := grantsOf(t, "admin", readOnlyGrants)
	r.put(grants)
	r.MarkSynced()
	require.Len(t, r.run(t, adminReview), 1)

	r.Delete(grants.Name)
	require.Empty(t, r.run(t, adminReview))
}

func TestARunWithoutAPlanWritesNothing(t *testing.T) {
	r := newRig(t, playbooktest.RoleReview())
	r.put(grantsOf(t, "admin", readOnlyGrants))
	r.MarkSynced()
	r.DeletePlan(roleReview) // after the grants queued its run

	requeueAfter, err := r.Run(t.Context(), adminReview, now)
	require.NoError(t, err)
	require.Zero(t, requeueAfter)
	require.Empty(t, r.results.Calls())
	require.Zero(t, r.bodies.Calls("Record"))
}

// A playbook's subject can't change, but a Playbook created again under its name can have another, and the hub queues
// the results of the one before by the new UID: the run of a subject of the kind that it had removes them.
func TestASubjectOfAnotherKindHasItsResultsRemoved(t *testing.T) {
	r := newRig(t, playbooktest.RoleReview())
	grants := grantsOf(t, "admin", readOnlyGrants)
	r.put(grants)
	r.MarkSynced()
	require.Len(t, r.run(t, adminReview), 1)

	// Still reported on Roles, it would judge admin as a resource, and pass it, if it ran admin as a subject.
	ofClusterRoles := playbooktest.RoleReview()
	ofClusterRoles.UID = "role-review-uid-2"
	ofClusterRoles.Spec.Subject = playbooktest.APIKind(playbooktest.ClusterRole)
	r.SetPlan(compile(t, ofClusterRoles))
	require.Empty(t, r.run(t, adminReview))
	require.Empty(t, r.Put(grants).Keys, "what its runs read went with its results")
}

func TestARunBeforeTheIndexIsLoadedWritesNothing(t *testing.T) {
	r := newRig(t, playbooktest.RoleReview())
	r.put(grantsOf(t, "admin", readOnlyGrants))

	_, err := r.Run(t.Context(), adminReview, now)
	require.ErrorIs(t, err, engine.ErrNotSynced)
	require.Empty(t, r.results.Calls())
	require.Zero(t, r.bodies.Calls("Record"))
}

func TestARunRequeuesAtTheEarliestExpiry(t *testing.T) {
	catalog := playbooktest.NewCatalog()
	catalog.SetMaxAge(playbooktest.Grants, time.Hour)
	r := newRigWith(t, engine.Options{Places: playbooktest.Places{}, Catalog: catalog}, playbooktest.RoleReview())
	grants := grantsOf(t, "admin", readOnlyGrants)
	grants.Time = now.Add(-20 * time.Minute)
	r.put(grants)
	r.MarkSynced()

	requeueAfter, err := r.Run(t.Context(), adminReview, now)
	require.NoError(t, err)
	require.Equal(t, 40*time.Minute, requeueAfter)
}

// A run whose kept results the hub refused for good wrote everything else, and comes again at the earliest expiry of
// what it read, as one that wrote everything does.
func TestARunWhoseKeptResultsAreRefusedComesBackAtTheEarliestExpiry(t *testing.T) {
	catalog := playbooktest.NewCatalog()
	catalog.SetMaxAge(playbooktest.Grants, time.Hour)
	r := newRigWith(t, engine.Options{Places: playbooktest.Places{}, Catalog: catalog}, playbooktest.RoleReview())
	grants := grantsOf(t, "admin", readOnlyGrants)
	grants.Time = now.Add(-20 * time.Minute)
	r.put(grants)
	r.MarkSynced()
	r.results.Fail(&engine.RefusedError{Refusals: []error{errors.New("refused")}})

	_, err := r.Run(t.Context(), adminReview, now)
	var refused *engine.RefusedError
	require.ErrorAs(t, err, &refused)
	require.Equal(t, 40*time.Minute, refused.After)
}

// freshUntil is a catalog in which every collector's heartbeat is fresh until a time.
type freshUntil struct {
	*playbooktest.Catalog
	until time.Time
}

func (c freshUntil) Fresh(_, _ string, now time.Time) bool { return !now.After(c.until) }

// A run reads whether the collectors are in reach at its own time.
func TestARunReadsWhetherTheCollectorsAreInReachAtItsTime(t *testing.T) {
	for _, tc := range []struct {
		name  string
		until time.Time
		want  []fleetv1alpha1.Outcome
	}{
		{"a heartbeat fresh at the run", now, []fleetv1alpha1.Outcome{fleetv1alpha1.OutcomePass}},
		{"a heartbeat stale at the run", now.Add(-time.Second), []fleetv1alpha1.Outcome{fleetv1alpha1.OutcomeWarn}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRigWith(t, engine.Options{Places: playbooktest.Places{},
				Catalog: freshUntil{Catalog: playbooktest.NewCatalog(), until: tc.until}}, playbooktest.RoleReview())
			r.put(grantsOf(t, "admin", readOnlyGrants))
			r.MarkSynced()
			results := r.run(t, adminReview)
			outcomes := make([]fleetv1alpha1.Outcome, len(results))
			for i, result := range results {
				outcomes[i] = result.Outcome
			}
			require.Equal(t, tc.want, outcomes)
		})
	}
}

func TestABodyThatIsGoneCountsAsMissing(t *testing.T) {
	t.Run("a record that the hub no longer holds", func(t *testing.T) {
		r := newRig(t, playbooktest.CVEs())
		r.put(presenceOf(shop))
		r.Put(findingsOf(t, vulnerable(cve1, pkgA))) // in the index, gone from the hub
		r.MarkSynced()
		results := r.run(t, imageCVEs)
		require.Len(t, results, 1, "the image's own result alone")
		require.Equal(t, fleetv1alpha1.OutcomeError, results[0].Outcome)
		require.Nil(t, results[0].Rule, "no rule decided it")
		require.Equal(t,
			"no record of example.vulnerable-packages.v1alpha1 is about the subject: the findings source is missing",
			*results[0].Message)
	})
	t.Run("a record that has moved to another resource", func(t *testing.T) {
		r := newRig(t, playbooktest.CVEs())
		config := configOf(t, shop, false)
		r.put(presenceOf(shop), findingsOf(t, vulnerable(cve1, pkgA)), config)
		moved := configOf(t, shopCanary, true)
		moved.Name = config.Name
		r.bodies.Put(moved) // the index holds it about shop; the hub about shop-canary, where it turns the feature off
		r.MarkSynced()
		results := r.run(t, imageCVEs)
		require.Len(t, results, 2, "the image's own result and its finding")
		require.Equal(t, fleetv1alpha1.OutcomeFail, results[1].Outcome, "never a pass on another workload's config")
		require.Equal(t, playbooktest.Affected, *results[1].Rule)
	})
	t.Run("a record that has moved to a workload of the same name in another namespace", func(t *testing.T) {
		r := newRig(t, playbooktest.CVEs())
		r.put(presenceOf(shop), findingsOf(t, vulnerable(cve1, pkgA)), configOf(t, shop, false))
		moved := configOf(t, shop, true)
		moved.Subject.Namespace = "team-b"
		r.bodies.Put(moved) // the same read as the index's envelope, about team-a/shop, but another subject
		r.MarkSynced()
		results := r.run(t, imageCVEs)
		require.Len(t, results, 2, "the image's own result and its finding")
		require.Equal(t, fleetv1alpha1.OutcomeFail, results[1].Outcome, "never a pass on team-b's config")
		require.Equal(t, playbooktest.Affected, *results[1].Rule)
	})
	t.Run("a keyed record that has moved to another key", func(t *testing.T) {
		r := guardedRig(t)
		r.put(presenceOf(shop), findingsOf(t, vulnerable(cve1, pkgA)), kevOf(t, cve1))
		r.bodies.Put(kevOf(t, cve2)) // the index holds it about CVE-1; the hub about CVE-2
		r.MarkSynced()
		results := r.run(t, imageCVEs)
		require.Len(t, results, 2, "the image's own result and its finding")
		require.Equal(t, fleetv1alpha1.OutcomeFail, results[1].Outcome, "never held open by CVE-2's record")
		require.Equal(t, playbooktest.Affected, *results[1].Rule)
	})
}

func TestABodyErrorFailsTheRun(t *testing.T) {
	r := newRig(t, playbooktest.RoleReview())
	r.put(grantsOf(t, "admin", readOnlyGrants))
	r.MarkSynced()
	r.bodies.Fail(errDown)

	_, err := r.Run(t.Context(), adminReview, now)
	require.ErrorIs(t, err, errDown)
	require.Empty(t, r.results.Calls(), "a run that fails writes nothing")
}

func TestAStoreErrorFailsTheRun(t *testing.T) {
	r := newRig(t, playbooktest.RoleReview())
	r.put(grantsOf(t, "admin", readOnlyGrants))
	r.MarkSynced()
	r.results.Fail(errDown)

	_, err := r.Run(t.Context(), adminReview, now)
	require.ErrorIs(t, err, errDown, "so that the run runs again")
}

func TestARecordThatLandsDuringARunQueuesIt(t *testing.T) {
	t.Run("the config that it found missing, as it reads another workload's", func(t *testing.T) {
		r := newRig(t, playbooktest.CVEs())
		canaryConfig, shopConfig := configOf(t, shopCanary, false), configOf(t, shop, true)
		r.put(presenceOf(shop, shopCanary), findingsOf(t, vulnerable(cve1, pkgA)), canaryConfig)
		r.bodies.Put(shopConfig) // in the hub, not yet in the index
		r.MarkSynced()
		var landed engine.Change
		// The run looks up shop's config, and finds none, before it reads shop-canary's.
		r.bodies.OnRecord(func(name string) {
			if name == canaryConfig.Name {
				landed = r.Put(shopConfig)
			}
		})

		results := r.run(t, imageCVEs)
		require.Contains(t, landed.Keys, imageCVEs)
		require.Equal(t, fleetv1alpha1.OutcomeFail, results[2].Outcome, "shop's finding, judged before its config landed")
	})
	t.Run("a second config, as it reads the first that the same lookup found", func(t *testing.T) {
		r := newRig(t, playbooktest.CVEs())
		first, second := configOf(t, shop, false), configOf(t, shop, true)
		second.Name = first.Name + "-2"
		r.put(presenceOf(shop), findingsOf(t, vulnerable(cve1, pkgA)), first)
		r.bodies.Put(second)
		r.MarkSynced()
		var landed engine.Change
		r.bodies.OnRecord(func(name string) {
			if name == first.Name {
				landed = r.Put(second)
			}
		})

		r.run(t, imageCVEs)
		require.Contains(t, landed.Keys, imageCVEs)
	})
}

func TestARunReportsOnTheResourcesWithinMatch(t *testing.T) {
	prod := labels.Set{"env": "prod"}
	inProduction := playbooktest.CVEs()
	inProduction.Spec.Match = &configv1alpha1.PlaybookMatch{Clusters: &metav1.LabelSelector{MatchLabels: prod}}
	r := newRigWith(t, engine.Options{Places: playbooktest.Places{Clusters: map[string]labels.Set{
		clusterA: prod, clusterB: {},
	}}}, inProduction)
	inB := record("presence-b", playbooktest.Presence, image)
	inB.Cluster, inB.Resources = clusterB, []playbook.Ref{deployment(clusterB, shop)}
	r.put(presenceOf(shop), inB, findingsOf(t, vulnerable(cve1, pkgA)))
	r.MarkSynced()

	results := r.run(t, imageCVEs)
	require.Len(t, results, 2, "the image's own result and its finding, on shop in cluster-a alone")
	for _, result := range results {
		require.Equal(t, deployment(clusterA, shop).ObjectRef(), result.Resource)
	}
}

func TestARunLeavesTheResultsOfAWaitingResource(t *testing.T) {
	prod := production
	inProduction := playbooktest.CVEs()
	inProduction.Spec.Match = &configv1alpha1.PlaybookMatch{Clusters: &metav1.LabelSelector{MatchLabels: prod}}
	// cluster-b's labels aren't known yet.
	r := newRigWith(t, engine.Options{Places: playbooktest.Places{Clusters: map[string]labels.Set{clusterA: prod}}}, inProduction)
	inB := record("presence-b", playbooktest.Presence, image)
	inB.Cluster, inB.Resources = clusterB, []playbook.Ref{deployment(clusterB, shop)}
	r.put(presenceOf(shop), inB, findingsOf(t, vulnerable(cve1, pkgA)))
	r.MarkSynced()

	r.run(t, imageCVEs)
	calls := r.results.Calls()
	require.Equal(t, []engine.Kept{{Resource: deployment(clusterB, shop), HeldOpen: ""}}, calls[len(calls)-1].Keep)
}

// A subject that is itself a waiting resource is listed by every record of its run: it is held open only when none of
// them is current.
func TestARunHoldsOpenAWaitingSubjectOnlyWhenNoRecordIsCurrent(t *testing.T) {
	prod := labels.Set{"zone": "inner"}
	for name, inReach := range map[string]bool{"only a stale record": false, "a current record": true} {
		t.Run(name, func(t *testing.T) {
			inProduction := playbooktest.RoleReview()
			inProduction.Spec.Match = &configv1alpha1.PlaybookMatch{Clusters: &metav1.LabelSelector{MatchLabels: prod}}
			catalog := playbooktest.NewCatalog()
			catalog.SetFresh("test", clusterB, inReach)
			// cluster-b's labels aren't known yet.
			r := newRigWith(t, engine.Options{Catalog: catalog,
				Places: playbooktest.Places{Clusters: map[string]labels.Set{clusterA: prod}}}, inProduction)
			admin := ref(clusterB, playbooktest.Role, teamA, "admin")
			r.put(withData(t, record("grants-admin", playbooktest.Grants, admin), `{}`))
			r.MarkSynced()

			r.run(t, engine.Key{Playbook: roleReview, Subject: admin})
			keep := r.results.Calls()[0].Keep
			require.Len(t, keep, 1)
			require.Equal(t, admin, keep[0].Resource)
			require.Equal(t, !inReach, keep[0].HeldOpen != "")
		})
	}
}

// A waiting resource is held open once no current record lists it; a covered resource is never kept.
func TestARunHoldsOpenAWaitingResourceThatOnlyStaleRecordsList(t *testing.T) {
	prod := production
	for _, tc := range []struct {
		name     string
		inReach  bool // whether cluster-b's collector is
		holdOpen bool
	}{
		{"only stale records list it", false, true},
		{"a current record lists it", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inProduction := playbooktest.CVEs()
			inProduction.Spec.Match = &configv1alpha1.PlaybookMatch{Clusters: &metav1.LabelSelector{MatchLabels: prod}}
			catalog := playbooktest.NewCatalog()
			catalog.SetFresh("test", clusterB, tc.inReach)
			r := newRigWith(t, engine.Options{Catalog: catalog,
				Places: playbooktest.Places{Clusters: map[string]labels.Set{clusterA: prod}}}, inProduction)
			inB := record("presence-b", playbooktest.Presence, image)
			inB.Cluster, inB.Resources = clusterB, []playbook.Ref{deployment(clusterB, shop)}
			r.put(presenceOf(shop), inB, findingsOf(t, vulnerable(cve1, pkgA)))
			r.MarkSynced()

			results := r.run(t, imageCVEs)
			call := r.results.Calls()[0]
			require.Len(t, call.Keep, 1)
			require.Equal(t, deployment(clusterB, shop), call.Keep[0].Resource)
			require.Equal(t, tc.holdOpen, call.Keep[0].HeldOpen != "", "the message to hold open with")
			require.Equal(t, now, call.Time)
			require.NotEmpty(t, results, "shop in cluster-a, which is covered, is judged as before")
			for _, result := range results {
				require.Equal(t, deployment(clusterA, shop).ObjectRef(), result.Resource)
			}
		})
	}
}

// production labels the clusters that a playbook covers.
var production = labels.Set{"tier": "live"}

func TestAKeptResourceNamesItsStaleType(t *testing.T) {
	prod := production
	inProduction := playbooktest.CVEs()
	inProduction.Spec.Match = &configv1alpha1.PlaybookMatch{Clusters: &metav1.LabelSelector{MatchLabels: prod}}
	catalog := playbooktest.NewCatalog()
	catalog.SetFresh("test", clusterB, false)
	r := newRigWith(t, engine.Options{Catalog: catalog,
		Places: playbooktest.Places{Clusters: map[string]labels.Set{clusterA: prod}}}, inProduction)
	waiting := deployment(clusterB, shop)
	inB := record("presence-b", playbooktest.Presence, image)
	inB.Cluster, inB.Resources = clusterB, []playbook.Ref{waiting}
	// Another stale record that lists it, of a type that sorts first: the smallest name wins, so runs agree.
	other := record("attest-b", "example.attest.v1alpha1", image)
	other.Cluster, other.Resources = clusterB, []playbook.Ref{waiting}
	r.put(presenceOf(shop), inB, other, findingsOf(t, vulnerable(cve1, pkgA)))
	r.MarkSynced()

	r.run(t, imageCVEs)
	call := r.results.Calls()[0]
	require.Len(t, call.Keep, 1)
	require.Equal(t, "example.attest.v1alpha1", call.Keep[0].MissingEvidence)
}

func TestAResourceReadsItsOwnRecordsAlone(t *testing.T) {
	r := newRig(t, playbooktest.CVEs())
	inB := configOf(t, shop, false)
	inB.Name, inB.Cluster, inB.Subject = "config-shop-b", clusterB, deployment(clusterB, shop)
	r.put(presenceOf(shop), findingsOf(t, vulnerable(cve1, pkgA)), configOf(t, shop, true), inB)
	r.MarkSynced()

	results := r.run(t, imageCVEs)
	require.Equal(t, fleetv1alpha1.OutcomePass, results[1].Outcome, "by shop's config in cluster-a, never cluster-b's")
	require.Equal(t, 2, r.bodies.Calls("Record"), "the findings and shop's config in cluster-a; not cluster-b's")
}

// exploited is the guard of guardedRig.
const exploited = "exploited"

// guardedRig returns a rig that holds cves with the guard exploited before its rules: it holds a finding open while
// the record about its vulnerability, keyed by the finding's vulnerabilityID, says that it is exploited.
func guardedRig(t *testing.T) *rig {
	t.Helper()
	return guardedRigWith(t, engine.Options{Places: playbooktest.Places{}})
}

// guardedRigWith returns a rig over opts, as newRigWith does, that holds what guardedRig's holds.
func guardedRigWith(t *testing.T, opts engine.Options) *rig {
	t.Helper()
	guard := &configv1alpha1.Rule{ObjectMeta: metav1.ObjectMeta{Name: exploited}, Spec: configv1alpha1.RuleSpec{
		Inputs: []configv1alpha1.RuleInput{
			{Name: "kev", Type: playbooktest.KnownExploited, Key: ptr.To("finding.vulnerabilityID")},
		},
		Condition:         "kev.exploited",
		OutcomeExpression: ptr.To("'Warn'"),
		MessageExpression: ptr.To("'known to be exploited'"),
	}}
	guarded := playbooktest.CVEs()
	guarded.Spec.Rules = slices.Concat([]configv1alpha1.PlaybookRule{{Rule: exploited}}, guarded.Spec.Rules)
	rules := playbooktest.Rules()
	rules[exploited] = guard
	plan, err := playbook.Compile(guarded, rules, playbooktest.NewCatalog(), 0, playbooktest.NewKinds())
	require.NoError(t, err)
	r := newRigWith(t, opts)
	r.SetPlan(plan)
	return r
}

// kevOf is the record kev of example.known-exploited.v1alpha1 about the vulnerability id, which says that it is
// exploited.
func kevOf(t *testing.T, id string) playbook.Record {
	t.Helper()
	return withData(t, record("kev", playbooktest.KnownExploited, ref("", playbooktest.Vulnerability, "", id)),
		`{"exploited": true}`)
}

func TestAKeyedInputReadsTheRecordsOfItsKey(t *testing.T) {
	r := guardedRig(t)
	kev := kevOf(t, cve1)
	r.put(presenceOf(shop), findingsOf(t, vulnerable(cve1, pkgA)), kev)
	r.MarkSynced()

	results := r.run(t, imageCVEs)
	require.Equal(t, fleetv1alpha1.OutcomeWarn, results[1].Outcome)
	require.Equal(t, exploited, *results[1].Rule)
	require.Equal(t, "known to be exploited", *results[1].Message)
	require.Equal(t, []engine.Key{imageCVEs}, r.Put(kev).Keys, "a change of the record that the key named")
}

// A keyed lookup that finds no fresh record asks for the key's record, with the key's group, kind and name, since an
// operation may answer it; a fresh record asks for nothing. The ask comes outside the engine's lock: a call back into
// the engine from it would wait forever otherwise.
func TestARunAsksForAKeyWithoutAFreshRecord(t *testing.T) {
	const unreachable = "unreachable"
	key := ref("", playbooktest.Vulnerability, "", cve1)
	kev := func(source string, age time.Duration) playbook.Record {
		r := kevOf(t, cve1)
		r.Source, r.Time = source, now.Add(-age)
		return r
	}
	for _, tc := range []struct {
		name  string
		kev   []playbook.Record
		asked []playbook.Ref
	}{
		{"no record", nil, []playbook.Ref{key}},
		{"a stale record", []playbook.Record{kev("test", 2*time.Hour)}, []playbook.Ref{key}},
		{"a record whose collector is out of reach", []playbook.Record{kev(unreachable, 0)}, []playbook.Ref{key}},
		{"a fresh record", []playbook.Record{kev("test", 0)}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			catalog := playbooktest.NewCatalog()
			catalog.SetMaxAge(playbooktest.KnownExploited, time.Hour)
			catalog.SetFresh(unreachable, "", false)
			var r *rig
			var asked []playbook.Ref
			r = guardedRigWith(t, engine.Options{Places: playbooktest.Places{}, Catalog: catalog,
				Ask: func(evidenceType string, subject playbook.Ref) {
					require.Equal(t, playbooktest.KnownExploited, evidenceType)
					r.Readers(evidenceType, subject)
					asked = append(asked, subject)
				}})
			r.put(append([]playbook.Record{presenceOf(shop), findingsOf(t, vulnerable(cve1, pkgA))}, tc.kev...)...)
			r.MarkSynced()

			r.run(t, imageCVEs)

			require.Equal(t, tc.asked, asked)
		})
	}
}

// The readers of a type about a subject are the runs whose last reads include it, by the subject's kind and name in any
// cluster or namespace, as a lookup registers them: those that a change of why its record is missing concerns.
func TestReadersAreTheRunsThatReadARecord(t *testing.T) {
	r := guardedRig(t)
	r.put(presenceOf(shop), findingsOf(t, vulnerable(cve1, pkgA)))
	r.MarkSynced()
	exploitation := ref("", playbooktest.Vulnerability, "", cve1)
	require.Empty(t, r.Readers(playbooktest.KnownExploited, exploitation), "before a run")

	r.run(t, imageCVEs)

	require.Equal(t, []engine.Key{imageCVEs}, r.Readers(playbooktest.KnownExploited, exploitation), "by its key")
	require.Equal(t, []engine.Key{imageCVEs}, r.Readers(playbooktest.WorkloadConfig, deployment(clusterA, shop)),
		"about its resource")
	require.Equal(t, []engine.Key{imageCVEs}, r.Readers(playbooktest.WorkloadConfig, deployment(clusterB, shop)),
		"in any cluster")
	require.Empty(t, r.Readers(playbooktest.KnownExploited, ref("", playbooktest.Vulnerability, "", cve2)),
		"a key that no run looked up")
	require.Empty(t, r.Readers(playbooktest.WorkloadConfig, deployment(clusterA, shopCanary)),
		"a resource that no run read")
}

func TestARunReadsEachRecordOnce(t *testing.T) {
	r := newRig(t, playbooktest.CVEs())
	r.put(presenceOf(shop), findingsOf(t, vulnerable(cve1, pkgA), vulnerable(cve2, pkgB), vulnerable(cve1, pkgC)),
		configOf(t, shop, false))
	r.MarkSynced()

	require.Len(t, r.run(t, imageCVEs), 4, "the image's own result and its three findings")
	require.Equal(t, 2, r.bodies.Calls("Record"),
		"the findings and shop's config, each once, though the config's rule runs once per finding")
}

func TestTheIndexRoutesByTheReadsOfTheLastRunAlone(t *testing.T) {
	r := newRig(t, playbooktest.CVEs())
	r.put(presenceOf(shop), findingsOf(t, vulnerable(cve1, pkgA)))
	r.MarkSynced()
	r.run(t, imageCVEs) // it looks up shop's config
	r.put(presenceOf(shopCanary))
	r.run(t, imageCVEs) // it looks up shop-canary's config

	require.Empty(t, r.Put(configOf(t, shop, false)).Keys, "a record that only the run before looked up")
	require.Equal(t, []engine.Key{imageCVEs}, r.Put(configOf(t, shopCanary, true)).Keys,
		"a record that the last run looked up")
}

func TestRunsServeWorkersAtOnce(t *testing.T) {
	r := newRig(t)
	config := configOf(t, shop, true)
	r.put(presenceOf(shop, shopCanary), findingsOf(t, vulnerable(cve1, pkgA)), configOf(t, shopCanary, false))
	r.bodies.Put(config)
	r.MarkSynced()
	// Each worker runs a key of its own, as the hub's queue never runs one key twice at once, over the same records.
	keys := make([]engine.Key, 4)
	for i := range keys {
		pb := playbooktest.CVEs()
		pb.Name = fmt.Sprintf("cves-%d", i)
		r.SetPlan(compile(t, pb))
		keys[i] = engine.Key{Playbook: pb.Name, Subject: image}
	}
	var wg sync.WaitGroup
	for _, k := range keys {
		wg.Go(func() {
			for range 50 {
				_, err := r.Run(t.Context(), k, now)
				assert.NoError(t, err)
				r.Put(config)
				r.Delete(config.Name)
			}
		})
	}
	wg.Wait()
}

// What needs action is labelled with its step, and what can wait, or is a pass, isn't.
func TestARunLabelsWhatNeedsAction(t *testing.T) {
	all := playbooktest.Rules()
	all[playbooktest.Affected].Spec.UrgencyExpression = ptr.To("finding.vulnerabilityID == 'CVE-1' ? 'Immediate' : 'Scheduled'")
	all[playbooktest.MitigatedByConfig].Spec.UrgencyExpression = ptr.To("'Immediate'")
	plan, err := playbook.Compile(playbooktest.CVEs(), all, playbooktest.NewCatalog(), 0, playbooktest.NewKinds())
	require.NoError(t, err)
	r := newRig(t)
	r.SetPlan(plan)
	r.put(presenceOf("shop", "shop-canary"), findingsOf(t, vulnerable("CVE-1", "pkg-a"), vulnerable("CVE-2", "pkg-b")),
		configOf(t, "shop", false), configOf(t, "shop-canary", true))
	r.MarkSynced()
	gotLabels := map[string]string{}
	for _, res := range r.run(t, imageCVEs) {
		gotLabels[res.Finding["vulnerabilityID"]+" on "+res.Resource.Name] = res.Labels[fleetv1alpha1.LabelNeedsAction]
		require.Equal(t, res.DerivedLabels(), res.Labels)
		if res.Finding["vulnerabilityID"] == "CVE-2" && res.Resource.Name == "shop" {
			require.Equal(t, fleetv1alpha1.OutcomeFail, res.Outcome, "a finding that can wait is open all the same")
		}
	}
	require.Equal(t, map[string]string{
		"CVE-1 on shop": "Immediate", "CVE-2 on shop": "", "CVE-1 on shop-canary": "", "CVE-2 on shop-canary": "",
		" on shop": "", " on shop-canary": "",
	}, gotLabels)
}
