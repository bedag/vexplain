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

package playbook_test

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"k8s.io/utils/ptr"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/playbook"
	"github.com/bedag/vexplain/internal/playbook/playbooktest"
)

// The findings of these tests, each a vulnerability in a package, and the source that delivers them.
const (
	cve1, cve2, cve3 = "CVE-1", "CVE-2", "CVE-3"
	pkgA, pkgB, pkgC = "pkg-a", "pkg-b", "pkg-c"
	scanner          = "scanner"
)

// findingsOf is a record of cves' findings type about the image, of source, delivered now, with coverage, nil for none,
// and data decoded from JSON.
func findingsOf(t *testing.T, source string, coverage *int32, data string) playbook.Record {
	t.Helper()
	r := record(t, image, source, data)
	r.CoveragePercent = coverage
	return r
}

// vulnerabilities is the data of a findings record whose list holds entries, each in JSON.
func vulnerabilities(entries ...string) string {
	return `{"vulnerabilities": [` + strings.Join(entries, ", ") + `]}`
}

// vulnerable is an entry in JSON: the vulnerability id in the package pkg.
func vulnerable(id, pkg string) string {
	return fmt.Sprintf(`{"vulnerabilityID": %q, "packageID": %q}`, id, pkg)
}

// findingKey is the key of the finding id in pkg, as a verdict holds it.
func findingKey(id, pkg string) map[string]string {
	return map[string]string{"vulnerabilityID": id, "packageID": pkg}
}

// listedProps are the properties of the subject's own result: the number of findings, and the coverage, "" when it
// isn't known.
func listedProps(findings, coverage string) map[string]string {
	properties := map[string]string{"findings": findings}
	if coverage != "" {
		properties["coveragePercent"] = coverage
	}
	return properties
}

// because returns the properties with the reason of a subject's own result that doesn't pass.
func because(reason string, properties map[string]string) map[string]string {
	out := map[string]string{fleetv1alpha1.PropertyReason: reason}
	maps.Copy(out, properties)
	return out
}

// ownResult is the subject's own result on resource.
func ownResult(resource playbook.Ref, outcome fleetv1alpha1.Outcome, message string, properties map[string]string) playbook.Verdict {
	return playbook.Verdict{Resource: resource, Outcome: outcome, Message: message, Properties: properties}
}

// holdsOn is what cves' affected gives for the finding id in pkg on resource.
func holdsOn(resource playbook.Ref, id, pkg string) playbook.Verdict {
	return playbook.Verdict{
		Finding: findingKey(id, pkg), Resource: resource, Outcome: fail, Rule: playbooktest.Affected,
		Message: "the image holds " + pkg,
	}
}

func TestEachEntryIsAFindingIdentifiedByItsKey(t *testing.T) {
	shop, canary := deploymentRef(clusterA, "shop"), deploymentRef(clusterA, "shop-canary")
	ev := &playbooktest.Evidence{}
	// The entries come in another order than their keys'.
	ev.Set(playbooktest.VulnerablePackages,
		findingsOf(t, scanner, ptr.To[int32](100), vulnerabilities(vulnerable(cve2, pkgB), vulnerable(cve1, pkgA))))
	message := "Checked: 100%, required: 90%. 2 findings."
	require.Equal(t, playbook.Judgement{Verdicts: []playbook.Verdict{
		ownResult(shop, pass, message, listedProps("2", "100")), ownResult(canary, pass, message, listedProps("2", "100")),
		holdsOn(shop, cve1, pkgA), holdsOn(canary, cve1, pkgA),
		holdsOn(shop, cve2, pkgB), holdsOn(canary, cve2, pkgB),
	}}, cves().judge(t, ev, image, shop, canary))
}

// The own result says first how much of the image was checked and how much the playbook asks for, then what was found.
func TestTheOwnResultSaysWhatWasChecked(t *testing.T) {
	shop := deploymentRef(clusterA, "shop")
	percent := ptr.To[int32]
	tests := []struct {
		coverage, minimum *int32
		findings          int
		outcome           fleetv1alpha1.Outcome
		message           string
	}{
		{percent(94), percent(90), 224, pass, "Checked: 94%, required: 90%. 224 findings."},
		{percent(94), percent(90), 1, pass, "Checked: 94%, required: 90%. 1 finding."},
		{percent(94), percent(90), 0, pass, "Checked: 94%, required: 90%. No findings."},
		{percent(100), nil, 3, pass, "Checked: 100%, required: 100%. 3 findings."},
		{percent(61), percent(90), 3, warn, "Checked: 61%, required: 90%. 3 findings."},
		{nil, percent(90), 3, warn, "Checked: unknown, required: 90%. 3 findings."},
		{percent(94), percent(0), 3, pass, "Checked: 94%. 3 findings."},
		{nil, percent(0), 3, pass, "Checked: unknown. 3 findings."},
	}
	for _, tc := range tests {
		t.Run(tc.message, func(t *testing.T) {
			var entries []string
			for i := range tc.findings {
				entries = append(entries, vulnerable(fmt.Sprintf("CVE-2026-%04d", i), pkgA))
			}
			ev := &playbooktest.Evidence{}
			ev.Set(playbooktest.VulnerablePackages, findingsOf(t, scanner, tc.coverage, vulnerabilities(entries...)))
			p := cves()
			p.pb.Spec.Findings.MinCoveragePercent = tc.minimum

			own := p.judge(t, ev, image, shop).Verdicts[0]

			require.Nil(t, own.Finding)
			require.Equal(t, tc.outcome, own.Outcome)
			require.Equal(t, tc.message, own.Message)
		})
	}
}

// A partly checked subject never reads as clean, even when nothing was found.
func TestTheSubjectsOwnResult(t *testing.T) {
	shop := deploymentRef(clusterA, "shop")
	one := vulnerabilities(vulnerable(cve1, pkgA))
	// aged makes r as old as age, its time in a zone of its own, as the API machinery gives a time in the local zone.
	aged := func(r playbook.Record, age time.Duration) playbook.Record {
		r.Time = now.Add(-age).In(time.FixedZone("UTC+1", 60*60))
		return r
	}
	// from makes r a record that came from cluster, as a copy of its source there.
	from := func(cluster string, r playbook.Record) playbook.Record {
		r.Cluster, r.Name = cluster, r.Name+"-"+cluster
		return r
	}
	tests := []struct {
		name     string
		minimum  *int32 // the playbook's minCoveragePercent
		records  []playbook.Record
		want     playbook.Verdict // the subject's own result
		findings int              // the verdicts on findings
	}{
		{"a coverage of 100 and no minimum", nil, []playbook.Record{findingsOf(t, scanner, ptr.To[int32](100), one)},
			ownResult(shop, pass, "Checked: 100%, required: 100%. 1 finding.", listedProps("1", "100")), 1},
		{"a coverage below the minimum", ptr.To[int32](90),
			[]playbook.Record{findingsOf(t, scanner, ptr.To[int32](80), one)},
			ownResult(shop, warn, "Checked: 80%, required: 90%. 1 finding.",
				because(fleetv1alpha1.ReasonCoverageBelowMinimum, listedProps("1", "80"))), 1},
		{"no coverage and no minimum", nil, []playbook.Record{findingsOf(t, scanner, nil, one)},
			ownResult(shop, warn, "Checked: unknown, required: 100%. 1 finding.",
				because(fleetv1alpha1.ReasonCoverageUnknown, listedProps("1", ""))), 1},
		{"an empty list with a coverage of 0 and a minimum of 0", ptr.To[int32](0),
			[]playbook.Record{findingsOf(t, scanner, ptr.To[int32](0), `{"vulnerabilities": []}`)},
			ownResult(shop, pass, "Checked: 0%. No findings.", listedProps("0", "0")), 0},
		{"no record", nil, nil, ownResult(shop, failure,
			"no record of example.vulnerable-packages.v1alpha1 is about the subject: the findings source is missing",
			because(fleetv1alpha1.ReasonFindingsMissing, nil)), 0},
		{"only stale records, of which the newest is named", nil, []playbook.Record{
			aged(findingsOf(t, "a", ptr.To[int32](100), one), 3*time.Hour),
			aged(findingsOf(t, "b", ptr.To[int32](100), one), 2*time.Hour),
			aged(findingsOf(t, "c", ptr.To[int32](100), one), 4*time.Hour),
		}, ownResult(shop, failure, "the findings source example.vulnerable-packages.v1alpha1 is stale: its newest record is "+
			"from 2026-11-28T08:00:00Z, past its maximum age of 1h0m0s", because(fleetv1alpha1.ReasonFindingsStale, nil)), 1},
		// A stale record still lists its findings, but what it covered it could no longer say; the warn names its source
		// before the coverage below the minimum.
		{"a stale source beside a fresh one: its findings, not its coverage", ptr.To[int32](90),
			[]playbook.Record{
				aged(findingsOf(t, "a", ptr.To[int32](100), vulnerabilities(vulnerable(cve2, pkgB))), 2*time.Hour),
				findingsOf(t, "b", ptr.To[int32](50), one),
			}, ownResult(shop, warn, "the findings source a is stale: its newest record is from 2026-11-28T08:00:00Z, past "+
				"its maximum age of 1h0m0s", because(fleetv1alpha1.ReasonSourceStale,
				missing(playbooktest.VulnerablePackages, listedProps("2", "50")))), 2},
		{"a stale source named by its newest copy", nil, []playbook.Record{
			findingsOf(t, "a", ptr.To[int32](100), one),
			from(clusterA, aged(findingsOf(t, "b", ptr.To[int32](100), one), 3*time.Hour)),
			from(clusterB, aged(findingsOf(t, "b", ptr.To[int32](100), one), 2*time.Hour)),
		}, ownResult(shop, warn, "the findings source b is stale: its newest record is from 2026-11-28T08:00:00Z, past its "+
			"maximum age of 1h0m0s", because(fleetv1alpha1.ReasonSourceStale,
			missing(playbooktest.VulnerablePackages, listedProps("1", "100")))), 1},
		{"the highest coverage of the fresh records, one without it as 0", ptr.To[int32](90),
			[]playbook.Record{findingsOf(t, "a", nil, one), findingsOf(t, "b", ptr.To[int32](95), one)},
			ownResult(shop, pass, "Checked: 95%, required: 90%. 1 finding.", listedProps("1", "95")), 1},
		{"the highest coverage, not the last", ptr.To[int32](90),
			[]playbook.Record{findingsOf(t, "a", ptr.To[int32](95), one), findingsOf(t, "b", ptr.To[int32](80), one)},
			ownResult(shop, pass, "Checked: 95%, required: 90%. 1 finding.", listedProps("1", "95")), 1},
		{"no coverage and a minimum of 0", ptr.To[int32](0), []playbook.Record{findingsOf(t, scanner, nil, one)},
			ownResult(shop, pass, "Checked: unknown. 1 finding.", listedProps("1", "")), 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := cves()
			f.pb.Spec.Findings.MinCoveragePercent = tc.minimum
			f.catalog.SetMaxAge(playbooktest.VulnerablePackages, time.Hour)
			ev := &playbooktest.Evidence{}
			ev.Set(playbooktest.VulnerablePackages, tc.records...)
			got := f.judge(t, ev, image, shop).Verdicts
			require.Len(t, got, 1+tc.findings)
			require.Equal(t, tc.want, got[0])
		})
	}
}

// The subject's own result rests on its findings source, so the judgement comes again when a fresh record of it goes
// stale.
func TestTheFindingsSourceExpiresTheJudgement(t *testing.T) {
	f := cves()
	f.catalog.SetMaxAge(playbooktest.VulnerablePackages, time.Hour)
	findings := findingsOf(t, scanner, ptr.To[int32](100), vulnerabilities(vulnerable(cve1, pkgA)))
	findings.Time = now.Add(-20 * time.Minute)
	ev := &playbooktest.Evidence{}
	ev.Set(playbooktest.VulnerablePackages, findings)
	require.Equal(t, now.Add(40*time.Minute), f.judge(t, ev, image, deploymentRef(clusterA, "shop")).NextExpiry)
}

// A findings source that is dated ahead passes nothing, and says so. The judgement comes again when its record counts.
func TestAFindingsSourceDatedAhead(t *testing.T) {
	shop := deploymentRef(clusterA, "shop")
	f := cves()
	f.catalog.SetMaxAge(playbooktest.VulnerablePackages, time.Hour)
	findings := findingsOf(t, scanner, ptr.To[int32](100), vulnerabilities())
	findings.Time = now.Add(time.Hour)
	ev := &playbooktest.Evidence{}
	ev.Set(playbooktest.VulnerablePackages, findings)
	require.Equal(t, playbook.Judgement{
		Verdicts: []playbook.Verdict{ownResult(shop, failure, "the findings source "+
			"example.vulnerable-packages.v1alpha1 is stale: its newest record is dated ahead, at 2026-11-28T11:00:00Z",
			because(fleetv1alpha1.ReasonFindingsStale, nil))},
		NextExpiry: now.Add(55 * time.Minute),
	}, f.judge(t, ev, image, shop))
}

// A stale record still lists its findings, so that none vanishes, and one that only stale records list ends no better
// than warn, since their source could no longer say it is still there.
func TestStaleRecordsListTheirFindingsHeldOpen(t *testing.T) {
	const cve9, pkgZ = "CVE-9", "pkg-z"
	shop, canary := deploymentRef(clusterA, "shop"), deploymentRef(clusterA, "shop-canary")
	f := cves()
	f.catalog.SetMaxAge(playbooktest.VulnerablePackages, time.Hour)
	f.pb.Spec.Rules = append(f.pb.Spec.Rules, configv1alpha1.PlaybookRule{Rule: notedRule})
	f.rules[playbooktest.MitigatedByConfig].Spec.PropertiesExpression = propertiesOf(
		property("vex.status", "'not_affected'"))
	f.rules[notedRule] = noteOf(nil, "true", property("note", "'kept'"))
	stale := func(r playbook.Record) playbook.Record {
		r.Time = now.Add(-2 * time.Hour)
		return r
	}
	ev := &playbooktest.Evidence{}
	ev.Set(playbooktest.WorkloadConfig, record(t, shop, "config", `{"featureDisabled": true}`),
		record(t, canary, "config", `{"featureDisabled": false}`))

	notes := map[string]string{"note": "kept"}
	mitigated := mitigatedOn(shop)
	mitigated.Finding, mitigated.Properties = findingKey(cve1, pkgA), map[string]string{"vex.status": "not_affected", "note": "kept"}
	affected := func(id, pkg string) playbook.Verdict {
		v := holdsOn(canary, id, pkg)
		v.Properties = notes
		return v
	}
	// The pass that the stale finding would have, without its properties; the notes' stay.
	heldOpen := playbook.Verdict{
		Finding: findingKey(cve9, pkgZ), Resource: shop, Outcome: warn,
		Properties: missing(playbooktest.VulnerablePackages, notes),
		Message:    "held open: the finding comes only from stale records of example.vulnerable-packages.v1alpha1",
	}

	// The fresh record judges CVE-1 as before; CVE-9 is judged, and its fail stands where its pass is held open.
	t.Run("of a stale source beside a fresh one", func(t *testing.T) {
		ev.Set(playbooktest.VulnerablePackages,
			findingsOf(t, "scanner-a", ptr.To[int32](100), vulnerabilities(vulnerable(cve1, pkgA))),
			stale(findingsOf(t, "scanner-b", ptr.To[int32](100), vulnerabilities(vulnerable(cve1, pkgA), vulnerable(cve9, pkgZ)))))
		own := "the findings source scanner-b is stale: its newest record is from 2026-11-28T08:00:00Z, past its maximum " +
			"age of 1h0m0s"
		why := because(fleetv1alpha1.ReasonSourceStale, missing(playbooktest.VulnerablePackages, listedProps("2", "100")))
		require.Equal(t, []playbook.Verdict{ownResult(shop, warn, own, why), ownResult(canary, warn, own, why),
			mitigated, affected(cve1, pkgA),
			heldOpen, affected(cve9, pkgZ),
		}, f.judge(t, ev, image, shop, canary).Verdicts)
	})

	// Copies of one source from several clusters are one source, which a fresh copy keeps fresh.
	t.Run("of a stale copy beside a fresh copy of one source", func(t *testing.T) {
		fresh := findingsOf(t, scanner, ptr.To[int32](100), vulnerabilities(vulnerable(cve1, pkgA)))
		fresh.Cluster = clusterA
		staleCopy := stale(findingsOf(t, scanner, ptr.To[int32](100), vulnerabilities(vulnerable(cve1, pkgA), vulnerable(cve9, pkgZ))))
		staleCopy.Cluster, staleCopy.Name = clusterB, staleCopy.Name+"-"+clusterB
		ev.Set(playbooktest.VulnerablePackages, fresh, staleCopy)
		require.Equal(t, []playbook.Verdict{
			ownResult(shop, pass, "Checked: 100%, required: 90%. 2 findings.", listedProps("2", "100")),
			mitigated, heldOpen,
		}, f.judge(t, ev, image, shop).Verdicts)
	})
}

func TestFindingsOfSeveralSourcesAddUp(t *testing.T) {
	shop := deploymentRef(clusterA, "shop")
	// Each says-<outcome> rule gives its outcome for an entry that says it; says-error fails on one that says error.
	f := cves()
	f.catalog.SetMaxAge(playbooktest.VulnerablePackages, time.Hour)
	f.pb.Spec.Rules = entries([]string{"says-fail", "says-warn", "says-error", "says-pass", "says-skip"})
	for _, outcome := range []configv1alpha1.RuleOutcome{
		configv1alpha1.RuleOutcomeFail, configv1alpha1.RuleOutcomeWarn, configv1alpha1.RuleOutcomePass,
		configv1alpha1.RuleOutcomeSkip,
	} {
		says := strings.ToLower(string(outcome))
		f.rules["says-"+says] = ruleOf(outcome, "finding.outcome == '"+says+"'", "'"+says+", from ' + finding.from")
	}
	f.rules["says-error"] = ruleOf(configv1alpha1.RuleOutcomePass,
		"finding.outcome == 'error' && finding.noSuchField == 'x'", "'never'")
	// saying is an entry of the finding id in pkg that says outcome, from the source from.
	saying := func(id, pkg string, outcome fleetv1alpha1.Outcome, from string) string {
		return fmt.Sprintf(`{"vulnerabilityID": %q, "packageID": %q, "outcome": %q, "from": %q}`, id, pkg, outcome, from)
	}
	said := func(id, pkg string, outcome fleetv1alpha1.Outcome, from string) playbook.Verdict {
		return playbook.Verdict{
			Finding: findingKey(id, pkg), Resource: shop, Outcome: outcome, Rule: "says-" + string(outcome),
			Message: string(outcome) + ", from " + from,
		}
	}

	t.Run("the union by key, with the highest coverage", func(t *testing.T) {
		ev := &playbooktest.Evidence{}
		ev.Set(playbooktest.VulnerablePackages,
			findingsOf(t, "a", ptr.To[int32](80), vulnerabilities(saying(cve1, pkgA, pass, "a"), saying(cve2, pkgB, fail, "a"))),
			findingsOf(t, "b", ptr.To[int32](95), vulnerabilities(saying(cve2, pkgB, pass, "b"), saying(cve3, pkgC, skip, "b"))))
		require.Equal(t, []playbook.Verdict{
			ownResult(shop, pass, "Checked: 95%, required: 90%. 3 findings.", listedProps("3", "95")),
			said(cve1, pkgA, pass, "a"),
			said(cve2, pkgB, fail, "a"),
			said(cve3, pkgC, skip, "b"),
		}, f.judge(t, ev, image, shop).Verdicts)
	})

	t.Run("two entries of one finding in one record, each judged", func(t *testing.T) {
		ev := &playbooktest.Evidence{}
		ev.Set(playbooktest.VulnerablePackages, findingsOf(t, "a", ptr.To[int32](100),
			vulnerabilities(saying(cve2, pkgB, pass, "a"), saying(cve2, pkgB, fail, "a"))))
		got := f.judge(t, ev, image, shop).Verdicts
		require.Len(t, got, 2)
		require.Equal(t, said(cve2, pkgB, fail, "a"), got[1])
	})

	// A finding that a fresh record delivers is judged on what the fresh records say, as if the stale ones were gone.
	t.Run("a stale entry beside a fresh one, not judged", func(t *testing.T) {
		staleB := findingsOf(t, "b", ptr.To[int32](100), vulnerabilities(saying(cve2, pkgB, fail, "b")))
		staleB.Time = now.Add(-2 * time.Hour)
		ev := &playbooktest.Evidence{}
		ev.Set(playbooktest.VulnerablePackages,
			findingsOf(t, "a", ptr.To[int32](100), vulnerabilities(saying(cve2, pkgB, pass, "a"))), staleB)
		got := f.judge(t, ev, image, shop).Verdicts
		require.Len(t, got, 2)
		require.Equal(t, said(cve2, pkgB, pass, "a"), got[1])
	})

	// The most cautious verdict stands, in the order fail, warn, error, pass, skip; on a tie, the first in record order.
	failed := playbook.Verdict{
		Finding: findingKey(cve2, pkgB), Resource: shop, Outcome: failure, Rule: "says-error",
		Message: "the rule says-error failed: spec.condition: no such key: noSuchField",
	}
	for _, tc := range []struct {
		a, b fleetv1alpha1.Outcome // what the entries of the sources a and b say
		want playbook.Verdict
	}{
		{fail, warn, said(cve2, pkgB, fail, "a")},
		{warn, fail, said(cve2, pkgB, fail, "b")},
		{warn, failure, said(cve2, pkgB, warn, "a")},
		{failure, warn, said(cve2, pkgB, warn, "b")},
		{failure, pass, failed},
		{pass, failure, failed},
		{pass, skip, said(cve2, pkgB, pass, "a")},
		{skip, pass, said(cve2, pkgB, pass, "b")},
		{warn, warn, said(cve2, pkgB, warn, "a")},
	} {
		t.Run(fmt.Sprintf("%s from a, %s from b", tc.a, tc.b), func(t *testing.T) {
			ev := &playbooktest.Evidence{}
			ev.Set(playbooktest.VulnerablePackages,
				findingsOf(t, "a", ptr.To[int32](100), vulnerabilities(saying(cve2, pkgB, tc.a, "a"))),
				findingsOf(t, "b", ptr.To[int32](100), vulnerabilities(saying(cve2, pkgB, tc.b, "b"))))
			got := f.judge(t, ev, image, shop).Verdicts
			require.Len(t, got, 2)
			require.Equal(t, tc.want, got[1])
		})
	}
}

// A misspelt list or a key field that an entry lacks never reads as clean: the subject's own result names it, and the
// entries that have their key are judged.
func TestAnEntryWithoutItsKeyIsAnErrorNeverASilentPass(t *testing.T) {
	shop := deploymentRef(clusterA, "shop")
	noList := "the data of example.vulnerable-packages.v1alpha1 holds no list vulnerabilities"
	// lacks names entry i of the record of source, delivered from cluster-a, that lacks field.
	lacks := func(source string, i int, field string) string {
		return fmt.Sprintf("vulnerabilities[%d] in the record sha256:aa11-%s of example.vulnerable-packages.v1alpha1, from "+
			"%s in cluster-a, lacks a value for the key field %s", i, source, source, field)
	}
	tests := []struct {
		name    string
		data    []string    // the data of the findings records, of the sources source-0, source-1, …
		message string      // the subject's own result's
		judged  [][2]string // the findings judged, each a vulnerability and its package
	}{
		{"an entry without packageID", []string{vulnerabilities(vulnerable(cve1, pkgA), `{"vulnerabilityID": "CVE-2"}`)},
			lacks("source-0", 1, "packageID"), [][2]string{{cve1, pkgA}}},
		{"data without the list", []string{`{"vulns": []}`}, noList, nil},
		{"an object as a key value", []string{vulnerabilities(`{"vulnerabilityID": {"id": "CVE-1"}, "packageID": "pkg-a"}`)},
			lacks("source-0", 0, "vulnerabilityID"), nil},
		{"null as a key value", []string{vulnerabilities(`{"vulnerabilityID": "CVE-1", "packageID": null}`)},
			lacks("source-0", 0, "packageID"), nil},
		{"a list as a key value", []string{vulnerabilities(`{"vulnerabilityID": "CVE-1", "packageID": ["pkg-a"]}`)},
			lacks("source-0", 0, "packageID"), nil},
		{"an entry that isn't an object", []string{vulnerabilities(`"CVE-1"`)}, lacks("source-0", 0, "vulnerabilityID"), nil},
		{"a list that isn't one", []string{`{"vulnerabilities": {"CVE-1": "pkg-a"}}`}, noList, nil},
		{"data that isn't an object", []string{`[]`}, noList, nil},
		{"the first entry without its key is named", []string{vulnerabilities(vulnerable(cve1, pkgA),
			`{"packageID": "pkg-b"}`, `{"vulnerabilityID": "CVE-3"}`)}, lacks("source-0", 1, "vulnerabilityID"),
			[][2]string{{cve1, pkgA}}},
		{"an entry without its key named by its record", []string{
			vulnerabilities(vulnerable(cve1, pkgA)), vulnerabilities(`{"vulnerabilityID": "CVE-2"}`),
		}, lacks("source-1", 0, "packageID"), [][2]string{{cve1, pkgA}}},
		{"a record without the list beside one with it", []string{vulnerabilities(vulnerable(cve1, pkgA)), `{}`}, noList,
			[][2]string{{cve1, pkgA}}},
		{"a record without the list before an entry without its key", []string{
			vulnerabilities(`{"vulnerabilityID": "CVE-1"}`), `{}`,
		}, noList, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			records := make([]playbook.Record, len(tc.data))
			for i, data := range tc.data {
				records[i] = findingsOf(t, fmt.Sprintf("source-%d", i), ptr.To[int32](100), data)
				records[i].Cluster = clusterA
			}
			ev := &playbooktest.Evidence{}
			ev.Set(playbooktest.VulnerablePackages, records...)
			want := []playbook.Verdict{ownResult(shop, failure, tc.message, because(fleetv1alpha1.ReasonFindingsMalformed, nil))}
			for _, judged := range tc.judged {
				want = append(want, holdsOn(shop, judged[0], judged[1]))
			}
			require.Equal(t, want, cves().judge(t, ev, image, shop).Verdicts)
		})
	}

	t.Run("an entry without its key in a record that the hub produced", func(t *testing.T) {
		ev := &playbooktest.Evidence{}
		ev.Set(playbooktest.VulnerablePackages, findingsOf(t, scanner, ptr.To[int32](100), vulnerabilities(`{}`)))
		require.Equal(t, []playbook.Verdict{ownResult(shop, failure, "vulnerabilities[0] in the record sha256:aa11-scanner of "+
			"example.vulnerable-packages.v1alpha1, from scanner, lacks a value for the key field vulnerabilityID",
			because(fleetv1alpha1.ReasonFindingsMalformed, nil))},
			cves().judge(t, ev, image, shop).Verdicts)
	})
}

func TestKeyValuesAreText(t *testing.T) {
	const id, fixed = "id", "fixed" // the fields of the key
	f := cves()
	f.pb.Spec.Findings.Key = []string{id, fixed}
	f.pb.Spec.Rules = entries([]string{"listed"})
	f.rules["listed"] = ruleOf(configv1alpha1.RuleOutcomeFail, "true", "'listed'")
	// Each entry is fixed: true beside its id.
	for _, tc := range []struct {
		name   string
		id     any    // as a record's data holds it
		wantID string // its JSON text
	}{
		{"a number, as JSON decodes it", float64(7), "7"},
		{"an integer, as the hub decodes it", int64(7), "7"},
		{"a fraction", 7.5, "7.5"},
		{"a large number, which JSON writes out", 1e20, "100000000000000000000"},
		{"a small number, with JSON's exponent", 1e-7, "1e-7"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			findings := findingsOf(t, scanner, ptr.To[int32](100), `{}`)
			findings.Data = map[string]any{"vulnerabilities": []any{map[string]any{id: tc.id, fixed: true}}}
			ev := &playbooktest.Evidence{}
			ev.Set(playbooktest.VulnerablePackages, findings)
			got := f.judge(t, ev, image, deploymentRef(clusterA, "shop")).Verdicts
			require.Len(t, got, 2)
			require.Equal(t, map[string]string{id: tc.wantID, fixed: isTrue}, got[1].Finding)
		})
	}
}

// A guard keyed by the finding can't run for a finding whose key has no record, so it holds that finding open.
func TestAGuardKeyedByTheFindingHoldsOpenWhatItCantCheck(t *testing.T) {
	shop := deploymentRef(clusterA, "shop")
	f := cves()
	f.pb.Spec.Rules = entries([]string{knownExploited, "package-removed"})
	f.rules[knownExploited] = ruleOf(configv1alpha1.RuleOutcomeWarn, "exploitation.exploited", "'known to be exploited'",
		configv1alpha1.RuleInput{Name: "exploitation", Type: playbooktest.KnownExploited, Key: ptr.To("finding.vulnerabilityID")})
	f.rules["package-removed"] = ruleOf(configv1alpha1.RuleOutcomePass, "true",
		"'the vulnerable package ' + finding.packageID + ' is removed in a later layer'")
	ev := &playbooktest.Evidence{}
	ev.Set(playbooktest.VulnerablePackages,
		findingsOf(t, scanner, ptr.To[int32](100), vulnerabilities(vulnerable(cve1, pkgA), vulnerable(cve2, pkgB))))
	exploitation := func(id string, exploited bool) playbook.Record {
		about := playbook.Ref{Group: playbooktest.Vulnerability.Group, Kind: playbooktest.Vulnerability.Kind, Name: id}
		return record(t, about, "advisories", fmt.Sprintf(`{"exploited": %t}`, exploited))
	}
	own := ownResult(shop, pass, "Checked: 100%, required: 90%. 2 findings.", listedProps("2", "100"))
	exploited := playbook.Verdict{
		Finding: findingKey(cve1, pkgA), Resource: shop, Outcome: warn, Rule: knownExploited, Message: "known to be exploited",
	}

	ev.Set(playbooktest.KnownExploited, exploitation(cve1, true))
	require.Equal(t, []playbook.Verdict{own, exploited, {
		Finding: findingKey(cve2, pkgB), Resource: shop, Outcome: warn, Rule: knownExploited,
		Message:    "held open: known-exploited couldn't run: no fresh record of example.known-exploited.v1alpha1",
		Properties: map[string]string{"missingEvidence": playbooktest.KnownExploited},
	}}, f.judge(t, ev, image, shop).Verdicts)

	ev.Set(playbooktest.KnownExploited, exploitation(cve1, true), exploitation(cve2, false))
	require.Equal(t, []playbook.Verdict{own, exploited, {
		Finding: findingKey(cve2, pkgB), Resource: shop, Outcome: pass, Rule: "package-removed",
		Message: "the vulnerable package pkg-b is removed in a later layer",
	}}, f.judge(t, ev, image, shop).Verdicts)
}

// A record that is missing says why, as Input.Missing tells it: the subject's own result of a findings source without
// a fresh record, and a rule held open by an input without one, end with it. Missing hears the type and what the record
// would be about: the subject for the findings source, a key's subject for a keyed input, and the resource for an input
// about it. Where it says nothing, the message stays as it is.
func TestMissingEvidenceSaysWhyItIsMissing(t *testing.T) {
	shop := deploymentRef(clusterA, "shop")
	vulnerability := func(id string) playbook.Ref {
		return playbook.Ref{Group: playbooktest.Vulnerability.Group, Kind: playbooktest.Vulnerability.Kind, Name: id}
	}
	type missing struct {
		evidenceType string
		about        playbook.Ref
	}
	const (
		scanFailed = "match of vulnerabilities waits for example.sbom.v1alpha1: " +
			"scan of scanner failed: NotFound: manifest unknown"
		notAnswered = "look-up of advisories hasn't answered yet"
		readFailed  = "read of configs failed: Unavailable: the cluster doesn't answer"
	)
	whys := map[missing]string{
		{playbooktest.VulnerablePackages, image}:           scanFailed,
		{playbooktest.KnownExploited, vulnerability(cve2)}: notAnswered,
		{playbooktest.WorkloadConfig, shop}:                readFailed,
	}
	judge := func(t *testing.T, f fixtures, ev *playbooktest.Evidence) []playbook.Verdict {
		t.Helper()
		in := f.input(ev, image, shop)
		in.Missing = func(evidenceType string, about playbook.Ref) string { return whys[missing{evidenceType, about}] }
		got, err := f.compile(t).Judge(t.Context(), in)
		require.NoError(t, err)
		return got.Verdicts
	}

	t.Run("a findings source without a record", func(t *testing.T) {
		require.Equal(t, ownResult(shop, failure, "no record of example.vulnerable-packages.v1alpha1 is about the subject: "+
			"the findings source is missing: "+scanFailed, because(fleetv1alpha1.ReasonFindingsMissing, nil)),
			judge(t, cves(), &playbooktest.Evidence{})[0])
	})
	t.Run("a findings source of stale records alone", func(t *testing.T) {
		f := cves()
		f.catalog.SetMaxAge(playbooktest.VulnerablePackages, time.Hour)
		findings := findingsOf(t, scanner, ptr.To[int32](100), vulnerabilities(vulnerable(cve1, pkgA)))
		findings.Time = now.Add(-2 * time.Hour)
		ev := &playbooktest.Evidence{}
		ev.Set(playbooktest.VulnerablePackages, findings)
		require.Equal(t, ownResult(shop, failure, "the findings source example.vulnerable-packages.v1alpha1 is stale: its "+
			"newest record is from 2026-11-28T08:00:00Z, past its maximum age of 1h0m0s: "+scanFailed,
			because(fleetv1alpha1.ReasonFindingsStale, nil)), judge(t, f, ev)[0])
	})
	t.Run("rules held open by a keyed input and by an input about the resource", func(t *testing.T) {
		f := cves()
		f.pb.Spec.Rules = entries([]string{knownExploited, "feature-on", "removed"})
		f.rules[knownExploited] = ruleOf(configv1alpha1.RuleOutcomeWarn, "kev.exploited", "'known to be exploited'",
			configv1alpha1.RuleInput{Name: "kev", Type: playbooktest.KnownExploited, Key: ptr.To("finding.vulnerabilityID")})
		f.rules["feature-on"] = ruleOf(configv1alpha1.RuleOutcomeWarn, "!config.featureDisabled", "'the feature is on'",
			configv1alpha1.RuleInput{Name: "config", Type: playbooktest.WorkloadConfig})
		f.rules["removed"] = ruleOf(configv1alpha1.RuleOutcomePass, "true", "'removed in a later layer'")
		ev := &playbooktest.Evidence{}
		ev.Set(playbooktest.VulnerablePackages, findingsOf(t, scanner, ptr.To[int32](100),
			vulnerabilities(vulnerable(cve1, pkgA), vulnerable(cve2, pkgB), vulnerable(cve3, pkgC))))
		ev.Set(playbooktest.KnownExploited, record(t, vulnerability(cve1), "advisories", `{"exploited": false}`))
		heldOpen := func(id, pkg, rule, lacked, why string) playbook.Verdict {
			return playbook.Verdict{Finding: findingKey(id, pkg), Resource: shop, Outcome: warn, Rule: rule,
				Message:    "held open: " + rule + " couldn't run: no fresh record of " + lacked + why,
				Properties: map[string]string{"missingEvidence": lacked}}
		}
		require.Equal(t, []playbook.Verdict{
			heldOpen(cve1, pkgA, "feature-on", playbooktest.WorkloadConfig, ": "+readFailed),
			heldOpen(cve2, pkgB, knownExploited, playbooktest.KnownExploited, ": "+notAnswered),
			heldOpen(cve3, pkgC, knownExploited, playbooktest.KnownExploited, ""),
		}, judge(t, f, ev)[1:])
	})
}

// A rule that reads only the subject's evidence holds for every resource, and each entry is a finding of its own to
// it: it runs once per entry, not once per resource.
func TestRulesOnTheSubjectsEvidenceRunOncePerEntry(t *testing.T) {
	f := cves()
	f.pb.Spec.Rules = entries([]string{"present", playbooktest.Affected})
	f.rules["present"] = noteOf([]configv1alpha1.RuleInput{presenceInput}, "true", property("seen", "'yes'"))
	ev := &playbooktest.Evidence{}
	ev.Set(playbooktest.Presence, record(t, image, "workloads", `{}`))
	one := vulnerabilities(vulnerable(cve1, pkgA))
	ev.Set(playbooktest.VulnerablePackages,
		findingsOf(t, "a", ptr.To[int32](100), one), findingsOf(t, "b", ptr.To[int32](100), one))
	got := f.judge(t, ev, image, deploymentRef(clusterA, "shop"), deploymentRef(clusterA, "shop-canary"))
	require.Len(t, got.Verdicts, 4)
	require.Equal(t, 2, ev.AboutCalls(playbooktest.Presence))
}

// An error of the evidence is no missing source, and a cancelled judgement no rule that failed: neither gives a verdict
// that could be stored.
func TestAJudgementOfFindingsThatCantFinishGivesNoVerdict(t *testing.T) {
	shop := deploymentRef(clusterA, "shop")
	f := cves()
	ev := &playbooktest.Evidence{}
	ev.Set(playbooktest.VulnerablePackages, findingsOf(t, scanner, ptr.To[int32](100), vulnerabilities(vulnerable(cve1, pkgA))))

	t.Run("cancelled while a finding is judged", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		got, err := f.compile(t).Judge(ctx, f.input(ev, image, shop))
		require.ErrorIs(t, err, context.Canceled)
		require.Empty(t, got.Verdicts)
	})
	t.Run("an error reading the findings source", func(t *testing.T) {
		errDown := errors.New("the hub's API server is down")
		ev.Fail(errDown)
		got, err := f.compile(t).Judge(t.Context(), f.input(ev, image, shop))
		require.ErrorIs(t, err, errDown)
		require.Empty(t, got.Verdicts)
	})
}

// With no resource there is nothing to report on, so the findings source isn't read, and no expiry asks for another
// judgement.
func TestNoResourceReadsNoFindings(t *testing.T) {
	f := cves()
	f.catalog.SetMaxAge(playbooktest.VulnerablePackages, time.Hour)
	ev := &playbooktest.Evidence{}
	ev.Set(playbooktest.VulnerablePackages, findingsOf(t, scanner, ptr.To[int32](100), vulnerabilities(vulnerable(cve1, pkgA))))
	got := f.judge(t, ev, image)
	require.Empty(t, got.Verdicts)
	require.True(t, got.NextExpiry.IsZero())
	require.Zero(t, ev.AboutCalls(playbooktest.VulnerablePackages))
}

// The warns that wait for a stale record say which type.
func TestAWarnFromStaleFindingsIsMarked(t *testing.T) {
	shop := deploymentRef(clusterA, "shop")
	one := vulnerabilities(vulnerable(cve1, pkgA))
	f := cves()
	f.catalog.SetMaxAge(playbooktest.VulnerablePackages, time.Hour)
	stale := findingsOf(t, "scanner-b", ptr.To[int32](100), vulnerabilities(vulnerable(cve2, pkgB)))
	stale.Time = now.Add(-2 * time.Hour)
	ev := &playbooktest.Evidence{}
	// The config mitigates shop, so that CVE-2, which only the stale record lists, would pass: it is held open.
	ev.Set(playbooktest.WorkloadConfig, record(t, shop, "config", `{"featureDisabled": true}`))
	ev.Set(playbooktest.VulnerablePackages, findingsOf(t, "scanner-a", ptr.To[int32](100), one), stale)
	waits := map[string]string{fleetv1alpha1.PropertyMissingEvidence: playbooktest.VulnerablePackages}
	heldCVE2 := 0
	for _, v := range f.judge(t, ev, image, shop).Verdicts {
		_, marked := v.Properties[fleetv1alpha1.PropertyMissingEvidence]
		require.Equal(t, v.Outcome == warn, marked, "the warns are marked: %+v", v)
		if v.Finding == nil {
			require.Equal(t, playbooktest.VulnerablePackages, v.Properties[fleetv1alpha1.PropertyMissingEvidence])
		} else if v.Finding["vulnerabilityID"] == cve2 {
			heldCVE2++
			require.Equal(t, warn, v.Outcome)
			require.Equal(t, waits, v.Properties)
		}
	}
	require.Equal(t, 1, heldCVE2, "CVE-2 is held open")
}
