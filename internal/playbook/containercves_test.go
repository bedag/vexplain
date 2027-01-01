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
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/runtime/schema"
	k8sjson "k8s.io/apimachinery/pkg/util/json"
	"k8s.io/utils/ptr"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	"github.com/bedag/vexplain/internal/catalog"
	"github.com/bedag/vexplain/internal/evidenceschema"
	"github.com/bedag/vexplain/internal/playbook"
	"github.com/bedag/vexplain/internal/playbook/playbooktest"
	"github.com/bedag/vexplain/sdk/evidence"
)

// The types that the sample playbook reads besides the SDK's, and one that a site's own collector could deliver.
const (
	triageType = "ch.bedag.vexplain.triage.v1alpha1"
	proxyType  = "example.reverse-proxy.answer.v1alpha1"
	proxied    = "shop.example"
)

// Texts that several tests of the package spell the same.
const (
	isTrue       = "true"
	exposureName = "exposure"
	answersName  = "answers"
	shopName     = "shop"
)

// containerCVEs is the sample playbook with the sample rules and the rules in front, which it lists before its two
// urgency rules, over a catalog with the schemas that the collectors ship.
func containerCVEs(t *testing.T, inFront ...*configv1alpha1.Rule) fixtures {
	t.Helper()
	const samples = "../../config/samples/config_v1beta1_"
	f := fixtures{rules: map[string]*configv1alpha1.Rule{}, catalog: playbooktest.NewCatalog()}
	for _, rule := range append(documents[configv1alpha1.Rule](t, samples+"rule.yaml"), inFront...) {
		f.rules[rule.Name] = rule
	}
	f.pb = documents[configv1alpha1.Playbook](t, samples+"playbook.yaml")[0]
	f.pb.Spec.Match = nil
	last := len(f.pb.Spec.Rules) - 2
	require.Equal(t, entries([]string{"urgency-not-exposed", "urgency"}), f.pb.Spec.Rules[last:])
	names := make([]string, len(inFront))
	for i, rule := range inFront {
		names[i] = rule.Name
	}
	f.pb.Spec.Rules = append(f.pb.Spec.Rules[:last:last], append(entries(names), f.pb.Spec.Rules[last:]...)...)
	for evidenceType, subjects := range map[string][]schema.GroupKind{
		evidence.TypeVulnerablePackages: {playbooktest.Image}, evidence.TypeExposure: evidence.WorkloadKinds,
	} {
		raw, ok := evidence.Schema(evidenceType)
		require.True(t, ok)
		f.catalog.SetType(evidenceType, playbook.Type{Subjects: subjects, Schema: catalog.Schema(raw),
			Withheld: evidenceschema.MarksOf(evidenceType).Withheld})
	}
	f.catalog.SetType(triageType, playbook.Type{Subjects: []schema.GroupKind{playbooktest.Image}})
	f.catalog.SetType(proxyType, playbook.Type{Subjects: []schema.GroupKind{playbooktest.Host}})
	return f
}

// A vulnerability's facts, as the vulnerabilities collector writes them.
type facts struct {
	exploited bool
	epss      string // in per mille; "": none
	cvss      string // the list of the vectors; "": none
}

// vectors is a list of CVSS scores, each a version and a vector.
func vectors(scores ...string) string {
	out := make([]string, len(scores))
	for i, score := range scores {
		version, vector, _ := strings.Cut(score, " ")
		out[i] = fmt.Sprintf(`{"version": %q, "vector": %q}`, version, vector)
	}
	return "[" + strings.Join(out, ", ") + "]"
}

var (
	automatable = vectors("3.1 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
	needsLogin  = vectors("3.1 CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H")
)

// imageWith is the evidence of the image with the vulnerability CVE-1 of those facts, which nobody decided, and the
// exposure of shop: "true", "false", or "" for no record.
func imageWith(t *testing.T, of facts, exposed string) *playbooktest.Evidence {
	t.Helper()
	entry := fmt.Sprintf(`"vulnerabilityID": %q, "packageID": %q, "packageName": "n", "packageType": "deb",
		"severity": "High", "fixState": "fixed", "knownExploited": %t`, cve1, pkgA, of.exploited)
	if of.epss != "" {
		entry += `, "epssPermille": ` + of.epss
	}
	if of.cvss != "" {
		entry += `, "cvss": ` + of.cvss
	}
	ev := &playbooktest.Evidence{}
	ev.Set(evidence.TypeVulnerablePackages, stored(t, findingsOf(t, "vulnerabilities", ptr.To[int32](100), "{}"),
		`{"vulnerabilities": [{`+entry+`}]}`))
	ev.Set(triageType, stored(t, record(t, image, "triage", "{}"), `{"cases": []}`))
	if exposed != "" {
		ev.Set(evidence.TypeExposure, exposureOf(t, deploymentRef(clusterA, "shop"), exposed))
	}
	return ev
}

// exposureOf is the exposure record of workload, with one entry point where something outside reaches it.
func exposureOf(t *testing.T, workload playbook.Ref, exposed string) playbook.Record {
	t.Helper()
	entryPoints := ""
	if exposed == isTrue {
		entryPoints = `{"addresses": ["` + proxied + `"], "port": 443, "protocol": "TCP",
			"objectRef": {"apiGroup": "networking.k8s.io", "kind": "Ingress", "namespace": "team-a", "name": "shop"}}`
	}
	return stored(t, record(t, workload, "network-reach", "{}"), `{"external": {"exposed": `+exposed+`, "entryPoints": [`+
		entryPoints+`], "unchecked": []}, "internalReach": "Cluster", "indirect": false}`)
}

// stored returns r with data as the hub decodes it: an integer as int64, where encoding/json gives a float64.
func stored(t *testing.T, r playbook.Record, data string) playbook.Record {
	t.Helper()
	require.NoError(t, k8sjson.Unmarshal([]byte(data), &r.Data))
	return r
}

// stepOf is the step that f gives CVE-1 on workload.
func stepOf(t *testing.T, f fixtures, ev *playbooktest.Evidence, workload playbook.Ref) string {
	t.Helper()
	got := f.judge(t, ev, image, workload).Verdicts
	require.Len(t, got, 2)
	require.NotEqual(t, failure, got[1].Outcome, got[1].Message)
	return got[1].Properties["urgency"]
}

// SSVC's table for whoever applies patches, with an EPSS of 10 % or more in place of a public exploit, and a high
// impact. An exposure that nobody knows counts as reached.
func TestTheSamplePlaybookFollowsSSVC(t *testing.T) {
	f := containerCVEs(t)
	shop := deploymentRef(clusterA, "shop")
	for _, tc := range []struct {
		name                string
		of                  facts
		reached, notReached string
	}{
		{"exploited, automatable", facts{true, "", automatable}, immediate, outOfCycle},
		{"exploited and likely, automatable", facts{true, "900", automatable}, immediate, outOfCycle},
		{"exploited, not automatable", facts{true, "", needsLogin}, outOfCycle, outOfCycle},
		{"exploited and likely, not automatable", facts{true, "900", needsLogin}, outOfCycle, outOfCycle},
		{"likely, automatable", facts{false, "100", automatable}, outOfCycle, scheduled},
		{"likely, not automatable", facts{false, "100", needsLogin}, scheduled, scheduled},
		{"less likely, automatable", facts{false, "99", automatable}, scheduled, scheduled},
		{"no EPSS, automatable", facts{false, "", automatable}, scheduled, scheduled},
		{"nothing known but that it is there", facts{false, "", ""}, scheduled, scheduled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.reached, stepOf(t, f, imageWith(t, tc.of, "true"), shop), "reached")
			require.Equal(t, tc.reached, stepOf(t, f, imageWith(t, tc.of, ""), shop), "not known")
			require.Equal(t, tc.notReached, stepOf(t, f, imageWith(t, tc.of, "false"), shop), "not reached")
		})
	}
}

// needsAccount4 is a CVSS 4.0 vector that meets the four conditions but for one, without a word on automation.
const needsAccount4 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"

// Whether an attack can be automated comes from the vectors of CVSS 3 and 4, and what isn't known counts as yes.
func TestTheSamplePlaybookReadsWhatCanBeAutomated(t *testing.T) {
	f := containerCVEs(t)
	for _, tc := range []struct{ name, cvss, want string }{
		{"no vector", "", immediate},
		{"an empty list", "[]", immediate},
		{"CVSS 2 alone, which doesn't ask for a user", vectors("2.0 AV:L/AC:L/Au:N/C:C/I:C/A:C"), immediate},
		{"CVSS 2 beside a CVSS 3.1 that needs an account", vectors("2.0 AV:N/AC:L/Au:N/C:C/I:C/A:C",
			"3.1 CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"), outOfCycle},
		{"CVSS 4.0", vectors("4.0 CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"), immediate},
		{"two sources that disagree on the user", vectors("3.1 CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H",
			"3.1 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), immediate},
		// CVSS 4.0 can say so itself. Its yes counts whatever the conditions, and its no lowers nothing.
		{"needs an account, and can be automated all the same", vectors("4.0 " + needsAccount4 + "/AU:Y"), immediate},
		{"needs an account, and can't be automated", vectors("4.0 " + needsAccount4 + "/AU:N"), outOfCycle},
		{"needs an account, and nobody says", vectors("4.0 " + needsAccount4 + "/S:X/AU:X/R:X/V:X/RE:X/U:X"), outOfCycle},
		{"the four conditions, and a source that says no", vectors("4.0 CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/AU:N"),
			immediate},
		{"CVSS 2's Au:N, which is another metric", vectors("2.0 AV:L/AC:L/Au:N/C:C/I:C/A:C", "3.1 CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
			outOfCycle},
		{"needs an account, and says nothing on automation", vectors("4.0 " + needsAccount4), outOfCycle},
		{"a local attack", vectors("3.1 CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), outOfCycle},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, stepOf(t, f, imageWith(t, facts{true, "", tc.cvss}, "true"), deploymentRef(clusterA, "shop")))
		})
	}
}

// A site's own rule in front of the two lowers what the site knows better, and only that.
func TestASitesOwnRuleInFrontLowersTheUrgency(t *testing.T) {
	exploited := facts{true, "", automatable}
	shop := deploymentRef(clusterA, "shop")
	exposureInput := configv1alpha1.RuleInput{Name: exposureName, Type: evidence.TypeExposure}

	t.Run("what its reverse proxy doesn't publish", func(t *testing.T) {
		rule := rates("finding.knownExploited ? 'OutOfCycle' : 'Scheduled'",
			"size(exposure.external.unchecked) == 0 && answers.all(a, !a.internet)", exposureInput,
			configv1alpha1.RuleInput{Name: answersName, Type: proxyType,
				Keys: ptr.To("exposure.external.entryPoints.map(e, e.addresses).flatten()")})
		rule.Name = "urgency-not-published"
		f := containerCVEs(t, rule)
		ev := imageWith(t, exploited, "true")
		require.Equal(t, immediate, stepOf(t, f, ev, shop), "no answer yet")
		host := playbook.Ref{Group: playbooktest.Host.Group, Kind: playbooktest.Host.Kind, Name: proxied}
		for answer, want := range map[string]string{"false": outOfCycle, "true": immediate} {
			ev.Set(proxyType, record(t, host, "proxy", `{"internet": `+answer+`}`))
			require.Equal(t, want, stepOf(t, f, ev, shop), "published: %s", answer)
		}
	})

	t.Run("one vulnerability on one workload", func(t *testing.T) {
		rule := rates("'OutOfCycle'", `finding.vulnerabilityID == '`+cve1+`' && variables.workload.cluster == 'cluster-a' &&
			variables.workload.namespace == 'team-a' && variables.workload.kind == 'Deployment' &&
			variables.workload.name == 'shop'`, exposureInput)
		rule.Name = "urgency-shop-cve-1"
		rule.Spec.Variables = []configv1alpha1.RuleVariable{{Name: "workload", Expression: "meta.exposure.subject"}}
		f := containerCVEs(t, rule)
		ev := imageWith(t, exploited, "true")
		elsewhere := []playbook.Ref{deploymentRef(clusterB, "shop"), deploymentRef(clusterA, "blog"),
			{Cluster: clusterA, Group: "apps", Kind: "StatefulSet", Namespace: teamA, Name: shopName}}
		records := make([]playbook.Record, 0, 1+len(elsewhere))
		records = append(records, exposureOf(t, shop, "true"))
		for _, workload := range elsewhere {
			records = append(records, exposureOf(t, workload, "true"))
		}
		ev.Set(evidence.TypeExposure, records...)
		got := f.judge(t, ev, image, shop).Verdicts[1]
		require.Equal(t, by(outOfCycle, rule.Name), urgencyOf(got))
		for _, workload := range elsewhere {
			require.Equal(t, immediate, stepOf(t, f, ev, workload), "%v", workload)
		}
		require.Equal(t, immediate, stepOf(t, f, imageWith(t, exploited, ""), shop), "its exposure isn't known")
	})
}

// While a cluster's exposure collector is away, what can wait however it is reached stays as it was, so that the hub
// doesn't write it again. What its exposure decides counts as reached, and says that this is only assumed.
func TestAnOutageOfTheExposuresChangesOnlyWhatNeedsAction(t *testing.T) {
	f := containerCVEs(t)
	shop := deploymentRef(clusterA, "shop")
	during := func(of facts) (before, after playbook.Verdict) {
		ev := imageWith(t, of, "false")
		before = f.judge(t, ev, image, shop).Verdicts[1]
		f.catalog.SetFresh("network-reach", clusterA, false)
		defer f.catalog.SetFresh("network-reach", clusterA, true)
		return before, f.judge(t, ev, image, shop).Verdicts[1]
	}
	before, after := during(facts{false, "3", automatable})
	require.Equal(t, only(scheduled), urgencyOf(before))
	require.Equal(t, before, after)

	before, after = during(facts{false, "100", automatable})
	require.Equal(t, only(scheduled), urgencyOf(before))
	require.Equal(t, assumed(outOfCycle, "urgency", evidence.TypeExposure), urgencyOf(after), "a likely one could be reached")

	before, after = during(facts{true, "", automatable})
	require.Equal(t, by(outOfCycle, "urgency-not-exposed"), urgencyOf(before))
	require.Equal(t, assumed(immediate, "urgency", evidence.TypeExposure), urgencyOf(after))
}

// Two Deployments that one image runs are rated each by its own exposure record.
func TestEachResourceIsRatedByItsOwnEvidence(t *testing.T) {
	f := containerCVEs(t)
	shop, blog := deploymentRef(clusterA, "shop"), deploymentRef(clusterA, "blog")
	ev := imageWith(t, facts{true, "", automatable}, "")
	ev.Set(evidence.TypeExposure, exposureOf(t, blog, "false"))
	got := map[playbook.Ref]map[string]string{}
	for _, v := range f.judge(t, ev, image, shop, blog).Verdicts {
		if _, ok := v.Properties["urgency"]; ok {
			got[v.Resource] = urgencyOf(v)
		}
	}
	require.Equal(t, map[playbook.Ref]map[string]string{
		shop: assumed(immediate, "urgency", evidence.TypeExposure),
		blog: by(outOfCycle, "urgency-not-exposed"),
	}, got)
}

// A CronJob that runs the image is reported on, and rated by its own exposure as any workload is.
func TestTheSampleReportsOnACronJob(t *testing.T) {
	f := containerCVEs(t)
	nightly := playbook.Ref{Cluster: clusterA, Group: playbooktest.CronJob.Group, Kind: playbooktest.CronJob.Kind,
		Namespace: teamA, Name: "nightly"}
	covered, _ := f.compile(t).ResourcesOf(image, []playbook.Record{{Resources: []playbook.Ref{nightly}}},
		playbooktest.Places{})
	require.Equal(t, []playbook.Ref{nightly}, covered)

	ev := imageWith(t, facts{true, "", automatable}, "")
	ev.Set(evidence.TypeExposure, exposureOf(t, nightly, "false"))
	got := f.judge(t, ev, image, covered...).Verdicts[1]
	require.Equal(t, warn, got.Outcome, got.Message)
	require.Equal(t, by(outOfCycle, "urgency-not-exposed"), urgencyOf(got))
}

// Every rule of the sample says what it is for, since find_cases hands that to whoever reads which rule spoke.
func TestEverySampleRuleSaysWhatItIsFor(t *testing.T) {
	for name, rule := range containerCVEs(t).rules {
		require.NotEmpty(t, ptr.Deref(rule.Spec.Description, ""), name)
	}
}

// The note on a vulnerability's facts names the package as people do, where the finding's key has its ID in the SBOM.
func TestTheSampleFactsNameThePackage(t *testing.T) {
	f := containerCVEs(t)
	for version, want := range map[string]string{"": "openssl", `, "packageVersion": "3.0.11-1"`: "openssl 3.0.11-1"} {
		ev := imageWith(t, facts{}, "")
		ev.Set(evidence.TypeVulnerablePackages, stored(t, findingsOf(t, "vulnerabilities", ptr.To[int32](100), "{}"),
			`{"vulnerabilities": [{"vulnerabilityID": "CVE-1", "packageID": "pkg-a", "packageName": "openssl",
				"packageType": "deb", "severity": "High", "fixState": "fixed", "knownExploited": false`+version+`}]}`))
		require.Equal(t, want, f.judge(t, ev, image, deploymentRef(clusterA, shopName)).Verdicts[1].Properties["package"])
	}
}

// The note on a vulnerability's facts says since when it is known to be exploited, and nothing where nobody says so.
func TestTheSampleFactsSaySinceWhenAVulnerabilityIsExploited(t *testing.T) {
	const key = "known-exploited-since"
	const day = `, "knownExploitedSince": "2026-10-27"`
	f := containerCVEs(t)
	shop := deploymentRef(clusterA, "shop")
	with := func(since string) *playbooktest.Evidence {
		ev := imageWith(t, facts{true, "", automatable}, isTrue)
		ev.Set(evidence.TypeVulnerablePackages, stored(t, findingsOf(t, "vulnerabilities", ptr.To[int32](100), "{}"),
			`{"vulnerabilities": [{"vulnerabilityID": "CVE-1", "packageID": "pkg-a", "packageName": "n",
				"packageType": "deb", "severity": "High", "fixState": "fixed", "knownExploited": true`+since+`}]}`))
		return ev
	}
	got := f.judge(t, with(day), image, shop).Verdicts[1]
	require.Equal(t, "2026-10-27", got.Properties[key])
	got = f.judge(t, with(""), image, shop).Verdicts[1]
	require.NotContains(t, got.Properties, key)
	require.Equal(t, isTrue, got.Properties["known-exploited"])

	// The schema of a collector from before the field doesn't name it: the playbook stays Ready, and the result has
	// no day, also where the record holds one.
	raw, ok := evidence.Schema(evidence.TypeVulnerablePackages)
	require.True(t, ok)
	old := strings.ReplaceAll(string(raw), "knownExploitedSince", "somethingElse")
	f.catalog.SetType(evidence.TypeVulnerablePackages, playbook.Type{Subjects: []schema.GroupKind{playbooktest.Image},
		Schema: catalog.Schema([]byte(old))})
	ready := f.compile(t).Readiness()
	require.True(t, ready.Ready, ready.Message)
	for _, since := range []string{"", day} {
		got = f.judge(t, with(since), image, shop).Verdicts[1]
		require.NotContains(t, got.Properties, key)
		require.Equal(t, isTrue, got.Properties["known-exploited"])
	}
}
