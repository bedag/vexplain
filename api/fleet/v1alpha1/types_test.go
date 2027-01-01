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

package v1alpha1_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/utils/ptr"

	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	v1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	v1beta1 "github.com/bedag/vexplain/api/fleet/v1beta1"
	"github.com/bedag/vexplain/internal/apitest"
)

// The field and the value of the findings that the tests of Result use.
const (
	vulnerabilityID = "vulnerabilityID"
	cve1            = "CVE-1"
	cves            = "cves"
)

func TestResultKeepsItsShape(t *testing.T) {
	apitest.RequireRoundTrip(t, `
apiVersion: fleet.vexplain.bedag.ch/v1beta1
kind: Result
metadata:
  name: r1
playbook: container-cves
subject: {group: vexplain.bedag.ch, kind: Image, name: "sha256:aa11"}
finding:
  vulnerabilityID: CVE-2026-1111
  packageID: pkg:deb/debian/openssl@3.0.13
resource: {cluster: cluster-a, group: apps, kind: Deployment, namespace: team-a, name: shop}
outcome: pass
rule: mitigated-by-config
message: the vulnerable feature is turned off in this workload's configuration
properties:
  vulnerabilityID: CVE-2026-1111
  vex.status: not_affected
  urgency: high
time: "2026-11-27T10:00:00Z"
`, &v1beta1.Result{})
}

func TestEvidenceKeepsItsCluster(t *testing.T) {
	apitest.RequireRoundTrip(t, `
apiVersion: fleet.vexplain.bedag.ch/v1beta1
kind: HubEvidence
metadata:
  name: 3f9c
cluster: cluster-a
type: ch.bedag.vexplain.presence.v1
source: workloads
time: "2026-11-27T10:00:00Z"
subject: {cluster: cluster-a, group: apps, kind: Deployment, namespace: team-a, name: shop}
data: {}
`, &v1beta1.HubEvidence{})
}

func TestALedgerEntryKeepsItsShape(t *testing.T) {
	apitest.RequireRoundTrip(t, `
apiVersion: fleet.vexplain.bedag.ch/v1alpha1
kind: LedgerEntry
metadata:
  name: container-cves-0123456789abcdef0123456789abcdef01234567-001-0001
assessment: container-cves-0123456789abcdef0123456789abcdef01234567
attempt: 1
id: ev-1
entryKind: Evidence
tool: query_evidence
arguments: '{"type":"ch.bedag.vexplain.presence.v1"}'
callResult: Succeeded
durationMilliseconds: 12
record:
  type: ch.bedag.vexplain.presence.v1
  source: workloads
  cluster: cluster-a
  subject: {cluster: cluster-a, group: apps, kind: Deployment, namespace: team-a, name: shop}
  resources:
  - {cluster: cluster-a, group: apps, kind: Deployment, namespace: team-a, name: shop}
  time: "2026-11-27T10:00:00Z"
  coveragePercent: 100
  staleSince: "2026-11-28T10:00:00Z"
output: H4sIAAAAAAAAA6uuBQBDv6ajAgAAAA==
outputContentEncoding: gzip
time: "2026-11-28T12:00:00Z"
`, &v1alpha1.LedgerEntry{})
}

func TestAddToSchemeRegistersEveryKind(t *testing.T) {
	apitest.RequireKinds(t, v1beta1.SchemeGroupVersion, v1beta1.AddToScheme, map[string]runtime.Object{
		"HubEvidence":     &v1beta1.HubEvidence{},
		"HubEvidenceList": &v1beta1.HubEvidenceList{},
		"Result":          &v1beta1.Result{},
		"ResultList":      &v1beta1.ResultList{},
		"EvidenceRow":     &v1beta1.EvidenceRow{},
		"EvidenceRowList": &v1beta1.EvidenceRowList{},
	})
	apitest.RequireKinds(t, v1alpha1.SchemeGroupVersion, v1alpha1.AddToScheme, map[string]runtime.Object{
		"LedgerEntry":            &v1alpha1.LedgerEntry{},
		"LedgerEntryList":        &v1alpha1.LedgerEntryList{},
		"CollectorHeartbeat":     &v1alpha1.CollectorHeartbeat{},
		"CollectorHeartbeatList": &v1alpha1.CollectorHeartbeatList{},
	})
}

var (
	// image is an image by its digest, which no cluster holds alone.
	image = v1beta1.ObjectRef{Group: ptr.To("vexplain.bedag.ch"), Kind: "Image", Name: "sha256:aa11"}
	// shop is the Deployment shop in team-a of cluster-a.
	shop = v1beta1.ObjectRef{
		Cluster: ptr.To("cluster-a"), Group: ptr.To("apps"), Kind: "Deployment", Namespace: ptr.To("team-a"), Name: "shop",
	}
)

// A Result's name and labels derive from its fields. The names are those that the engine gave before ResultName
// moved here, so that the results that the hub holds keep theirs.
func TestAResultsNameAndLabelsDeriveFromItsFields(t *testing.T) {
	admin := v1beta1.ObjectRef{
		Cluster: ptr.To("cluster-a"), Group: ptr.To("rbac.authorization.k8s.io"), Kind: "Role", Namespace: ptr.To("team-a"),
		Name: "admin",
	}
	finding := map[string]string{vulnerabilityID: cve1, "packageID": "pkg-a"}

	require.Equal(t, "role-review-803b912b6a3f03da0daf783fd35cf6c4ea1c2419", v1beta1.ResultName("role-review", admin, nil, admin))
	require.Equal(t, "role-review-803b912b6a3f03da0daf783fd35cf6c4ea1c2419",
		v1beta1.ResultName("role-review", admin, map[string]string{}, admin), "an empty finding is left out as an absent one")
	require.Equal(t, "cves-a77f3c8d7a99f7803e689fab1116909715efd48e", v1beta1.ResultName("cves", image, finding, shop))

	r := v1beta1.Result{Playbook: cves, Subject: image, Finding: finding, Resource: shop}
	require.Equal(t, map[string]string{
		v1beta1.LabelPlaybook:                        "cves",
		v1beta1.LabelSubject:                         "5284d4bcb9029d3664c1c7977a51496609b8725a",
		v1beta1.LabelResource:                        "00cbd79fcd9f0b70a5d3c88fe7726eb6dbe0af10",
		v1beta1.LabelCluster:                         "cluster-a",
		v1beta1.LabelNamespace:                       "team-a",
		v1beta1.FindingLabelPrefix + vulnerabilityID: cve1,
		v1beta1.FindingLabelPrefix + "packageID":     "pkg-a",
	}, r.DerivedLabels())
	require.NotContains(t, r.DerivedLabels(), v1beta1.LabelFinding)
	for _, none := range []map[string]string{nil, {}} {
		r.Finding = none
		labels := r.DerivedLabels()
		require.Equal(t, v1beta1.FindingNone, labels[v1beta1.LabelFinding], "a result without a finding")
		for key := range labels {
			require.False(t, strings.HasPrefix(key, v1beta1.FindingLabelPrefix), key)
		}
	}
	r.Resource.Cluster = nil
	require.NotContains(t, r.DerivedLabels(), v1beta1.LabelCluster, "a resource in no cluster, which the server refuses")
	for name, namespace := range map[string]*string{"a cluster-scoped resource": nil, "an empty namespace": ptr.To(""),
		"a namespace that is no label value": ptr.To("team a")} {
		r.Resource.Namespace = namespace
		require.NotContains(t, r.DerivedLabels(), v1beta1.LabelNamespace, name)
	}
}

func TestALabelValueThatDoesntFitIsDigested(t *testing.T) {
	const libbrotli = "pkg:deb/debian/libbrotli1@1.0.9"
	require.Equal(t, "CVE-2026-0001", v1beta1.LabelValue("CVE-2026-0001"))
	digested := v1beta1.LabelValue(libbrotli)
	require.Regexp(t, `^[0-9a-f]{40}$`, digested)
	require.Equal(t, digested, v1beta1.LabelValue(libbrotli))
	require.Empty(t, v1beta1.LabelValue(""))
	require.Regexp(t, `^[0-9a-f]{40}$`, v1beta1.LabelValue(strings.Repeat("a", 64)), "too long")
}

func TestAFindingsLabels(t *testing.T) {
	labels := v1beta1.FindingLabels(map[string]string{
		"packageID": "pkg:deb/debian/openssl@3.0.13", vulnerabilityID: cve1, "_internal": "x", "id_": "y",
	})
	require.Equal(t, map[string]string{
		v1beta1.FindingLabelPrefix + "packageID":     "dca7af15e8fd83e59619b890880620456674ba36",
		v1beta1.FindingLabelPrefix + vulnerabilityID: cve1,
	}, labels, "a value that is no label value is digested, and a field that makes no label key gets none")
}

func TestEvidenceNameIsAStableDigestOfItsIdentity(t *testing.T) {
	const presence = "ch.bedag.vexplain.presence.v1"
	require.Equal(t, "workloads-949776ef07a81b6f37e152f792c65c1d8af935f0", v1beta1.EvidenceName(presence, image, "workloads", ptr.To("local")))
	require.Equal(t, "workloads-a638634f0568eb8a6a5c4deabaf84048f64cf3ab", v1beta1.EvidenceName(presence, image, "workloads", ptr.To("cluster-b")))
	long := strings.Repeat("a", 63)
	require.Empty(t, validation.IsDNS1123Subdomain(v1beta1.EvidenceName(presence, image, long, ptr.To("local"))))
	require.Empty(t, validation.IsDNS1123Subdomain(v1beta1.EvidenceName(presence, image, long, nil)))
}

func TestTheHubsLabelsNameSourceClusterSubjectAndType(t *testing.T) {
	e := v1beta1.HubEvidence{
		Cluster: ptr.To("local"),
		Type:    "ch.bedag.vexplain.presence.v1",
		Source:  "workloads",
		Subject: image,
	}
	e.Identify()
	require.Equal(t, map[string]string{
		"fleet.vexplain.bedag.ch/source":  "workloads",
		"fleet.vexplain.bedag.ch/cluster": "local",
		"fleet.vexplain.bedag.ch/subject": "5284d4bcb9029d3664c1c7977a51496609b8725a",
		"fleet.vexplain.bedag.ch/type":    "1d74daba97981d44efbd9cd09784d37876a36d14",
	}, e.Labels)
	e.Cluster = nil
	require.NotContains(t, e.DerivedLabels(), v1beta1.LabelCluster)
}

// An entry's name follows its Assessment, its attempt and its number, and its labels its case, so that one query
// lists a run, and a watch of the submission label sees how each run ended.
func TestALedgerEntrysNameIsItsAssessmentAttemptAndNumber(t *testing.T) {
	const digest = "0123456789abcdef0123456789abcdef01234567"
	e := v1alpha1.LedgerEntry{
		Assessment: "container-cves-" + digest, Attempt: 2, ID: "ev-3", EntryKind: v1alpha1.LedgerEntryToolResult,
	}
	require.Equal(t, "container-cves-"+digest+"-002-0003", v1alpha1.LedgerEntryName(e.Assessment, 2, 3))
	e.Identify()
	require.Equal(t, "container-cves-"+digest+"-002-0003", e.Name)
	require.Equal(t, map[string]string{
		"fleet.vexplain.bedag.ch/assessment": digest,
		"fleet.vexplain.bedag.ch/attempt":    "2",
	}, e.Labels)

	e.EntryKind = v1alpha1.LedgerEntrySubmission
	e.Identify()
	require.Equal(t, "true", e.Labels["fleet.vexplain.bedag.ch/submission"])
}

// Names sort as strings in the order of the run, so that kubectl lists a run in order.
func TestLedgerEntryNamesSortInTheOrderOfTheRun(t *testing.T) {
	const assessment = "container-cves-0123456789abcdef0123456789abcdef01234567"
	entries, attempts := make([]string, 0, 12), make([]string, 0, 3)
	for n := range int32(12) {
		entries = append(entries, v1alpha1.LedgerEntryName(assessment, 1, n+1))
	}
	for _, attempt := range []int32{2, 3, 10} {
		attempts = append(attempts, v1alpha1.LedgerEntryName(assessment, attempt, 1))
	}
	require.True(t, slices.IsSorted(entries))
	require.True(t, slices.IsSorted(attempts))
}

// Only the two urgent steps put a result on the list of what needs action, and only a pass or a skip keeps it off.
func TestAResultThatNeedsActionIsLabelledWithItsUrgency(t *testing.T) {
	labelled := map[v1beta1.Outcome]bool{
		v1beta1.OutcomeFail: true, v1beta1.OutcomeWarn: true, v1beta1.OutcomeError: true,
		v1beta1.OutcomePass: false, v1beta1.OutcomeSkip: false,
	}
	for outcome, open := range labelled {
		for urgency, urgent := range map[string]bool{
			string(configv1beta1.RuleUrgencyImmediate): true, string(configv1beta1.RuleUrgencyOutOfCycle): true,
			string(configv1beta1.RuleUrgencyScheduled): false, string(configv1beta1.RuleUrgencyDefer): false,
			"": false, "high": false,
		} {
			r := v1beta1.Result{Playbook: cves, Subject: image, Resource: shop, Outcome: outcome,
				Properties: map[string]string{v1beta1.PropertyUrgency: urgency}}
			got, ok := r.DerivedLabels()[v1beta1.LabelNeedsAction]
			require.Equal(t, open && urgent, ok, "%s, %q", outcome, urgency)
			if ok {
				require.Equal(t, urgency, got)
			}
		}
	}
}
