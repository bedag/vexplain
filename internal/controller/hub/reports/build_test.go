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

package reports

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/utils/ptr"

	clusterv1alpha1 "github.com/bedag/vexplain/api/cluster/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
)

const (
	cves, roleReview = "cves", "role-review" // playbooks
	clusterA         = "cluster-a"
	cve1, cve2       = "CVE-2026-1111", "CVE-2026-2222"
	openssl          = "pkg:deb/debian/openssl@3.0.13"
	pass, fail       = fleetv1alpha1.OutcomePass, fleetv1alpha1.OutcomeFail
	warn, skip       = fleetv1alpha1.OutcomeWarn, fleetv1alpha1.OutcomeSkip
)

// The steps of a result's urgency, the most urgent first.
const immediate, outOfCycle, scheduled, deferred = "Immediate", "OutOfCycle", "Scheduled", "Defer"

var (
	image      = fleetv1alpha1.ObjectRef{Group: ptr.To("vexplain.bedag.ch"), Kind: "Image", Name: "sha256:aa11"}
	otherImage = fleetv1alpha1.ObjectRef{Group: ptr.To("vexplain.bedag.ch"), Kind: "Image", Name: "sha256:bb22"}
	shop       = fleetv1alpha1.ObjectRef{
		Cluster: ptr.To(clusterA), Group: ptr.To("apps"), Kind: "Deployment", Namespace: ptr.To("team-a"), Name: "shop",
	}
	admin = fleetv1alpha1.ObjectRef{
		Cluster: ptr.To(clusterA), Group: ptr.To("rbac.authorization.k8s.io"), Kind: "ClusterRole", Name: "admin",
	}
	made = time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC) // when the fixtures were made
)

func TestNameIsStableAndKeepsGroupsApart(t *testing.T) {
	long, cut := strings.Repeat("a", 253), strings.Repeat("a", 230)
	for in, want := range map[[3]string]string{
		{*shop.Group, shop.Kind, shop.Name}:                    "deployment-shop-821af51496",
		{"", "Pod", "web"}:                                     "pod-web-ec7c292640",
		{"example.com", shop.Kind, shop.Name}:                  "deployment-shop-bc21bf4482",
		{*admin.Group, admin.Kind, "system:aggregate-to-view"}: "clusterrole-system-aggregate-to-view-6cdb689083",
		{"rbac.authorization.k8s.io", "Role", "viewer"}:        "role-viewer-89c90ab50b",
		{*admin.Group, admin.Kind, admin.Name}:                 "clusterrole-admin-c67de78663",
		// The readable part is cut to 242 characters, and trimmed of a dash that the cut ends on.
		{*shop.Group, shop.Kind, long}:       "deployment-" + strings.Repeat("a", 231) + "-0fd64fe453",
		{*shop.Group, shop.Kind, cut + ".b"}: "deployment-" + cut + "-f67c42ebfd",
	} {
		got := Name(in[0], in[1], in[2])
		require.Equal(t, want, got, in)
		require.Empty(t, validation.IsDNS1123Subdomain(got), got)
		require.Equal(t, got, Name(in[0], in[1], in[2]))
	}
	require.Len(t, Name("apps", "Deployment", long), 253)
}

func TestSubjectIsKindGroupNamespaceAndName(t *testing.T) {
	for want, r := range map[string]fleetv1alpha1.ObjectRef{
		"Image.vexplain.bedag.ch/sha256:aa11": image,
		"Role.rbac.authorization.k8s.io/team-a/viewer": {
			Cluster: ptr.To(clusterA), Group: ptr.To("rbac.authorization.k8s.io"), Kind: "Role", Namespace: ptr.To("team-a"),
			Name: "viewer",
		},
		"Pod/team-a/web": {Kind: "Pod", Namespace: ptr.To("team-a"), Name: "web"},
	} {
		require.Equal(t, want, Subject(r))
	}
}

func TestARowIsItsResult(t *testing.T) {
	require.Equal(t, []clusterv1alpha1.ReportResult{{
		Source: "vexplain", Policy: cves, Rule: ptr.To("mitigated-by-config"), Result: clusterv1alpha1.ResultPass,
		Message: ptr.To("the vulnerable feature is turned off"),
		Properties: map[string]string{
			"subject": "Image.vexplain.bedag.ch/sha256:aa11", "vulnerabilityID": cve1, "packageID": openssl,
			"vex.status": "not_affected", "urgency": "high",
		},
		Timestamp: &metav1.Timestamp{Seconds: 1795867200},
	}}, Build(shop, "apps/v1", []fleetv1alpha1.Result{mitigated()}).Results)

	bare := Build(shop, "apps/v1", []fleetv1alpha1.Result{result(cves, image, "", pass)}).Results
	require.Len(t, bare, 1)
	require.Nil(t, bare[0].Rule)
	require.Nil(t, bare[0].Message)

	for outcome, word := range map[fleetv1alpha1.Outcome]clusterv1alpha1.Result{
		fleetv1alpha1.OutcomePass:  clusterv1alpha1.ResultPass,
		fleetv1alpha1.OutcomeFail:  clusterv1alpha1.ResultFail,
		fleetv1alpha1.OutcomeWarn:  clusterv1alpha1.ResultWarn,
		fleetv1alpha1.OutcomeError: clusterv1alpha1.ResultError,
		fleetv1alpha1.OutcomeSkip:  clusterv1alpha1.ResultSkip,
	} {
		rows := Build(shop, "apps/v1", []fleetv1alpha1.Result{result(cves, image, cve1, outcome)}).Results
		require.Len(t, rows, 1)
		require.Equal(t, word, rows[0].Result)
	}
}

// A rule's property of the same key as a field of the finding, or as subject, must not make the row lie about which
// finding or subject it is, nor a field of the finding named subject: the row is the one that the result gives without
// them, packageID the finding's, subject the subject's, and urgency as it was.
func TestARulesPropertyGivesWayToTheFindingAndTheSubject(t *testing.T) {
	ruled, found := mitigated(), mitigated()
	ruled.Properties["packageID"], ruled.Properties["subject"] = "x", "y"
	found.Finding["subject"] = "z"
	own := maps.Clone(ruled.Properties)
	want := Build(shop, "apps/v1", []fleetv1alpha1.Result{mitigated()}).Results
	require.Equal(t, want, Build(shop, "apps/v1", []fleetv1alpha1.Result{ruled}).Results)
	require.Equal(t, want, Build(shop, "apps/v1", []fleetv1alpha1.Result{found}).Results)
	require.Equal(t, own, ruled.Properties, "the result's own properties are left as they were")
}

func TestRowsAreSortedAndTheSummaryCountsThem(t *testing.T) {
	ordered := []fleetv1alpha1.Result{
		result(cves, image, "", pass),
		result(cves, image, cve1, fail),
		result(cves, image, cve2, warn),
		result(cves, otherImage, "", pass),
		result(cves, otherImage, cve1, fleetv1alpha1.OutcomeError),
		result(roleReview, image, "", pass),
		result(roleReview, otherImage, "", warn),
	}
	ordered[3].Finding = map[string]string{} // an empty finding is none, as the server drops it
	reversed := slices.Clone(ordered)
	slices.Reverse(reversed)
	c := Build(shop, "apps/v1", reversed)
	require.Equal(t, []string{
		"cves Image.vexplain.bedag.ch/sha256:aa11",
		"cves Image.vexplain.bedag.ch/sha256:aa11 CVE-2026-1111",
		"cves Image.vexplain.bedag.ch/sha256:aa11 CVE-2026-2222",
		"cves Image.vexplain.bedag.ch/sha256:bb22",
		"cves Image.vexplain.bedag.ch/sha256:bb22 CVE-2026-1111",
		"role-review Image.vexplain.bedag.ch/sha256:aa11",
		"role-review Image.vexplain.bedag.ch/sha256:bb22",
	}, names(c.Results))
	require.Equal(t, summary(3, 1, 2, 1, 0), c.Summary)
	require.Equal(t, clusterv1alpha1.ReportScope{
		APIVersion: "apps/v1", Kind: "Deployment", Namespace: ptr.To("team-a"), Name: "shop",
	}, c.Scope)
	require.Equal(t, clusterv1alpha1.ReportScope{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "ClusterRole", Name: "admin"},
		Build(admin, "rbac.authorization.k8s.io/v1", ordered).Scope)
}

// Two rows of one policy, subject and finding, as of an image named with a cluster and without, still come in one
// order: a report depends on its results and not on the order in which a list returns them, so that an unchanged set of
// results never rewrites it.
func TestTheSameResultsInAnyOrderGiveTheSameReport(t *testing.T) {
	clustered := image
	clustered.Cluster = ptr.To(clusterA)
	results := []fleetv1alpha1.Result{result(cves, image, cve1, pass), result(cves, clustered, cve1, fail)}
	reversed := slices.Clone(results)
	slices.Reverse(reversed)
	require.Equal(t, Build(shop, "apps/v1", results), Build(shop, "apps/v1", reversed))
}

// A client that decodes a server's reply into a report writes through the report's pointers: they must not be the
// results'.
func TestAReportSharesNoPointerWithItsResults(t *testing.T) {
	r, resource := mitigated(), *shop.DeepCopy()
	c := Build(resource, "apps/v1", []fleetv1alpha1.Result{r})
	require.NoError(t, json.Unmarshal([]byte(`{"rule": "edited", "message": "edited"}`), &c.Results[0]))
	require.NoError(t, json.Unmarshal([]byte(`{"namespace": "edited"}`), &c.Scope))
	require.Equal(t, mitigated(), r)
	require.Equal(t, shop, resource)
}

// An outcome that a row has no word for is an error row, and the summary counts it as the row says, so that the report
// adds up to its rows rather than to zeros.
func TestAnUnknownOutcomeIsAnErrorRowAndTheSummaryCountsIt(t *testing.T) {
	c := Build(shop, "apps/v1", []fleetv1alpha1.Result{result(cves, image, cve1, "bogus")})
	require.Len(t, c.Results, 1)
	require.Equal(t, clusterv1alpha1.ResultError, c.Results[0].Result)
	require.Equal(t, summary(0, 0, 0, 1, 0), c.Summary)
}

// A resource can have more results than a report takes, as a workload of several large images: the spoke would refuse
// the whole report. It keeps the most cautious rows that fit, and its summary still counts every result.
func TestAReportPastItsLimitsKeepsTheMostCautiousRows(t *testing.T) {
	t.Run("more rows than a report holds", func(t *testing.T) {
		results := make([]fleetv1alpha1.Result, 0, MaxResults+4)
		for i := range MaxResults {
			results = append(results, result(cves, image, vulnerability(i), pass))
		}
		// The others come last in row order, where a report cut in row order would lose them.
		for i, outcome := range []fleetv1alpha1.Outcome{fail, warn, fleetv1alpha1.OutcomeError, skip} {
			results = append(results, result(cves, image, vulnerability(99996+i), outcome))
		}
		c := Build(shop, "apps/v1", results)
		require.Len(t, c.Results, MaxResults)
		// The fail, the warn and the error keep their places; the last passes in row order and the skip give way.
		require.Equal(t, []string{vulnerability(9996), vulnerability(99996), vulnerability(99997), vulnerability(99998)},
			vulnerabilities(c.Results[MaxResults-4:]))
		require.Equal(t, summary(10000, 1, 1, 1, 1), c.Summary)
	})
	t.Run("more bytes than a report holds", func(t *testing.T) {
		c := Build(shop, "apps/v1", bulky())
		// 15 rows fit: every fail, and every warn but the last; no error and no pass. The rows keep their order.
		want := make([]string, 0, 15)
		for _, i := range []int{4, 5, 6, 7, 9, 10, 11, 12, 14, 15, 16, 17, 19, 20, 21} {
			want = append(want, vulnerability(i))
		}
		require.Equal(t, want, vulnerabilities(c.Results))
		all, err := json.Marshal(c.Results)
		require.NoError(t, err)
		require.LessOrEqual(t, len(all), MaxResultBytes)
		require.Equal(t, summary(4, 8, 8, 4, 0), c.Summary)
	})
	t.Run("a smaller row after the first that doesn't fit is left out", func(t *testing.T) {
		c := Build(shop, "apps/v1", append(bulky(), result(cves, otherImage, "", skip)))
		require.Equal(t, Build(shop, "apps/v1", bulky()).Results, c.Results, "a skip would show while a warn is left out")
		require.Equal(t, summary(4, 8, 8, 4, 1), c.Summary)
	})
}

// A report's urgency is the most urgent step of its results that neither pass nor skip, as the engine ranks the steps:
// a step that isn't one of them counts as none, and an outcome that a row has no word for counts as the error that its
// row is.
func TestAReportsUrgencyIsTheMostUrgentStepOfItsResultsThatNeitherPassNorSkip(t *testing.T) {
	for name, tc := range map[string]struct {
		results []fleetv1alpha1.Result
		want    string
	}{
		"no step": {[]fleetv1alpha1.Result{result(cves, image, cve1, fail)}, ""},
		"the most urgent of a fail, a warn and an error": {[]fleetv1alpha1.Result{
			urgent(result(cves, image, cve1, fail), deferred), urgent(result(cves, image, cve2, warn), outOfCycle),
			urgent(result(cves, otherImage, cve1, fleetv1alpha1.OutcomeError), scheduled),
		}, outOfCycle},
		"a pass and a skip count for none": {[]fleetv1alpha1.Result{
			urgent(result(cves, image, "", pass), immediate), urgent(result(cves, image, cve1, skip), immediate),
			urgent(result(cves, image, cve2, fail), scheduled),
		}, scheduled},
		"a pass alone": {[]fleetv1alpha1.Result{urgent(result(cves, image, "", pass), immediate)}, ""},
		"an unknown step counts as none": {[]fleetv1alpha1.Result{
			urgent(result(cves, image, cve1, fail), "high"), urgent(result(cves, image, cve2, warn), "immediate"),
		}, ""},
		"an unknown step beside a known one": {[]fleetv1alpha1.Result{
			urgent(result(cves, image, cve1, fail), "high"), urgent(result(cves, image, cve2, warn), deferred),
		}, deferred},
		"an unknown outcome is an error row": {[]fleetv1alpha1.Result{
			urgent(result(cves, image, cve1, "bogus"), immediate),
		}, immediate},
	} {
		require.Equal(t, tc.want, Build(shop, "apps/v1", tc.results).Urgency, name)
	}
}

// A field of the finding named urgency hides the result's own urgency in the row's properties, and is no step: the
// step is the result's own.
func TestAReportsUrgencyIsTheResultsOwnAndNotAFindingsField(t *testing.T) {
	found := result(cves, image, cve1, fail)
	found.Finding["urgency"] = immediate
	c := Build(shop, "apps/v1", []fleetv1alpha1.Result{found})
	require.Equal(t, immediate, c.Results[0].Properties["urgency"])
	require.Empty(t, c.Urgency)

	c = Build(shop, "apps/v1", []fleetv1alpha1.Result{urgent(found, deferred)})
	require.Equal(t, immediate, c.Results[0].Properties["urgency"])
	require.Equal(t, deferred, c.Urgency)
}

// The urgency counts every result, as the summary does: a report past its limits whose one Immediate row is left out
// still says Immediate.
func TestAReportsUrgencyCountsTheRowsThatItsLimitsLeaveOut(t *testing.T) {
	results := make([]fleetv1alpha1.Result, 0, MaxResults+1)
	for i := range MaxResults {
		results = append(results, urgent(result(cves, image, vulnerability(i), fail), scheduled))
	}
	// Last in row order among rows of one outcome, it is the row that the cut leaves out.
	results = append(results, urgent(result(cves, image, vulnerability(MaxResults), fail), immediate))
	c := Build(shop, "apps/v1", results)
	require.Len(t, c.Results, MaxResults)
	require.NotContains(t, vulnerabilities(c.Results), vulnerability(MaxResults))
	require.Equal(t, immediate, c.Urgency)
}

// result is a result of policy about subject on shop, made at made: the subject's own result when vulnerabilityID is
// empty, else the finding of that vulnerability.
func result(policy string, subject fleetv1alpha1.ObjectRef, vulnerabilityID string, outcome fleetv1alpha1.Outcome) fleetv1alpha1.Result {
	r := fleetv1alpha1.Result{Playbook: policy, Subject: subject, Resource: shop, Outcome: outcome, Time: metav1.NewTime(made)}
	if vulnerabilityID != "" {
		r.Finding = map[string]string{"vulnerabilityID": vulnerabilityID}
	}
	return r
}

// urgent returns r, which holds no properties, with step as its own urgency, as the engine writes it.
func urgent(r fleetv1alpha1.Result, step string) fleetv1alpha1.Result {
	r.Properties = map[string]string{fleetv1alpha1.PropertyUrgency: step}
	return r
}

// mitigated is the result of cves about the image's CVE-2026-1111 in openssl, which mitigated-by-config passed.
func mitigated() fleetv1alpha1.Result {
	r := result(cves, image, cve1, pass)
	r.Finding["packageID"] = openssl
	r.Rule, r.Message = ptr.To("mitigated-by-config"), ptr.To("the vulnerable feature is turned off")
	r.Properties = map[string]string{"vex.status": "not_affected", "urgency": "high"}
	return r
}

// bulky returns results about the image, each with 512 properties of 1024 characters, of which 15 rows fit
// MaxResultBytes: 4 passes, and then 8 fails, 8 warns and 4 errors, mixed, so that the cut falls among the warns.
func bulky() []fleetv1alpha1.Result {
	properties := make(map[string]string, 512)
	for i := range 512 {
		properties[fmt.Sprintf("p%03d", i)] = strings.Repeat("x", 1024)
	}
	outcomes := slices.Concat(slices.Repeat([]fleetv1alpha1.Outcome{pass}, 4),
		slices.Repeat([]fleetv1alpha1.Outcome{fail, warn, fail, warn, fleetv1alpha1.OutcomeError}, 4))
	results := make([]fleetv1alpha1.Result, 0, len(outcomes))
	for i, outcome := range outcomes {
		r := result(cves, image, vulnerability(i), outcome)
		r.Properties = properties
		results = append(results, r)
	}
	return results
}

// vulnerability is the vulnerability ID of number i, which sorts by i.
func vulnerability(i int) string {
	return fmt.Sprintf("CVE-2026-%05d", i)
}

// vulnerabilities returns the vulnerability ID of each row.
func vulnerabilities(rows []clusterv1alpha1.ReportResult) []string {
	ids := make([]string, 0, len(rows))
	for _, r := range rows {
		ids = append(ids, r.Properties["vulnerabilityID"])
	}
	return ids
}

// names names each row by its policy, its subject and, for a finding, its vulnerability ID.
func names(rows []clusterv1alpha1.ReportResult) []string {
	named := make([]string, 0, len(rows))
	for _, r := range rows {
		named = append(named, strings.TrimSpace(r.Policy+" "+r.Properties["subject"]+" "+r.Properties["vulnerabilityID"]))
	}
	return named
}

func summary(passed, failed, warned, errored, skipped int32) clusterv1alpha1.ReportSummary {
	return clusterv1alpha1.ReportSummary{Pass: &passed, Fail: &failed, Warn: &warned, Error: &errored, Skip: &skipped}
}

func TestReportResultMapsEachWordAndAnUnknownOneToError(t *testing.T) {
	for in, want := range map[fleetv1alpha1.Outcome]clusterv1alpha1.Result{
		fleetv1alpha1.OutcomePass:  clusterv1alpha1.ResultPass,
		fleetv1alpha1.OutcomeFail:  clusterv1alpha1.ResultFail,
		fleetv1alpha1.OutcomeWarn:  clusterv1alpha1.ResultWarn,
		fleetv1alpha1.OutcomeError: clusterv1alpha1.ResultError,
		fleetv1alpha1.OutcomeSkip:  clusterv1alpha1.ResultSkip,
		"bogus":                    clusterv1alpha1.ResultError,
	} {
		require.Equal(t, want, reportResult(in), string(in))
	}
}
