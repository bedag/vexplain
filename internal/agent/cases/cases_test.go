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

package cases_test

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"k8s.io/utils/ptr"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/cases"
)

const (
	playbook        = "container-cves"
	group           = "vexplain.bedag.ch"
	kindImage       = "Image"
	kindPod         = "Pod"
	cve             = "CVE-2026-0001"
	libbrotli       = "pkg:deb/debian/libbrotli1@1.0.9"
	urgency         = "urgency"
	high            = "high"
	medium          = "medium"
	digest          = "sha256:aa11"
	packageID       = "packageID"
	vulnerabilityID = "vulnerabilityID"
)

var (
	// image is the design's subject, as a Result names it: its cluster and namespace absent.
	image          = fleetv1alpha1.ObjectRef{Group: ptr.To(group), Kind: kindImage, Name: digest}
	designsSubject = triagev1alpha1.Subject{Group: group, Kind: kindImage, Name: digest}
	key            = map[string]string{vulnerabilityID: cve, packageID: libbrotli}
	other          = map[string]string{vulnerabilityID: "CVE-2026-0002", packageID: libbrotli}
	start          = time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC)
)

// result returns a result of the playbook about subject with finding, on the i-th Deployment: its namespace is one of
// 14, in one of 3 clusters, and it changed i minutes after start.
func result(subject fleetv1alpha1.ObjectRef, finding map[string]string, i int, outcome fleetv1alpha1.Outcome,
	properties map[string]string) fleetv1alpha1.Result {
	namespace := i % 14
	r := fleetv1alpha1.Result{
		Playbook: playbook, Subject: subject, Finding: finding, Outcome: outcome, Properties: properties,
		Resource: fleetv1alpha1.ObjectRef{
			Cluster: ptr.To(fmt.Sprintf("cluster-%c", 'a'+namespace%3)), Group: ptr.To("apps"), Kind: "Deployment",
			Namespace: ptr.To(fmt.Sprintf("team-%d", namespace)), Name: fmt.Sprintf("shop-%d", i),
		},
	}
	r.Time.Time = start.Add(time.Duration(i) * time.Minute)
	return r
}

// designsFinding returns the finding's entry of the design's case.
func designsFinding() map[string]any {
	return map[string]any{vulnerabilityID: cve, packageID: libbrotli, "knownExploited": false}
}

// designs returns the design's results: 200 Deployments run the image, and 199 of them are open to the finding.
func designs(finding map[string]string) []fleetv1alpha1.Result {
	results := make([]fleetv1alpha1.Result, 200)
	for i := range results {
		outcome, level := fleetv1alpha1.OutcomeWarn, high
		if i == 0 {
			outcome = fleetv1alpha1.OutcomePass
		}
		if i%2 == 1 {
			level = medium
		}
		results[i] = result(image, finding, i, outcome, map[string]string{urgency: level})
	}
	return results
}

func TestResultsOfOneFindingOnManyResourcesAreOneCase(t *testing.T) {
	cs := cases.Group(playbook, designs(key))
	require.Len(t, cs, 1)
	c := cs[0]
	require.True(t, c.Open())
	require.Equal(t, start.Add(time.Minute), c.Since, "its oldest warn result")
	require.Equal(t, triagev1alpha1.CaseName(playbook, designsSubject, key), c.Name())

	c.Finding = designsFinding()
	require.Equal(t, map[string]any{
		"playbook": playbook,
		"subject": map[string]any{
			"group": group, "kind": kindImage, "cluster": "", "namespace": "", "name": digest},
		"finding": designsFinding(),
		"results": map[string]any{
			"pass": int64(1), "fail": int64(0), "warn": int64(199), "skip": int64(0), "error": int64(0),
			"clusters": int64(3), "namespaces": int64(14), "resources": int64(200),
			"propertyValues": map[string]any{urgency: []any{high, medium}},
		},
	}, c.Object())

	two := cases.Group(playbook, append(designs(key), designs(other)...))
	require.Len(t, two, 2, "a second key is a second case")
	require.NotEqual(t, two[0].Name(), two[1].Name())
	require.Less(t, two[0].Name(), two[1].Name(), "in the order of their names")
}

func TestASubjectsOwnResultIsACaseWithoutAFindingKey(t *testing.T) {
	own := result(image, nil, 1, fleetv1alpha1.OutcomeWarn, nil)
	cs := cases.Group(playbook, []fleetv1alpha1.Result{own, result(image, key, 2, fleetv1alpha1.OutcomeWarn, nil)})
	require.Len(t, cs, 2)
	var ownCase cases.Case
	for _, c := range cs {
		if c.FindingKey == nil {
			ownCase = c
		}
	}
	require.Equal(t, 1, ownCase.Results.Warn)
	require.Equal(t, triagev1alpha1.CaseName(playbook, designsSubject, nil), ownCase.Name())
	require.Equal(t, map[string]any{}, ownCase.Object()["finding"], "a case without a finding has an empty one")
	require.Equal(t, map[string]any{}, ownCase.Object()["results"].(map[string]any)["propertyValues"])
}

// A subject that names its cluster and namespace as empty is the subject without them, and a Ref of a case's subject
// is the subject as a Result names it.
func TestASubjectsEmptyClusterAndNamespaceAreAbsent(t *testing.T) {
	empty := image
	empty.Cluster, empty.Namespace = ptr.To(""), ptr.To("")
	a := cases.Group(playbook, []fleetv1alpha1.Result{result(image, key, 1, fleetv1alpha1.OutcomeWarn, nil)})[0]
	b := cases.Group(playbook, []fleetv1alpha1.Result{result(empty, key, 1, fleetv1alpha1.OutcomeWarn, nil)})[0]
	require.Equal(t, a.Name(), b.Name())
	require.Equal(t, image, cases.Ref(a.Subject))
	require.Equal(t, image, cases.Ref(b.Subject))

	pod := fleetv1alpha1.ObjectRef{Cluster: ptr.To("cluster-a"), Kind: kindPod, Namespace: ptr.To("team-a"), Name: "shop"}
	c := cases.Group(playbook, []fleetv1alpha1.Result{result(pod, nil, 1, fleetv1alpha1.OutcomeWarn, nil)})[0]
	require.Equal(t, pod, cases.Ref(c.Subject))
	require.Equal(t, triagev1alpha1.CaseName(playbook, triagev1alpha1.Subject{
		Cluster: ptr.To("cluster-a"), Kind: kindPod, Namespace: ptr.To("team-a"), Name: "shop"}, nil), c.Name())
}

func TestAnErrorResultOpensNoCase(t *testing.T) {
	cs := cases.Group(playbook, []fleetv1alpha1.Result{
		result(image, key, 1, fleetv1alpha1.OutcomeError, nil),
		result(image, key, 2, fleetv1alpha1.OutcomePass, nil),
		result(image, key, 3, "unheard-of", nil),
	})
	require.Len(t, cs, 1)
	require.False(t, cs[0].Open())
	require.Equal(t, cases.Results{Pass: 1, Error: 2, Clusters: 3, Namespaces: 3, Resources: 3,
		PropertyValues: map[string][]string{}}, cs[0].Results, "an unknown outcome counts as error, never as pass")
	require.True(t, cs[0].Since.IsZero(), "no warn result")
}

func TestTheOrderIsWarnThenClustersThenAge(t *testing.T) {
	at := func(name string, warn, clusters, minutes int) cases.Case {
		return cases.Case{
			Playbook: playbook, Subject: triagev1alpha1.Subject{Kind: kindImage, Name: name},
			Results: cases.Results{Warn: warn, Clusters: clusters}, Since: start.Add(time.Duration(minutes) * time.Minute),
		}
	}
	cs := []cases.Case{
		at("e", 5, 1, 0), at("d", 5, 2, 9), at("c", 9, 1, 9), at("b", 5, 2, 3), at("a", 5, 2, 3),
	}
	cases.Order(cs)
	names := make([]string, 0, len(cs))
	for _, c := range cs {
		names = append(names, c.Subject.Name)
	}
	require.Equal(t, "c", names[0], "the most warn resources first")
	require.ElementsMatch(t, []string{"a", "b"}, names[1:3])
	require.Equal(t, []string{"d", "e"}, names[3:], "then the most clusters, then the oldest")
	require.Less(t, cs[1].Name(), cs[2].Name(), "then by name")
}

func TestPropertyValuesAreDistinctAndSorted(t *testing.T) {
	cs := cases.Group(playbook, []fleetv1alpha1.Result{
		result(image, key, 1, fleetv1alpha1.OutcomeWarn, map[string]string{urgency: medium, "vex.status": "affected"}),
		result(image, key, 2, fleetv1alpha1.OutcomeWarn, map[string]string{urgency: high}),
		result(image, key, 3, fleetv1alpha1.OutcomePass, map[string]string{urgency: medium}),
		result(image, key, 4, fleetv1alpha1.OutcomeWarn, map[string]string{urgency: "critical"}),
	})
	require.Equal(t, map[string][]string{urgency: {"critical", high, medium}, "vex.status": {"affected"}},
		cs[0].Results.PropertyValues)
}

// Results added a page at a time make the cases that they make all at once, and Reach counts each cluster, namespace
// and resource of the cases once, however many of them reach it: both findings of the design are on the same 200
// Deployments.
func TestResultsAddedInPagesMakeTheSameCases(t *testing.T) {
	all := append(designs(key), designs(other)...)
	g := cases.NewGroups(playbook)
	for page := range slices.Chunk(all, 7) {
		g.Add(page)
	}
	cs := g.Cases()
	require.Equal(t, cases.Group(playbook, all), cs)
	require.Equal(t, 199, cs[0].Results.Warn)
	require.Equal(t, start.Add(time.Minute), cs[0].Since)

	clusters, namespaces, resources := g.Reach(cs)
	require.Equal(t, []int{3, 14, 200}, []int{clusters, namespaces, resources})
	clusters, namespaces, resources = g.Reach(nil)
	require.Equal(t, []int{0, 0, 0}, []int{clusters, namespaces, resources})
}

func TestAWarnThatWaitsForEvidenceOpensNoCase(t *testing.T) {
	waits := map[string]string{fleetv1alpha1.PropertyMissingEvidence: "ch.bedag.vexplain.vulnerabilities.v1alpha1"}
	first, second := result(image, key, 1, fleetv1alpha1.OutcomeWarn, waits),
		result(image, key, 2, fleetv1alpha1.OutcomeWarn, waits)
	c := cases.Group(playbook, []fleetv1alpha1.Result{first, second})[0]
	require.Equal(t, 2, c.Results.WaitingForEvidence)
	require.False(t, c.Open())

	plain := result(image, key, 3, fleetv1alpha1.OutcomeWarn, nil)
	c = cases.Group(playbook, []fleetv1alpha1.Result{first, second, plain})[0]
	require.Equal(t, 2, c.Results.WaitingForEvidence)
	require.True(t, c.Open())
}
