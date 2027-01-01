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

package rows

import (
	"database/sql"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/fields"
	genericapirequest "k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/utils/ptr"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	fleetv1beta1 "github.com/bedag/vexplain/api/fleet/v1beta1"
	sdkevidence "github.com/bedag/vexplain/sdk/evidence"
)

// world is the fixture's rows, held in a snapshot.
type world struct {
	t         *testing.T
	tx        *sql.Tx
	decl      *declarations
	records   []fleetv1beta1.HubEvidence
	heartbeat []fleetv1alpha1.CollectorHeartbeat
	now       time.Time
}

func theWorld(t *testing.T) *world {
	t.Helper()
	now := time.Now()
	records, beats := fixture(t, now)
	_, st := served(t, records, beats, nil)
	s := st.(*storage)
	tx, err := s.rows.follower.wait(t.Context())
	require.NoError(t, err)
	t.Cleanup(func() { _ = tx.Rollback() })
	return &world{t: t, tx: tx, decl: s.rows.decl, records: records, heartbeat: beats, now: now}
}

func allowAll(string) (bool, error) { return true, nil }

// choose reads selector, which must make sense.
func (w *world) choose(selector string) choice {
	w.t.Helper()
	sel, err := fields.ParseSelector(selector)
	require.NoError(w.t, err)
	c, err := choose(sel, w.decl, allowAll, allowAll)
	require.NoError(w.t, err, selector)
	return c
}

// reach is what selector reaches.
func (w *world) reach(selector string) reach {
	w.t.Helper()
	c := w.choose(selector)
	r, err := reached(w.t.Context(), w.tx, c, w.decl, w.now)
	require.NoError(w.t, err, selector)
	return r
}

// list is what selector's list holds, whole.
func (w *world) list(c choice) *fleetv1beta1.EvidenceRowList {
	w.t.Helper()
	list, err := answer(w.t.Context(), w.tx, c, w.decl, w.now, 0, "", bounds{rows: maxRows, bytes: maxTestAnswerBytes})
	require.NoError(w.t, err)
	return list
}

func TestAChoiceReachesWhatAPlainWalkFinds(t *testing.T) {
	w := theWorld(t)
	types := append([]string{""}, w.decl.types()...)
	subjects := []string{"", "subject.name=" + aa11, "subject.name=" + bb22, "subject.name=shop", "subject.name=none"}
	var states []string
	for _, s := range []fleetv1beta1.EvidenceState{fleetv1beta1.EvidenceCurrent, fleetv1beta1.EvidencePartial,
		fleetv1beta1.EvidenceStale, fleetv1beta1.EvidenceMissing} {
		states = append(states, "state="+string(s), "state!="+string(s))
	}
	states = append([]string{"", "state=Missing,state!=Missing"}, states...)
	resources := make([]string, 0, 59)
	for _, cluster := range []string{"", "cluster-a", "cluster-b"} {
		for _, namespace := range []string{"", teamA, teamB} {
			for _, kind := range []string{"", kindDeployment} {
				for _, name := range []string{"", "shop", "cart"} {
					resources = append(resources, join(term("resource.cluster", cluster),
						term("resource.namespace", namespace), term("resource.kind", kind), term("resource.name", name)))
				}
			}
		}
	}
	// A resource that is chosen by an empty value finds what has none: a Pod of the core group has no group, an
	// object of a fleet-wide kind no namespace.
	resources = append(resources, "resource.namespace=", "resource.kind=Pod,resource.namespace="+teamA)
	// resource.cluster!= chooses what runs somewhere, by itself and beside other terms.
	resources = append(resources, "resource.cluster!=", "resource.cluster!=,resource.cluster="+clusterA,
		"resource.cluster!=,resource.namespace="+teamA)
	// The sweep runs in one goroutine, where the race detector finds nothing and only slows SQLite: under it, every
	// 13th selector is checked, which walks through every resource as the others change, and the whole sweep runs
	// without it.
	stride := 1
	if underRace {
		stride = 13
	}
	checked, selectors := 0, 0
	for _, evidenceType := range types {
		for _, state := range states {
			if evidenceType == "" && state != "" {
				continue
			}
			for _, subject := range subjects {
				for _, resource := range resources {
					if selectors++; selectors%stride != 0 {
						continue
					}
					selector := join(term("type", evidenceType), state, subject, resource)
					c := w.choose(selector)
					if evidenceType != "" {
						want, err := walk(w.records, w.heartbeat, selector, w.now)
						require.NoError(t, err, selector)
						require.Equal(t, want, w.list(c), selector)
						checked++
						continue
					}
					want, err := walk(w.records, w.heartbeat, selector, w.now)
					require.NoError(t, err, selector)
					for _, row := range want.Items {
						c.evidenceType = row.Type
						r, err := reached(t.Context(), w.tx, c, w.decl, w.now)
						require.NoError(t, err, selector)
						require.Equal(t, row.Summary, &r.summary, selector+" "+row.Type)
						checked++
					}
				}
			}
		}
	}
	require.Greater(t, checked, 1000/stride)
}

// join joins the terms that are not empty with commas.
func join(terms ...string) string {
	return strings.Join(slices.DeleteFunc(terms, func(s string) bool { return s == "" }), ",")
}

// term is field=value, or nothing for an empty value: a choice that asks for none.
func term(field, value string) string {
	if value == "" {
		return ""
	}
	return field + "=" + value
}

func (w *world) namesOf(r reach) []string {
	out := make([]string, 0, len(r.records))
	for _, s := range r.records {
		out = append(out, s.name)
	}
	return out
}

// recordOf returns the name of the record of evidenceType about digest from cluster, "" for the hub's own.
func (w *world) recordOf(evidenceType, digest, cluster string) string {
	for _, e := range w.records {
		if e.Type == evidenceType && e.Subject.Name == digest && ptr.Deref(e.Cluster, "") == cluster {
			return e.Name
		}
	}
	require.Failf(w.t, "no record", "%s of %s from %q", evidenceType, digest, cluster)
	return ""
}

func gaps(r reach) []string {
	out := make([]string, 0, len(r.missing))
	for _, g := range r.missing {
		out = append(out, g.Cluster+"/"+g.Namespace+"/"+g.Name)
	}
	return out
}

func TestAChoiceReachesWhatItNames(t *testing.T) {
	w := theWorld(t)
	// aa11 runs in both clusters, but never in team-b of cluster-b.
	require.Empty(t, w.reach("type="+sdkevidence.TypePresence+
		",resource.cluster=cluster-b,resource.namespace="+teamB).records)

	sbom := w.reach("type=" + sdkevidence.TypeSBOM + ",resource.namespace=" + teamB)
	require.Contains(t, w.namesOf(sbom), w.recordOf(sdkevidence.TypeSBOM, aa11, ""))
	presence := w.namesOf(w.reach("type=" + sdkevidence.TypePresence + ",resource.namespace=" + teamB))
	require.Contains(t, presence, w.recordOf(sdkevidence.TypePresence, aa11, clusterA))
	require.NotContains(t, presence, w.recordOf(sdkevidence.TypePresence, aa11, clusterB))

	exposure := gaps(w.reach("type=" + sdkevidence.TypeExposure + ",resource.cluster=cluster-a"))
	require.Contains(t, exposure, "cluster-a/team-b/shop")
	require.Contains(t, exposure, "cluster-a/team-b/cart")
	require.NotContains(t, exposure, "cluster-a/team-a/shop")

	// dd44 runs nowhere, and its SBOM counts as current; nothing says that it exists, so nothing of it is missing.
	require.NotContains(t, gaps(w.reach("type="+sdkevidence.TypePresence)), "//"+dd44)
	require.Contains(t, w.namesOf(w.reach("type="+sdkevidence.TypeSBOM+",state=Current")),
		w.recordOf(sdkevidence.TypeSBOM, dd44, ""))

	// One cluster's record is enough, unless the choice asks for another cluster.
	require.NotContains(t, gaps(w.reach("type="+pullsType)), "//"+aa11)
	require.Contains(t, gaps(w.reach("type="+pullsType+",resource.cluster=cluster-b")), "//"+aa11)
}

func TestAChoiceThatMakesNoSense(t *testing.T) {
	w := theWorld(t)
	for _, selector := range []string{"stat=Current", "cluster=cluster-a", "type=nothing", "type=" + sdkevidence.TypeSBOM +
		",state=Fresh", "state=Missing", "state=Current", "state!=Current", "data.packages.name=a",
		"contains.packages.name=a", "contains.packages.name=", "each=packages",
		"type=" + sdkevidence.TypeSBOM + ",subject.name!=x", "subject.name!=x", "resource.cluster!=a",
		"resource.namespace!=", "resource.kind!=", "resource.name!=",
		"type=" + sdkevidence.TypeSBOM + ",resource.cluster=a,resource.cluster=b", "type=", "type!=" + sdkevidence.TypeSBOM,
	} {
		sel, err := fields.ParseSelector(selector)
		require.NoError(t, err)
		_, err = choose(sel, w.decl, allowAll, allowAll)
		require.True(t, apierrors.IsBadRequest(err), "%s: %v", selector, err)
	}
	noValue := "resource.cluster!= takes no value"
	for selector, names := range map[string]string{"stat=Current": fieldSubjectName, "type=nothing": sdkevidence.TypeSBOM,
		"type=" + sdkevidence.TypeSBOM + ",state=Fresh": string(fleetv1beta1.EvidenceStale),
		"state=Missing": "needs a type", "resource.cluster!=a": noValue, "resource.namespace!=": noValue,
		"resource.kind!=": noValue, "resource.name!=": noValue} {
		sel, err := fields.ParseSelector(selector)
		require.NoError(t, err)
		_, err = choose(sel, w.decl, allowAll, allowAll)
		require.ErrorContains(t, err, names, selector)
	}
	// Not a nonsense: another state than one that exists is, but != of one is not.
	w.choose("type=" + sdkevidence.TypeSBOM + ",state!=Current")
	w.choose("subject.name=" + aa11 + ",resource.namespace=" + teamA)
}

func TestAChoiceOfATypeThatTheCallerMayNotGet(t *testing.T) {
	w := theWorld(t)
	may := func(evidenceType string) (bool, error) {
		return slices.Contains([]string{sdkevidence.TypeSBOM, "com.example.unknown.v1alpha1"}, evidenceType), nil
	}
	choose := func(selector string) error {
		sel, err := fields.ParseSelector(selector)
		require.NoError(t, err)
		_, err = choose(sel, w.decl, may, allowAll)
		return err
	}
	exists := choose("type=" + sdkevidence.TypePresence)
	missing := choose("type=com.example.absent.v1alpha1")
	require.True(t, apierrors.IsForbidden(exists), "%v", exists)
	require.True(t, apierrors.IsForbidden(missing), "%v", missing)
	require.ErrorContains(t, exists, "get on evidencerows/"+sdkevidence.TypePresence)
	require.Equal(t, strings.ReplaceAll(exists.Error(), sdkevidence.TypePresence, "T"),
		strings.ReplaceAll(missing.Error(), "com.example.absent.v1alpha1", "T"))

	// The BadRequest of a type that the caller may get, but there is none of, names only those that it may get.
	unknown := choose("type=com.example.unknown.v1alpha1")
	require.True(t, apierrors.IsBadRequest(unknown), "%v", unknown)
	require.Contains(t, unknown.Error(), sdkevidence.TypeSBOM)
	require.NotContains(t, unknown.Error(), sdkevidence.TypePresence)
}

func TestAChoiceWhenTheHubKnowsNoTypeYet(t *testing.T) {
	sel, err := fields.ParseSelector("type=" + sdkevidence.TypeSBOM)
	require.NoError(t, err)
	_, err = choose(sel, newDeclarations(), allowAll, allowAll)
	require.True(t, apierrors.IsBadRequest(err), "%v", err)
	require.ErrorContains(t, err, "the hub knows no evidence type yet")
	require.NotContains(t, err.Error(), "you may read none")
}

func TestAPageHoldsAPageOfGapsAndCountsTheRest(t *testing.T) {
	w := theWorld(t)
	selector := "type=" + sdkevidence.TypeSBOM
	all := w.reach(selector)
	require.Greater(t, len(all.missing), 1)
	require.Equal(t, int(all.gaps), len(all.missing))

	c := w.choose(selector)
	c.page.keep, c.page.afterGap = 1, gapKey(all.missing[0].Ref)
	r, err := reached(t.Context(), w.tx, c, w.decl, w.now)
	require.NoError(t, err)
	require.Len(t, r.missing, 1)
	require.Equal(t, all.missing[1], r.missing[0])
	require.Equal(t, all.gaps, r.gaps)
	require.Equal(t, all.summary, r.summary)

	c.page.summaryOnly = true
	r, err = reached(t.Context(), w.tx, c, w.decl, w.now)
	require.NoError(t, err)
	require.Empty(t, r.missing)
	require.Equal(t, all.gaps, r.gaps)
}

// Only a list of rows that counts, or that searches by a part that isn't empty, takes a place of its own. A selector
// that can't be parsed takes none, so that it gets its 400 while every place is taken.
func TestTheListsThatTakeAPlaceOfTheirOwn(t *testing.T) {
	const counts = "type=a,each=b,by=b.c"
	of := func(verb, group, name, selector string) *genericapirequest.RequestInfo {
		return &genericapirequest.RequestInfo{IsResourceRequest: true, Verb: verb, APIGroup: group, Resource: name,
			FieldSelector: selector}
	}
	for selector, takes := range map[string]bool{
		counts: true, "type=a,contains.c=x": true, "type=a,contains.c!=x": true,
		"type=a,contains.c=": false, "type=a,contains.c!=": false, "type=a,data.c=x": false, "": false,
		"type=a,contains.c": false, `type=a,contains.c=x\`: false, "type=a,contains.c=x=y": false, // can't be parsed
	} {
		require.Equal(t, takes, Counts(of("list", resource.Group, resource.Resource, selector)), selector)
	}
	for _, info := range []*genericapirequest.RequestInfo{
		of("get", resource.Group, resource.Resource, counts),
		of("watch", resource.Group, resource.Resource, counts),
		of("list", resource.Group, "hubevidences", counts),
		of("list", "cluster.vexplain.bedag.ch", resource.Resource, counts),
	} {
		require.False(t, Counts(info), "%s %s.%s", info.Verb, info.Resource, info.APIGroup)
	}
}
