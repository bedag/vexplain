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
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metainternalversion "k8s.io/apimachinery/pkg/apis/meta/internalversion"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	genericapirequest "k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/apiserver/pkg/registry/rest"
	"k8s.io/apiserver/pkg/warning"
	"k8s.io/utils/ptr"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/apiserver/store"
	sdkevidence "github.com/bedag/vexplain/sdk/evidence"
)

// served runs rows over a store that holds records and heartbeats until the test ends, and returns the path of their
// file and their storage, which asks a.
func served(t *testing.T, records []fleetv1alpha1.HubEvidence, beats []fleetv1alpha1.CollectorHeartbeat,
	a authorizer.Authorizer) (string, rest.Storage) {
	t.Helper()
	_, path, st := servedOver(t, records, beats, a)
	return path, st
}

// servedOver is served, with the store that the rows follow.
func servedOver(t *testing.T, records []fleetv1alpha1.HubEvidence, beats []fleetv1alpha1.CollectorHeartbeat,
	a authorizer.Authorizer) (store.Store, string, rest.Storage) {
	t.Helper()
	s := holding(t, records, beats)
	path := filepath.Join(t.TempDir(), rowsFile)
	return s, path, following(t, s, path).REST(a)
}

// holding returns a store that holds records and heartbeats.
func holding(t *testing.T, records []fleetv1alpha1.HubEvidence, beats []fleetv1alpha1.CollectorHeartbeat) store.Store {
	t.Helper()
	s := store.NewMemory(storeOptions)
	for i := range records {
		_, err := s.Create(t.Context(), objectOf(t, &records[i]))
		require.NoError(t, err)
	}
	for _, h := range beats {
		data, err := json.Marshal(h)
		require.NoError(t, err)
		_, err = s.Create(t.Context(), store.Object{Key: store.Key{Resource: heartbeats, Name: h.Name}, Data: data})
		require.NoError(t, err)
	}
	return s
}

// following runs rows over s in the file at path until the test ends.
func following(t *testing.T, s store.Store, path string) *Rows {
	t.Helper()
	return limited(t, s, path, 0)
}

// limited is following, with at most maxWaiting lists that wait at once.
func limited(t *testing.T, s store.Store, path string, maxWaiting int) *Rows {
	t.Helper()
	r := New(s, Options{Path: path, MaxBytes: maxTestBytes, MaxAnswerBytes: maxTestAnswerBytes, MaxWaiting: maxWaiting})
	r.follower.patience, r.follower.soon = testPatience, testPatience
	go r.Run(context.Background())
	t.Cleanup(func() { require.NoError(t, r.Close()) })
	return r
}

// warnings records the warnings of a request.
type warnings []string

func (w *warnings) AddWarning(_, text string) { *w = append(*w, text) }

// asked returns the context of a request by alice, whose warnings w records.
func asked(t *testing.T, w *warnings) context.Context {
	return warning.WithWarningRecorder(genericapirequest.WithUser(t.Context(), &user.DefaultInfo{Name: alice}), w)
}

// overview lists the rows without a selector, and returns them and the warnings.
func overview(t *testing.T, st rest.Storage) (*fleetv1alpha1.EvidenceRowList, warnings, error) {
	t.Helper()
	var w warnings
	list, err := st.(rest.Lister).List(asked(t, &w), &metainternalversion.ListOptions{})
	if err != nil {
		return nil, w, err
	}
	return list.(*fleetv1alpha1.EvidenceRowList), w, nil
}

// allowing allows alice to get the rows of types, by their names, and nothing else.
func allowing(types ...string) authorizer.Authorizer {
	return authorizer.AuthorizerFunc(func(_ context.Context, a authorizer.Attributes) (authorizer.Decision, string,
		error) {
		if a.GetUser().GetName() == alice && a.GetVerb() == verbGet && a.GetAPIGroup() == resource.Group &&
			a.GetResource() == resource.Resource && a.GetSubresource() == "" && a.IsResourceRequest() &&
			slices.Contains(types, a.GetName()) {
			return authorizer.DecisionAllow, "", nil
		}
		return authorizer.DecisionNoOpinion, "", nil
	})
}

// itemOf returns the row of evidenceType in list.
func itemOf(t *testing.T, list *fleetv1alpha1.EvidenceRowList, evidenceType string) fleetv1alpha1.EvidenceRow {
	t.Helper()
	for _, row := range list.Items {
		if row.Name == evidenceType {
			return row
		}
	}
	require.Failf(t, "no row", "of %s in %v", evidenceType, list.Items)
	return fleetv1alpha1.EvidenceRow{}
}

// walked is walk's overview, without a choice.
func walked(t require.TestingT, records []fleetv1alpha1.HubEvidence, beats []fleetv1alpha1.CollectorHeartbeat,
	now time.Time) *fleetv1alpha1.EvidenceRowList {
	list, err := walk(records, beats, "", now)
	require.NoError(t, err)
	return list
}

func summary(current, partial, stale int32, missing *int32) *fleetv1alpha1.EvidenceRowSummary {
	return &fleetv1alpha1.EvidenceRowSummary{Current: ptr.To(current), Partial: ptr.To(partial), Stale: ptr.To(stale),
		Missing: missing}
}

func TestTheOverviewCountsSubjects(t *testing.T) {
	now := time.Now()
	records, heartbeats := fixture(t, now)
	// cluster-b's workloads collector falls silent: aa11's presence there is stale, and aa11 with it.
	for i := range heartbeats {
		if heartbeats[i].Name == fleetv1alpha1.HeartbeatName(clusterB, workloads) {
			heartbeats[i].Streams[0].RenewTime = metav1.NewTime(now.Add(-silentForHour))
		}
	}
	_, st := served(t, records, heartbeats, nil)
	list, w, err := overview(t, st)
	require.NoError(t, err)
	require.Empty(t, w)
	require.Equal(t, walked(t, records, heartbeats, now), list)

	// aa11 counts once, by its stale record; cc33 runs in cluster-c alone, which is silent.
	require.Equal(t, summary(2, 0, 2, ptr.To[int32](0)), itemOf(t, list, sdkevidence.TypePresence).Summary)
	// bb22 and ee55 run without an SBOM; dd44 runs nowhere, and its SBOM counts as current.
	require.Equal(t, summary(2, 1, 0, ptr.To[int32](2)), itemOf(t, list, sdkevidence.TypeSBOM).Summary)
	// One cluster's record is enough for aa11.
	require.Equal(t, summary(1, 0, 0, ptr.To[int32](3)), itemOf(t, list, pullsType).Summary)
	// A type on request misses nothing.
	require.Equal(t, summary(1, 0, 0, nil), itemOf(t, list, advisoryType).Summary)
}

func TestTheOverviewShowsWhatTheCallerMayGet(t *testing.T) {
	now := time.Now()
	records, heartbeats := fixture(t, now)
	_, st := served(t, records, heartbeats, allowing(sdkevidence.TypePresence, sdkevidence.TypeSBOM, "com.example.none"))
	list, w, err := overview(t, st)
	require.NoError(t, err)
	require.Empty(t, w)
	require.Equal(t, []string{sdkevidence.TypePresence, sdkevidence.TypeSBOM},
		[]string{list.Items[0].Name, list.Items[len(list.Items)-1].Name})
	require.Len(t, list.Items, 2)

	_, st = served(t, records, heartbeats, allowing())
	list, w, err = overview(t, st)
	require.NoError(t, err)
	require.Empty(t, list.Items)
	require.Len(t, w, 1)
	require.Contains(t, w[0], "get on evidencerows/<type>")
}

func TestAListThatMeetsABrokenFileAsksToTryAgain(t *testing.T) {
	now := time.Now()
	records, heartbeats := fixture(t, now)
	path, st := served(t, records, heartbeats, nil)
	_, _, err := overview(t, st)
	require.NoError(t, err)

	corrupt(t, path)
	_, _, err = overview(t, st)
	require.True(t, apierrors.IsTimeout(err), "%v", err)
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		list, _, err := overview(t, st)
		if assert.NoError(c, err) {
			assert.Equal(c, walked(c, records, heartbeats, now), list)
		}
	}, 20*time.Second, 100*time.Millisecond)
}

// The snapshot begins on meta's page, which stays whole, and the overview's own reads meet the break.
func TestAnOverviewThatMeetsABrokenFileAsksToTryAgain(t *testing.T) {
	now := time.Now()
	records, heartbeats := fixture(t, now)
	path, st := served(t, records, heartbeats, nil)
	_, _, err := overview(t, st)
	require.NoError(t, err)

	settled(t, running.Load()) // an index made meanwhile would change the schema under this test's own read
	db, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	var meta int64
	require.NoError(t, db.QueryRowContext(t.Context(), `SELECT rootpage FROM sqlite_schema WHERE name = 'meta'`).
		Scan(&meta))
	require.NoError(t, db.Close())
	corruptAfter(t, path, meta)
	_, _, err = overview(t, st)
	require.True(t, apierrors.IsTimeout(err), "%v", err)
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		list, _, err := overview(t, st)
		if assert.NoError(c, err) {
			assert.Equal(c, walked(c, records, heartbeats, now), list)
		}
	}, 20*time.Second, 100*time.Millisecond)
}

// An authorizer that fails is an internal error, never a refusal or an empty overview.
func TestAnAuthorizerThatFailsIsAnError(t *testing.T) {
	records, heartbeats := fixture(t, time.Now())
	_, st := served(t, records, heartbeats, authorizer.AuthorizerFunc(func(context.Context, authorizer.Attributes) (
		authorizer.Decision, string, error) {
		return authorizer.DecisionNoOpinion, "", errors.New("kube-apiserver is out of reach")
	}))
	_, w, err := overview(t, st)
	require.True(t, apierrors.IsInternalError(err), "%v", err)
	require.Empty(t, w)
	_, err = st.(rest.Getter).Get(asked(t, &w), sdkevidence.TypeSBOM, &metav1.GetOptions{})
	require.True(t, apierrors.IsInternalError(err), "%v", err)
}

func TestAType(t *testing.T) {
	now := time.Now()
	records, heartbeats := fixture(t, now)
	_, st := served(t, records, heartbeats, allowing(sdkevidence.TypeSBOM, "com.example.none"))
	var w warnings
	row, err := st.(rest.Getter).Get(asked(t, &w), sdkevidence.TypeSBOM, &metav1.GetOptions{})
	require.NoError(t, err)
	require.Equal(t, itemOf(t, walked(t, records, heartbeats, now), sdkevidence.TypeSBOM),
		*row.(*fleetv1alpha1.EvidenceRow))

	_, err = st.(rest.Getter).Get(asked(t, &w), "com.example.none", &metav1.GetOptions{})
	require.True(t, apierrors.IsNotFound(err), "%v", err)

	// A type that the caller may not get is forbidden, whether it exists or not.
	for _, name := range []string{sdkevidence.TypePresence, "com.example.unknown"} {
		_, err = st.(rest.Getter).Get(asked(t, &w), name, &metav1.GetOptions{})
		require.True(t, apierrors.IsForbidden(err), "%v", err)
		require.ErrorContains(t, err, "get on evidencerows/"+name)
	}
	require.Empty(t, w)
}

func TestTheTableOfTypes(t *testing.T) {
	now := time.Now()
	records, heartbeats := fixture(t, now)
	_, st := served(t, records, heartbeats, nil)
	list, _, err := overview(t, st)
	require.NoError(t, err)
	table, err := st.(rest.Lister).ConvertToTable(t.Context(), list, nil)
	require.NoError(t, err)
	names := make([]string, 0, len(table.ColumnDefinitions))
	for _, c := range table.ColumnDefinitions {
		names = append(names, c.Name)
	}
	require.Equal(t, []string{nameColumn, "Each", "Subjects", string(fleetv1alpha1.EvidenceCurrent),
		string(fleetv1alpha1.EvidencePartial), string(fleetv1alpha1.EvidenceStale),
		string(fleetv1alpha1.EvidenceMissing)}, names)
	cells := map[string][]any{}
	for _, row := range table.Rows {
		cells[row.Cells[0].(string)] = row.Cells[1:]
	}
	require.Equal(t, []any{"packages,platforms,platforms.catalogerFailures", int32(5), int32(2), int32(1), int32(0), "2"},
		cells[sdkevidence.TypeSBOM])
	// A type without a schema has no list to ask for, which a - says.
	require.Equal(t, []any{"-", int32(1), int32(1), int32(0), int32(0), "-"}, cells[advisoryType])
}

// A list refuses labels, a field that no row has, and what a choice makes no sense of. Field selectors are served now:
// a list by type is no longer refused, but a type that nobody knows is.
func TestAListIsRefusedWhatItCantDo(t *testing.T) {
	_, st := served(t, nil, nil, nil)
	for _, options := range []*metainternalversion.ListOptions{
		{LabelSelector: labels.SelectorFromSet(labels.Set{"app": "shop"})},
		{FieldSelector: fields.OneTermEqualSelector("metadata.name", sdkevidence.TypeSBOM)},
		{FieldSelector: fields.OneTermEqualSelector("type", sdkevidence.TypeSBOM)},
		{FieldSelector: fields.OneTermEqualSelector("state", string(fleetv1alpha1.EvidenceMissing))},
		{FieldSelector: fields.OneTermNotEqualSelector("resource.namespace", teamA)},
	} {
		var w warnings
		_, err := st.(rest.Lister).List(asked(t, &w), options)
		require.True(t, apierrors.IsBadRequest(err), "%v", err)
	}
}

// A list that needn't wait takes no place: while other lists take every one, as many as the server lets in at once are
// answered.
func TestUpToDateRowsRefuseNoList(t *testing.T) {
	records, heartbeats := fixture(t, time.Now())
	r := limited(t, holding(t, records, heartbeats), filepath.Join(t.TempDir(), rowsFile), 1)
	st, selector := r.REST(nil), "type="+sdkevidence.TypeSBOM
	_, _, err := listed(t, st, selector, 0, "") // waits for the rows and their indexes
	require.NoError(t, err)

	r.follower.waiting <- struct{}{}
	var lists sync.WaitGroup
	for range 16 {
		lists.Go(func() {
			list, _, err := listed(t, st, selector, 0, "")
			if assert.NoError(t, err) {
				assert.NotEmpty(t, list.Items)
			}
		})
	}
	lists.Wait()
}

// While the rows are behind, as many lists wait as may, and the next one that would have to is refused at once, and
// asked to try again in a second, whatever holds the rows up.
func TestAListThatFindsNoPlaceToWaitIsRefused(t *testing.T) {
	records, heartbeats := fixture(t, time.Now())
	for name, hold := range map[string]func(*testing.T) (r *Rows, release func()){
		"the worker makes a record's rows": func(t *testing.T) (*Rows, func()) {
			s := gated(holding(t, records, heartbeats))
			r := limited(t, s, filepath.Join(t.TempDir(), rowsFile), 2)
			requireEqual(t, r.follower, s)
			s.shut()
			write(t, s, 0, 1)
			return r, s.open
		},
		"the worker makes a type's rows again": func(t *testing.T) (*Rows, func()) {
			s := gated(holding(t, records, heartbeats))
			r := limited(t, s, filepath.Join(t.TempDir(), rowsFile), 2)
			requireEqual(t, r.follower, s)
			s.shut()
			setBeat(t, s, scannerOf(t, heartbeats, widened))
			return r, s.open
		},
		"the reader fills the file": func(t *testing.T) (*Rows, func()) {
			s := busyStore{gated(holding(t, records, heartbeats))}
			s.shut()
			r := limited(t, s, filepath.Join(t.TempDir(), rowsFile), 2)
			require.Eventually(t, func() bool { return generation(r.follower) == 1 }, testPatience, time.Millisecond)
			return r, s.open
		},
		"the reader doesn't answer": func(t *testing.T) (*Rows, func()) {
			s := busyStore{gated(holding(t, records, heartbeats))}
			r := limited(t, s, filepath.Join(t.TempDir(), rowsFile), 2)
			requireEqual(t, r.follower, s)
			r.follower.soon = 10 * time.Millisecond
			s.shut()
			return r, s.open
		},
	} {
		t.Run(name, func(t *testing.T) {
			r, release := hold(t)
			st, selector := r.REST(nil), "type="+sdkevidence.TypeSBOM
			waited := make(chan error, 2)
			for range 2 {
				go func() {
					_, _, err := listed(t, st, selector, 0, "")
					waited <- err
				}()
			}
			require.Eventually(t, func() bool { return len(r.follower.waiting) == 2 }, testPatience, time.Millisecond)

			began := time.Now()
			_, _, err := listed(t, st, selector, 0, "")
			requireRefused(t, err)
			require.Less(t, time.Since(began), testPatience/2, "it waited all the same")

			release()
			for range 2 {
				require.NoError(t, <-waited)
			}
		})
	}
}

// requireRefused checks that err is the refusal of a list that finds no place to wait: a 429 that asks to try again in
// a second.
func requireRefused(t *testing.T, err error) {
	t.Helper()
	require.True(t, apierrors.IsTooManyRequests(err), "%v", err)
	delay, ok := apierrors.SuggestsClientDelay(err)
	require.True(t, ok)
	require.Equal(t, 1, delay)
}

// A list of a type waits twice, and one whose second wait finds as many lists waiting as may is refused and asked to
// try again in a second, as at its first, never answered with a crash.
func TestAListRefusedAtItsSecondWaitAsksToTryAgain(t *testing.T) {
	records, heartbeats := fixture(t, time.Now())
	s := gated(holding(t, records, heartbeats))
	r := limited(t, s, filepath.Join(t.TempDir(), rowsFile), 1)
	requireEqual(t, r.follower, s)
	allowed := allowing(sdkevidence.TypeSBOM)
	var behind sync.Once
	// The authorizer is asked between the two waits: the rows fall behind there, and another list takes the one place.
	st := r.REST(authorizer.AuthorizerFunc(func(ctx context.Context, a authorizer.Attributes) (authorizer.Decision,
		string, error) {
		behind.Do(func() {
			s.shut()
			write(t, s, 0, 1)
			r.follower.waiting <- struct{}{}
		})
		return allowed.Authorize(ctx, a)
	}))

	_, _, err := listed(t, st, "type="+sdkevidence.TypeSBOM, 0, "")
	requireRefused(t, err)

	s.open()
	<-r.follower.waiting
	list, _, err := listed(t, st, "type="+sdkevidence.TypeSBOM, 0, "")
	require.NoError(t, err)
	require.NotEmpty(t, list.Items)
}

// listed lists the rows that selector chooses, a page of limit after token.
func listed(t *testing.T, st rest.Storage, selector string, limit int64, token string) (
	*fleetv1alpha1.EvidenceRowList, warnings, error) {
	t.Helper()
	sel, err := fields.ParseSelector(selector)
	require.NoError(t, err)
	var w warnings
	list, err := st.(rest.Lister).List(asked(t, &w), &metainternalversion.ListOptions{FieldSelector: sel, Limit: limit,
		Continue: token})
	if err != nil {
		return nil, w, err
	}
	return list.(*fleetv1alpha1.EvidenceRowList), w, nil
}

// An authorizer that fails is an internal error for a list of a type too, never a refusal.
func TestAnAuthorizerThatFailsIsAnErrorForATypeToo(t *testing.T) {
	records, heartbeats := fixture(t, time.Now())
	_, st := served(t, records, heartbeats, authorizer.AuthorizerFunc(func(context.Context, authorizer.Attributes) (
		authorizer.Decision, string, error) {
		return authorizer.DecisionNoOpinion, "", errors.New("kube-apiserver is out of reach")
	}))
	_, w, err := listed(t, st, "type="+sdkevidence.TypeSBOM, 0, "")
	require.True(t, apierrors.IsInternalError(err), "%v", err)
	require.Empty(t, w)
}

func TestATypesFields(t *testing.T) {
	now := time.Now()
	records, heartbeats := fixture(t, now)
	_, st := served(t, records, heartbeats, allowing(sdkevidence.TypeSBOM))
	var w warnings
	obj, err := st.(rest.Getter).Get(asked(t, &w), sdkevidence.TypeSBOM, &metav1.GetOptions{})
	require.NoError(t, err)
	row := obj.(*fleetv1alpha1.EvidenceRow)
	require.Equal(t, ptr.To("SBOM"), row.Title)
	// The record itself has no field of its own, so its entry is left out.
	require.Len(t, row.Lists, 3)
	require.Equal(t, ptr.To(packagesList), row.Lists[0].Each)
	require.Equal(t, fleetv1alpha1.EvidenceRowField{Path: "packages.id", Title: ptr.To("Package ID")},
		row.Lists[0].Fields[0])
	require.Equal(t, []string{packagesList, platformsList, "platforms.catalogerFailures"},
		[]string{*row.Lists[0].Each, *row.Lists[1].Each, *row.Lists[2].Each})
	require.Equal(t, itemOf(t, walked(t, records, heartbeats, now), sdkevidence.TypeSBOM), *row)

	// The record's own fields come first, without each.
	_, st = served(t, records, heartbeats, nil)
	obj, err = st.(rest.Getter).Get(asked(t, &w), sdkevidence.TypeExposure, &metav1.GetOptions{})
	require.NoError(t, err)
	exposure := obj.(*fleetv1alpha1.EvidenceRow)
	require.Nil(t, exposure.Lists[0].Each)
	require.Equal(t, "external.exposed", exposure.Lists[0].Fields[0].Path)
}

func TestATypeWithoutATable(t *testing.T) {
	now := time.Now()
	records, heartbeats := fixture(t, now)
	_, st := served(t, records, heartbeats, nil)
	var w warnings
	obj, err := st.(rest.Getter).Get(asked(t, &w), pullsType, &metav1.GetOptions{})
	require.NoError(t, err)
	row := obj.(*fleetv1alpha1.EvidenceRow)
	require.Nil(t, row.Title)
	require.Empty(t, row.Lists)

	list, _, err := listed(t, st, "type="+pullsType, 0, "")
	require.NoError(t, err)
	require.NotEmpty(t, list.Items)
	for _, r := range list.Items {
		require.Nil(t, r.Data, r.Name)
		require.Empty(t, r.Counts, r.Name)
	}
	_, _, err = listed(t, st, "type="+pullsType+",each=items", 0, "")
	require.True(t, apierrors.IsBadRequest(err), "%v", err)
	require.ErrorContains(t, err, "schema")
}

func TestTheColumnsOfAList(t *testing.T) {
	records, beats := titled(t, time.Now(), map[string][]any{aa11: {
		map[string]any{"id": "a", "label": "A", "tags": []string{"x", "y"}, "attrs": map[string]string{"b": "2", "a": "1"},
			"labels": []any{map[string]any{keyField: "team", "value": owner}, map[string]any{keyField: "tier", "value": webName}},
			"note":   "n", "count": 3},
		map[string]any{"id": "b"}}})
	_, st := served(t, records, beats, nil)
	list, _, err := listed(t, st, "type="+titledType+",each=items", 0, "")
	require.NoError(t, err)
	tbl, err := st.(rest.Lister).ConvertToTable(t.Context(), list, nil)
	require.NoError(t, err)
	heads := make([]string, 0, len(tbl.ColumnDefinitions))
	priority := map[string]int32{}
	for _, c := range tbl.ColumnDefinitions {
		heads = append(heads, c.Name)
		priority[c.Name] = c.Priority
	}
	// The record's field and then the entry's, as the schema orders them; two titles that are equal show both paths.
	require.Equal(t, []string{nameColumn, subjectColumn, resourcesColumn, stateColumn, coverageColumn, ageColumn, "Region", "items.id",
		"items.label", "items.tags", "items.attrs", "items.labels", "items.note", "items.count"}, heads)
	require.Equal(t, map[string]int32{nameColumn: 0, subjectColumn: 0, resourcesColumn: 0, stateColumn: 0, coverageColumn: 1, ageColumn: 1,
		"Region": 0, "items.id": 0, "items.label": 0, "items.tags": 1, "items.attrs": 1, "items.labels": 1,
		"items.note": 1, "items.count": 0}, priority)
	require.Equal(t, []any{"eu", "a", "A", "x,y", "a=1,b=2", "team=payments,tier=web", "n", "3"}, tbl.Rows[0].Cells[6:])
	// An entry without values has the same columns, and nothing in them.
	require.Equal(t, []any{"eu", "b", nil, nil, nil, nil, nil, nil}, tbl.Rows[1].Cells[6:])

	// A whole answer without a row has the plain columns.
	empty, _, err := listed(t, st, "type="+titledType+",each=items,subject.name=none", 0, "")
	require.NoError(t, err)
	tbl, err = st.(rest.Lister).ConvertToTable(t.Context(), empty, nil)
	require.NoError(t, err)
	require.Equal(t, nameColumn, tbl.ColumnDefinitions[0].Name)
	require.Len(t, tbl.ColumnDefinitions, 6)
}

func TestAWithheldFieldIsLeftOutForACallerWhoMayNotReadIt(t *testing.T) {
	_, beats := fixture(t, time.Now())
	table := walkedTables(beats)[sdkevidence.TypePresence]
	pathsOf := func(withheld bool) []string {
		_, lists := visible(table, withheld).described()
		var paths []string
		for _, l := range lists {
			for _, f := range l.Fields {
				paths = append(paths, f.Path)
			}
		}
		return paths
	}
	require.Contains(t, pathsOf(true), "workloads.labels")
	require.Contains(t, pathsOf(false), "workloads.name")
	require.NotContains(t, pathsOf(false), "workloads.labels")
	require.NotContains(t, pathsOf(false), "workloads.namespaceLabels")
}

func TestAnEmptyPageWithContinueHasNoColumns(t *testing.T) {
	items := map[string][]any{}
	for _, digest := range []string{aa11, bb22, cc33, dd44, ee55} {
		items[digest] = []any{}
	}
	records, beats := titled(t, time.Now(), items)
	last := slices.MaxFunc(records, func(a, b fleetv1alpha1.HubEvidence) int { return strings.Compare(a.Name, b.Name) })
	for i := range records {
		if records[i].Name == last.Name {
			raw, err := json.Marshal(map[string]any{"items": []any{map[string]any{"id": "z"}}})
			require.NoError(t, err)
			records[i].Data.Raw = raw
		}
	}
	_, st := served(t, records, beats, nil)
	page, _, err := listed(t, st, "type="+titledType+",each=items", 1, "")
	require.NoError(t, err)
	require.Empty(t, page.Items)
	require.NotEmpty(t, page.Continue)
	tbl, err := st.(rest.Lister).ConvertToTable(t.Context(), page, nil)
	require.NoError(t, err)
	require.Empty(t, tbl.ColumnDefinitions) // kubectl keeps the columns of the page before
	require.Equal(t, page.Continue, tbl.Continue)
}

// allowingRights allows alice to get evidencerows/<name>: a type's name for its rows, name/withheld for its withheld
// fields.
func allowingRights(rights ...string) authorizer.Authorizer {
	return authorizer.AuthorizerFunc(func(_ context.Context, a authorizer.Attributes) (authorizer.Decision, string,
		error) {
		right := a.GetName()
		if a.GetSubresource() != "" {
			right += "/" + a.GetSubresource()
		}
		if a.GetUser().GetName() == alice && a.GetVerb() == verbGet && a.GetResource() == resource.Resource &&
			slices.Contains(rights, right) {
			return authorizer.DecisionAllow, "", nil
		}
		return authorizer.DecisionNoOpinion, "", nil
	})
}

// owner is a label value that a withheld field holds; alice is who the tests ask as.
const (
	owner = "payments"
	alice = "alice"
)

const secretType = "com.example.secret.v1alpha1"

// secretSchema withholds a field, a list, and a field inside a JSON one.
const secretSchema = `{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","properties":{
	"region":{"type":"string"},
	"owner":{"x-vexplain-withheld":true,"type":"string"},
	"hidden":{"x-vexplain-withheld":true,"type":"array","items":{"type":"object","properties":{"id":{"type":"string"}}}},
	"items":{"type":"array","items":{"type":"object","properties":{"id":{"type":"string"},
		"secrets":{"x-vexplain-withheld":true,"type":"array","items":{"type":"object","properties":{"id":{"type":"string"}}}}}}}}}`

func TestWithheldFieldsNeedTheirRight(t *testing.T) {
	records, beats := fixture(t, time.Now())
	beats = append(beats, hubHeartbeat("secret", time.Now(), withSchema(produced(secretType, 0, imageKind), secretSchema)))
	records = append(records, hubRecord(t, "", secretType, "secret", imageRef(aa11), map[string]any{"region": "eu",
		"owner": owner, "hidden": []any{map[string]any{"id": "h1"}, map[string]any{"id": "h2"}},
		"items": []any{map[string]any{"id": "i1", "secrets": []any{map[string]any{"id": "s1"}}}}}))
	presence, sbom := sdkevidence.TypePresence, sdkevidence.TypeSBOM
	_, st := served(t, records, beats, allowingRights(presence, sbom, secretType, presence+"/withheld"))
	got := func(selector string) string {
		list, _, err := listed(t, st, selector, 0, "")
		require.NoError(t, err, selector)
		raw, err := json.Marshal(list)
		require.NoError(t, err)
		tbl, err := st.(rest.Lister).ConvertToTable(asked(t, new(warnings)), list, nil)
		require.NoError(t, err)
		cols, err := json.Marshal(tbl.ColumnDefinitions)
		require.NoError(t, err)
		return string(raw) + string(cols)
	}
	// With the right, for presence alone: labels are there.
	require.Contains(t, got("type="+presence+",each=workloads"), owner)
	require.Contains(t, got("type="+presence+",each=workloads"), "workloads.labels")
	// Without it, for another type, neither the field, the list, nor the list's count is there.
	items := got("type=" + secretType + ",each=items")
	require.Contains(t, items, "i1")
	require.Contains(t, items, "eu")
	for _, leak := range []string{owner, "owner", "hidden", "h1", "secrets", "s1"} {
		require.NotContains(t, items, leak)
		require.NotContains(t, got("type="+secretType), leak)
	}
	_, _, err := listed(t, st, "type="+secretType+",each=hidden", 0, "")
	require.True(t, apierrors.IsBadRequest(err), "%v", err)
	obj, err := st.(rest.Getter).Get(asked(t, new(warnings)), secretType, &metav1.GetOptions{})
	require.NoError(t, err)
	raw, err := json.Marshal(obj)
	require.NoError(t, err)
	require.NotContains(t, string(raw), "owner")
	require.NotContains(t, string(raw), "hidden")
	// Without the right to presence's withheld fields, labels are gone from rows, columns and lists.
	_, st = served(t, records, beats, allowingRights(presence))
	for _, selector := range []string{"type=" + presence, "type=" + presence + ",each=workloads"} {
		require.NotContains(t, got2(t, st, selector), owner)
		require.NotContains(t, got2(t, st, selector), "labels")
	}
	// An authorizer that fails on the withheld right is an internal error.
	_, st = served(t, records, beats, authorizer.AuthorizerFunc(func(_ context.Context, a authorizer.Attributes) (
		authorizer.Decision, string, error) {
		if a.GetSubresource() == "withheld" {
			return authorizer.DecisionNoOpinion, "", errors.New("out of reach")
		}
		return authorizer.DecisionAllow, "", nil
	}))
	_, _, err = listed(t, st, "type="+presence, 0, "")
	require.True(t, apierrors.IsInternalError(err), "%v", err)
}

// got2 lists the rows that selector chooses and returns them, and their table's columns, as JSON.
func got2(t *testing.T, st rest.Storage, selector string) string {
	t.Helper()
	list, _, err := listed(t, st, selector, 0, "")
	require.NoError(t, err, selector)
	tbl, err := st.(rest.Lister).ConvertToTable(asked(t, new(warnings)), list, nil)
	require.NoError(t, err)
	raw, err := json.Marshal([]any{list, tbl.ColumnDefinitions})
	require.NoError(t, err)
	return string(raw)
}
