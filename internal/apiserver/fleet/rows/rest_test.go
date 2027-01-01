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
	"testing/synctest"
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
	fleetv1beta1 "github.com/bedag/vexplain/api/fleet/v1beta1"
	"github.com/bedag/vexplain/internal/apiserver/store"
	sdkevidence "github.com/bedag/vexplain/sdk/evidence"
)

// served runs rows over a store that holds records and heartbeats until the test ends, and returns the path of their
// file and their storage, which asks a.
func served(t *testing.T, records []fleetv1beta1.HubEvidence, beats []fleetv1alpha1.CollectorHeartbeat,
	a authorizer.Authorizer) (string, rest.Storage) {
	t.Helper()
	_, path, st := servedOver(t, records, beats, a)
	return path, st
}

// servedOver is served, with the store that the rows follow.
func servedOver(t *testing.T, records []fleetv1beta1.HubEvidence, beats []fleetv1alpha1.CollectorHeartbeat,
	a authorizer.Authorizer) (store.Store, string, rest.Storage) {
	t.Helper()
	s := holding(t, records, beats)
	path := filepath.Join(t.TempDir(), rowsFile)
	return s, path, following(t, s, path).REST(a)
}

// holding returns a store that holds records and heartbeats.
func holding(t *testing.T, records []fleetv1beta1.HubEvidence, beats []fleetv1alpha1.CollectorHeartbeat) store.Store {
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

// limited is following, with maxWaiting places for the lists that have waited a second.
func limited(t *testing.T, s store.Store, path string, maxWaiting int) *Rows {
	t.Helper()
	r := New(s, Options{Path: path, MaxBytes: maxTestBytes, MaxAnswerBytes: maxTestAnswerBytes, MaxWaiting: maxWaiting,
		Grace: time.Second})
	r.follower.patience = testPatience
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
func overview(t *testing.T, st rest.Storage) (*fleetv1beta1.EvidenceRowList, warnings, error) {
	t.Helper()
	var w warnings
	list, err := st.(rest.Lister).List(asked(t, &w), &metainternalversion.ListOptions{})
	if err != nil {
		return nil, w, err
	}
	return list.(*fleetv1beta1.EvidenceRowList), w, nil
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
func itemOf(t *testing.T, list *fleetv1beta1.EvidenceRowList, evidenceType string) fleetv1beta1.EvidenceRow {
	t.Helper()
	for _, row := range list.Items {
		if row.Name == evidenceType {
			return row
		}
	}
	require.Failf(t, "no row", "of %s in %v", evidenceType, list.Items)
	return fleetv1beta1.EvidenceRow{}
}

// walked is walk's overview, without a choice.
func walked(t require.TestingT, records []fleetv1beta1.HubEvidence, beats []fleetv1alpha1.CollectorHeartbeat,
	now time.Time) *fleetv1beta1.EvidenceRowList {
	list, err := walk(records, beats, "", now)
	require.NoError(t, err)
	return list
}

func summary(current, partial, stale int32, missing *int32) *fleetv1beta1.EvidenceRowSummary {
	return &fleetv1beta1.EvidenceRowSummary{Current: ptr.To(current), Partial: ptr.To(partial), Stale: ptr.To(stale),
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

// The right to a type is asked for in the version that the request names, as the handler chain asks: an authorizer may
// go by it.
func TestTheRightToATypeIsAskedForInTheRequestsVersion(t *testing.T) {
	const version = "v1" // not the one that the rows fall back to
	records, heartbeats := fixture(t, time.Now())
	var versions []string
	_, st := served(t, records, heartbeats, authorizer.AuthorizerFunc(func(_ context.Context, a authorizer.Attributes) (
		authorizer.Decision, string, error) {
		versions = append(versions, a.GetAPIVersion())
		return authorizer.DecisionAllow, "", nil
	}))
	ctx := genericapirequest.WithRequestInfo(t.Context(), &genericapirequest.RequestInfo{APIVersion: version})
	_, err := st.(rest.Getter).Get(ctx, sdkevidence.TypeSBOM, &metav1.GetOptions{})
	require.NoError(t, err)
	require.Equal(t, []string{version, version}, versions) // for the type, and for its withheld fields
}

func TestAType(t *testing.T) {
	now := time.Now()
	records, heartbeats := fixture(t, now)
	_, st := served(t, records, heartbeats, allowing(sdkevidence.TypeSBOM, "com.example.none"))
	var w warnings
	row, err := st.(rest.Getter).Get(asked(t, &w), sdkevidence.TypeSBOM, &metav1.GetOptions{})
	require.NoError(t, err)
	require.Equal(t, itemOf(t, walked(t, records, heartbeats, now), sdkevidence.TypeSBOM),
		*row.(*fleetv1beta1.EvidenceRow))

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
	require.Equal(t, []string{nameColumn, "Each", "Subjects", string(fleetv1beta1.EvidenceCurrent),
		string(fleetv1beta1.EvidencePartial), string(fleetv1beta1.EvidenceStale),
		string(fleetv1beta1.EvidenceMissing)}, names)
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
		{FieldSelector: fields.OneTermEqualSelector("state", string(fleetv1beta1.EvidenceMissing))},
		{FieldSelector: fields.OneTermNotEqualSelector("resource.namespace", teamA)},
	} {
		var w warnings
		_, err := st.(rest.Lister).List(asked(t, &w), options)
		require.True(t, apierrors.IsBadRequest(err), "%v", err)
	}
}

// burst begins n lists of the SBOMs' rows at once, and returns where each sends its error.
func burst(t *testing.T, r *Rows, n int) <-chan error {
	st, ended := r.REST(nil), make(chan error, n)
	for range n {
		go func() {
			_, _, err := listed(t, st, "type="+sdkevidence.TypeSBOM, 0, "")
			ended <- err
		}()
	}
	return ended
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

// A list that needn't wait takes no place: while other lists hold every one, as many as the server lets in at once are
// answered.
func TestUpToDateRowsRefuseNoList(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		records, heartbeats := fixture(t, time.Now())
		r := limited(t, holding(t, records, heartbeats), filepath.Join(t.TempDir(), rowsFile), 1)
		synctest.Wait() // the rows and their indexes are made
		r.follower.waiting <- struct{}{}
		lists := burst(t, r, 16)
		for range 16 {
			require.NoError(t, <-lists)
		}

		// Nor while another type's index can't be made, which may stay so for long.
		r.follower.mu.Lock()
		r.follower.indexedFile = 0
		r.follower.mu.Unlock()
		lists = burst(t, r, 16)
		for range 16 {
			require.NoError(t, <-lists)
		}
		r.follower.mu.Lock()
		defer r.follower.mu.Unlock()
		require.Zero(t, r.follower.indexedFile, "the worker made nothing meanwhile")
	})
}

// A list needs a place once it has waited a second, for the reader's answer or for the rows. Before that none is
// refused, however many wait, and then as many wait on as there are places.
func TestAListNeedsAPlaceOnceItHasWaitedASecond(t *testing.T) {
	for name, held := range map[string]func(*gatedStore) store.Store{
		"for the rows":            func(s *gatedStore) store.Store { return s },
		"for the reader's answer": func(s *gatedStore) store.Store { return busyStore{s} },
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				records, heartbeats := fixture(t, time.Now())
				s := gated(holding(t, records, heartbeats))
				r := limited(t, held(s), filepath.Join(t.TempDir(), rowsFile), 8)
				synctest.Wait()
				s.shut()
				write(t, s, 0, 1)

				lists := burst(t, r, 20)
				time.Sleep(time.Second - time.Nanosecond)
				synctest.Wait()
				require.Empty(t, lists, "a list ended before it had waited a second")
				time.Sleep(time.Nanosecond)
				synctest.Wait()
				require.Len(t, lists, 12)
				for range 12 {
					requireRefused(t, <-lists)
				}

				s.open()
				for range 8 {
					require.NoError(t, <-lists)
				}
				require.Empty(t, r.follower.waiting, "a list kept its place")
			})
		})
	}
}

// What a list waits adds up: for the reader's answer, for the rows, and for its type's once it knows its type.
func TestWhatAListWaitsAddsUp(t *testing.T) {
	t.Run("for the reader's answer and the rows", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			records, heartbeats := fixture(t, time.Now())
			worker := gated(holding(t, records, heartbeats))
			reader := gated(worker)
			r := limited(t, busyStore{reader}, filepath.Join(t.TempDir(), rowsFile), 1)
			synctest.Wait()
			r.follower.waiting <- struct{}{}
			worker.shut()
			write(t, worker, 0, 1)
			reader.shut()
			time.AfterFunc(600*time.Millisecond, reader.open)

			began := time.Now()
			_, _, err := listed(t, r.REST(nil), "type="+sdkevidence.TypeSBOM, 0, "")
			requireRefused(t, err)
			require.Equal(t, time.Second, time.Since(began))
		})
	})
	t.Run("before its type is known and after", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			records, heartbeats := fixture(t, time.Now())
			s := gated(holding(t, records, heartbeats))
			r := limited(t, s, filepath.Join(t.TempDir(), rowsFile), 1)
			synctest.Wait()
			s.shut()
			write(t, s, 0, 1)
			time.AfterFunc(600*time.Millisecond, s.open)
			allowed := allowing(sdkevidence.TypeSBOM)
			var between sync.Once
			// The authorizer is asked between the list's two waits. The time that it takes is none of them.
			st := r.REST(authorizer.AuthorizerFunc(func(ctx context.Context, a authorizer.Attributes) (
				authorizer.Decision, string, error) {
				between.Do(func() {
					time.Sleep(time.Hour)
					s.shut()
					write(t, s, 1, 1)
					r.follower.waiting <- struct{}{}
				})
				return allowed.Authorize(ctx, a)
			}))

			began := time.Now()
			_, _, err := listed(t, st, "type="+sdkevidence.TypeSBOM, 0, "")
			requireRefused(t, err)
			require.Equal(t, time.Hour+time.Second, time.Since(began))

			s.open()
			<-r.follower.waiting
			list, _, err := listed(t, st, "type="+sdkevidence.TypeSBOM, 0, "")
			require.NoError(t, err)
			require.NotEmpty(t, list.Items)
		})
	})
}

// A list that took a place keeps it for all its waits, so that no other list can take it away once its rows are there,
// and leaves it before it is answered.
func TestAListKeepsItsPlaceUntilItHasItsRows(t *testing.T) {
	for name, tc := range map[string]struct {
		selector string
		held     int // when the authorizer is asked
	}{
		"of a type, between its waits":       {"type=" + sdkevidence.TypeSBOM, 1},
		"of the types, while it is answered": {"", 0},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				records, heartbeats := fixture(t, time.Now())
				s := gated(holding(t, records, heartbeats))
				r := limited(t, s, filepath.Join(t.TempDir(), rowsFile), 1)
				synctest.Wait()
				s.shut()
				write(t, s, 0, 1)
				time.AfterFunc(1500*time.Millisecond, s.open)
				allowed, asked := allowing(sdkevidence.TypeSBOM), 0
				st := r.REST(authorizer.AuthorizerFunc(func(ctx context.Context, a authorizer.Attributes) (
					authorizer.Decision, string, error) {
					asked++
					assert.Len(t, r.follower.waiting, tc.held)
					return allowed.Authorize(ctx, a)
				}))
				_, _, err := listed(t, st, tc.selector, 0, "")
				require.NoError(t, err)
				require.NotZero(t, asked)
				require.Empty(t, r.follower.waiting, "the list kept its place")
			})
		})
	}
}

// While the rows are being made, a list that has to wait needs a place at once: with eight of them taken, the ninth
// list is refused before any time passes.
func TestAListNeedsAPlaceAtOnceWhileTheRowsAreMade(t *testing.T) {
	// behind holds a record back, and then sets the follower's state.
	behind := func(set func(*follower)) func(*testing.T, *Rows, store.Store, []fleetv1alpha1.CollectorHeartbeat) {
		return func(t *testing.T, r *Rows, s store.Store, _ []fleetv1alpha1.CollectorHeartbeat) {
			write(t, s, 0, 1)
			synctest.Wait() // the worker has taken the record
			r.follower.mu.Lock()
			defer r.follower.mu.Unlock()
			set(r.follower)
		}
	}
	for name, tc := range map[string]struct {
		held  func(*gatedStore) store.Store
		after func(*testing.T, *Rows, store.Store, []fleetv1alpha1.CollectorHeartbeat) // nil: made from nothing
	}{
		"from nothing, while the reader lists the evidence": {
			held: func(s *gatedStore) store.Store { return busyStore{s} },
		},
		"from nothing, while the worker makes them": {
			held: func(s *gatedStore) store.Store { return s },
		},
		"of one type, once its fields changed": {
			held: func(s *gatedStore) store.Store { return s },
			after: func(t *testing.T, _ *Rows, s store.Store, beats []fleetv1alpha1.CollectorHeartbeat) {
				setBeat(t, s, scannerOf(t, beats, widened))
			},
		},
		"of one type, while a record waits too": {
			held: func(s *gatedStore) store.Store { return s },
			after: func(t *testing.T, _ *Rows, s store.Store, beats []fleetv1alpha1.CollectorHeartbeat) {
				setBeat(t, s, scannerOf(t, beats, widened))
				write(t, s, 0, 1)
			},
		},
		"without their indexes yet, while a record waits": {
			held:  func(s *gatedStore) store.Store { return s },
			after: behind(func(f *follower) { f.indexedFile = 0 }),
		},
		"anew, while the reader lists the evidence again": {
			held:  func(s *gatedStore) store.Store { return s },
			after: behind(func(f *follower) { f.listed = false }),
		},
		"anew, while the worker makes what the reader found missing": {
			held:  func(s *gatedStore) store.Store { return s },
			after: behind(func(f *follower) { f.listedSeq = f.seq }),
		},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				records, heartbeats := fixture(t, time.Now())
				s := gated(holding(t, records, heartbeats))
				if tc.after == nil {
					s.shut()
				}
				r := limited(t, tc.held(s), filepath.Join(t.TempDir(), rowsFile), 8)
				synctest.Wait()
				if tc.after != nil {
					s.shut()
					tc.after(t, r, s, heartbeats)
				}

				lists := burst(t, r, 8)
				synctest.Wait()
				require.Empty(t, lists, "a list needn't wait")
				began := time.Now()
				_, _, err := listed(t, r.REST(nil), "type="+sdkevidence.TypeSBOM, 0, "")
				requireRefused(t, err)
				require.Zero(t, time.Since(began))

				s.open()
				for range 8 {
					require.NoError(t, <-lists)
				}
			})
		})
	}
}

// listed lists the rows that selector chooses, a page of limit after token.
func listed(t *testing.T, st rest.Storage, selector string, limit int64, token string) (
	*fleetv1beta1.EvidenceRowList, warnings, error) {
	t.Helper()
	sel, err := fields.ParseSelector(selector)
	require.NoError(t, err)
	var w warnings
	list, err := st.(rest.Lister).List(asked(t, &w), &metainternalversion.ListOptions{FieldSelector: sel, Limit: limit,
		Continue: token})
	if err != nil {
		return nil, w, err
	}
	return list.(*fleetv1beta1.EvidenceRowList), w, nil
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
	row := obj.(*fleetv1beta1.EvidenceRow)
	require.Equal(t, ptr.To("SBOM"), row.Title)
	// The record itself has no field of its own, so its entry is left out.
	require.Len(t, row.Lists, 3)
	require.Equal(t, ptr.To(packagesList), row.Lists[0].Each)
	require.Equal(t, fleetv1beta1.EvidenceRowField{Path: "packages.id", Title: ptr.To("Package ID")},
		row.Lists[0].Fields[0])
	require.Equal(t, []string{packagesList, platformsList, "platforms.catalogerFailures"},
		[]string{*row.Lists[0].Each, *row.Lists[1].Each, *row.Lists[2].Each})
	require.Equal(t, itemOf(t, walked(t, records, heartbeats, now), sdkevidence.TypeSBOM), *row)

	// The record's own fields come first, without each.
	_, st = served(t, records, heartbeats, nil)
	obj, err = st.(rest.Getter).Get(asked(t, &w), sdkevidence.TypeExposure, &metav1.GetOptions{})
	require.NoError(t, err)
	exposure := obj.(*fleetv1beta1.EvidenceRow)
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
	row := obj.(*fleetv1beta1.EvidenceRow)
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
	last := slices.MaxFunc(records, func(a, b fleetv1beta1.HubEvidence) int { return strings.Compare(a.Name, b.Name) })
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

// columnsAndCells are the table of list as a request with selector gets it: its columns' names and its rows' cells
// after the name.
func columnsAndCells(t *testing.T, st rest.Storage, selector string,
	list *fleetv1beta1.EvidenceRowList) ([]string, [][]any) {
	t.Helper()
	ctx := genericapirequest.WithRequestInfo(t.Context(), &genericapirequest.RequestInfo{FieldSelector: selector})
	tbl, err := st.(rest.Lister).ConvertToTable(ctx, list, nil)
	require.NoError(t, err)
	heads := make([]string, 0, len(tbl.ColumnDefinitions))
	for _, c := range tbl.ColumnDefinitions {
		heads = append(heads, c.Name)
	}
	cells := make([][]any, 0, len(tbl.Rows))
	for _, row := range tbl.Rows {
		cells = append(cells, row.Cells[1:])
	}
	return heads, cells
}

func TestTheTableOfValues(t *testing.T) {
	records, beats := searched(t, time.Now())
	_, st := served(t, records, beats, nil)
	selector := "type=" + sdkevidence.TypeSBOM + ",each=packages,by=packages.name,by=packages.type"
	heads, cells := columnsAndCells(t, st, selector, rowsOf(t, st, selector))
	require.Equal(t, []string{nameColumn, subjectsColumn, "Package", "Type", valuesColumn}, heads)
	require.Equal(t, []any{int32(3), log4jCore, javaArchive,
		"packages.modularityLabel=0,packages.purl=0,packages.version=1"}, cells[0])
}

func TestTheColumnsOfValues(t *testing.T) {
	records, beats := titled(t, time.Now(), map[string][]any{
		aa11: {map[string]any{"id": "a", "label": "A", "note": "n", countField: 3}},
		bb22: {map[string]any{"id": "b"}},
		cc33: {map[string]any{"id": "c"}},
	})
	_, st := served(t, records, beats, nil)
	const items = "type=" + titledType + ",each=items,"

	// Two titles that are equal show both paths, in the order of the paths however the selector writes them.
	both := items + "by==items.label,by=items.id" // the parser puts the term with == first
	heads, cells := columnsAndCells(t, st, both, rowsOf(t, st, both))
	require.Equal(t, []string{nameColumn, subjectsColumn, itemsID, itemsLabel, valuesColumn}, heads)
	require.Equal(t, []any{int32(1), "a", "A", "items.count=1"}, cells[0])

	// The first row has no value, and a number is written as the records' table writes it.
	counts := items + "by=items.count"
	heads, cells = columnsAndCells(t, st, counts, rowsOf(t, st, counts))
	require.Equal(t, []string{nameColumn, subjectsColumn, fieldState, valuesColumn}, heads)
	require.Equal(t, [][]any{{int32(2), nil, "items.id=2,items.label=0"}, {int32(1), "3", "items.id=1,items.label=1"}},
		cells)

	// A page without a row has the same columns, also where more pages follow.
	none := counts + ",subject.name=none"
	empty := rowsOf(t, st, none)
	require.Empty(t, empty.Items)
	empty.Continue = "more"
	heads, _ = columnsAndCells(t, st, none, empty)
	require.Equal(t, []string{nameColumn, subjectsColumn, fieldState, valuesColumn}, heads)

	// What is counted by shows without -o wide, even where the schema moves it there; nothing to count is nothing.
	all := items + "by=items.count,by=items.id,by=items.label,by=items.note"
	list := rowsOf(t, st, all)
	ctx := genericapirequest.WithRequestInfo(t.Context(), &genericapirequest.RequestInfo{FieldSelector: all})
	tbl, err := st.(rest.Lister).ConvertToTable(ctx, list, nil)
	require.NoError(t, err)
	for _, c := range tbl.ColumnDefinitions {
		require.Zero(t, c.Priority, c.Name)
	}
	require.Nil(t, tbl.Rows[0].Cells[len(tbl.ColumnDefinitions)-1])

	// Without a selector that says what was counted, the table is the one of a request that nothing is known of.
	tbl, err = st.(rest.Lister).ConvertToTable(t.Context(), list, nil)
	require.NoError(t, err)
	unasked := make([]string, 0, len(tbl.ColumnDefinitions))
	for _, c := range tbl.ColumnDefinitions {
		unasked = append(unasked, c.Name)
	}
	for _, selector := range []string{"", "by"} {
		heads, _ = columnsAndCells(t, st, selector, list)
		require.Equal(t, unasked, heads, selector)
	}

	// A list of records keeps its columns, its wide ones too.
	entries := rowsOf(t, st, "type="+titledType+",each=items")
	heads, _ = columnsAndCells(t, st, items+"subject.name="+aa11, entries)
	plain, err := st.(rest.Lister).ConvertToTable(t.Context(), entries, nil)
	require.NoError(t, err)
	require.Len(t, heads, len(plain.ColumnDefinitions))
	require.Contains(t, heads, "items.note")
}
