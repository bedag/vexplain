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
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/component-base/metrics/legacyregistry"
	"k8s.io/utils/ptr"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/apiserver/sqlstore"
	"github.com/bedag/vexplain/internal/apiserver/store"
	"github.com/bedag/vexplain/internal/playbook"
	sdkevidence "github.com/bedag/vexplain/sdk/evidence"
)

const (
	rowsFile     = "rows.db"
	maxTestBytes = 1 << 30
	// maxTestAnswerBytes is the bound of the rows' answers in the tests, as the server's default.
	maxTestAnswerBytes = 4 << 20
	// testPatience is the patience of the tests' followers, whose waits must succeed: a slow runner under the race
	// detector may take longer than the 3 seconds of the hub's. A test of a wait that times out sets a short one.
	testPatience = time.Minute
)

var storeOptions = store.Options{History: 100, Buffer: 100}

// packagesSchema reads the data of evidenceOf's records.
const packagesSchema = `{"type": "object", "properties": {"packages": {"type": "array", "items": {"type": "object",
	"properties": {"name": {"type": "string"}, "version": {"type": "string"}}}}}}`

const ff66 = "sha256:ff66"

// eachStore runs test over a store in memory and over one in SQLite, each with opts.
func eachStore(t *testing.T, opts store.Options, test func(t *testing.T, s store.Store)) {
	t.Run("memory", func(t *testing.T) { test(t, store.NewMemory(opts)) })
	t.Run("sqlite", func(t *testing.T) {
		s, err := sqlstore.OpenSQLite(t.Context(), filepath.Join(t.TempDir(), "store.db"), opts)
		require.NoError(t, err)
		t.Cleanup(func() { _ = s.Close() })
		test(t, s)
	})
}

// gatedStore is a store whose Get waits while its gate is shut, and that counts the Gets of each name.
type gatedStore struct {
	store.Store
	mu   sync.Mutex
	gate chan struct{} // closed while it is open
	gets map[string]int
}

func gated(s store.Store) *gatedStore {
	g := &gatedStore{Store: s, gate: make(chan struct{}), gets: map[string]int{}}
	close(g.gate)
	return g
}

func (g *gatedStore) shut() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.gate = make(chan struct{})
}

func (g *gatedStore) open() {
	g.mu.Lock()
	defer g.mu.Unlock()
	close(g.gate)
}

// pass waits while the gate is shut.
func (g *gatedStore) pass(ctx context.Context) error {
	g.mu.Lock()
	gate := g.gate
	g.mu.Unlock()
	select {
	case <-gate:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (g *gatedStore) Get(ctx context.Context, key store.Key) (store.Object, error) {
	g.mu.Lock()
	g.gets[key.Name]++
	g.mu.Unlock()
	if err := g.pass(ctx); err != nil {
		return store.Object{}, err
	}
	return g.Store.Get(ctx, key)
}

// counted returns a copy of the counts, which its Gets go on changing.
func (g *gatedStore) counted() map[string]int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return maps.Clone(g.gets)
}

// busyStore is a gatedStore whose lists and version wait at its gate too, which keeps the follower's reader from
// answering.
type busyStore struct{ *gatedStore }

func (b busyStore) CurrentVersion(ctx context.Context) (uint64, error) {
	if err := b.pass(ctx); err != nil {
		return 0, err
	}
	return b.gatedStore.CurrentVersion(ctx)
}

func (b busyStore) List(ctx context.Context, resource schema.GroupResource, opts store.ListOptions) (store.ListResult,
	error) {
	if err := b.pass(ctx); err != nil {
		return store.ListResult{}, err
	}
	return b.gatedStore.List(ctx, resource, opts)
}

// newTestFollower returns a follower of s on the file at path, with testPatience, which it doesn't start.
func newTestFollower(s store.Store, path string, maxBytes int64) *follower {
	f := newFollower(s, func(ctx context.Context) (*file, error) {
		return openFile(ctx, path, maxBytes, testMadeBy)
	}, newDeclarations())
	f.patience = testPatience
	return f
}

// start runs f until the test ends, or until the function that it returns is called.
func start(t *testing.T, f *follower) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.run(ctx)
	}()
	stop = func() {
		cancel()
		<-done
	}
	t.Cleanup(stop)
	return stop
}

func follow(t *testing.T, s store.Store, path string) *follower {
	t.Helper()
	f := newTestFollower(s, path, maxTestBytes)
	start(t, f)
	return f
}

// evidenceOf returns the HubEvidence of the n-th image, used by resources deployments, with data that the rows step
// over.
func evidenceOf(n, resources int) *fleetv1alpha1.HubEvidence {
	e := &fleetv1alpha1.HubEvidence{Cluster: ptr.To(clusterA), Type: sbomType, Source: scanner,
		Time: metav1.NewTime(time.Date(2026, 12, 18, 10, 0, n, 0, time.UTC)), CoveragePercent: ptr.To[int32](50),
		Subject: fleetv1alpha1.ObjectRef{Cluster: ptr.To(clusterA), Group: ptr.To(imageGK.Group), Kind: imageGK.Kind,
			Name: fmt.Sprintf("sha256:%064d", n)}}
	for i := range resources {
		e.Resources = append(e.Resources, fleetv1alpha1.ObjectRef{Cluster: ptr.To(clusterA),
			Group: ptr.To(deploymentGK.Group), Kind: deploymentGK.Kind, Namespace: ptr.To("team-a"),
			Name: fmt.Sprintf("shop-%d-%d", n, i)})
	}
	e.Data.Raw = []byte(`{"packages":[{"name":"log4j-core","version":"2.14.1"}]}`)
	e.Identify()
	return e
}

func objectOf(t *testing.T, e *fleetv1alpha1.HubEvidence) store.Object {
	t.Helper()
	data, err := json.Marshal(e)
	require.NoError(t, err)
	return store.Object{Key: store.Key{Resource: evidence, Name: e.Name}, Data: data}
}

// write creates the evidence of the n-th image, or updates it, and returns its name and version.
func write(t *testing.T, s store.Store, n, resources int) (string, uint64) {
	t.Helper()
	o := objectOf(t, evidenceOf(n, resources))
	stored, err := s.Update(t.Context(), o)
	if errors.Is(err, store.ErrNotFound) {
		stored, err = s.Create(t.Context(), o)
	}
	require.NoError(t, err)
	return o.Name, stored.ResourceVersion
}

func deleteEvidence(t *testing.T, s store.Store, n int) {
	t.Helper()
	_, err := s.Delete(t.Context(), store.Key{Resource: evidence, Name: evidenceOf(n, 0).Name}, 0)
	require.NoError(t, err)
}

func inStore(t *testing.T, s store.Store) map[string]uint64 {
	t.Helper()
	res, err := s.List(t.Context(), evidence, store.ListOptions{})
	require.NoError(t, err)
	versions := map[string]uint64{}
	for _, o := range res.Objects {
		versions[o.Name] = o.ResourceVersion
	}
	return versions
}

func inSnapshot(t *testing.T, tx *sql.Tx) map[string]uint64 {
	t.Helper()
	versions := map[string]uint64{}
	for name, r := range held(t, tx) {
		versions[name] = r.version
	}
	return versions
}

// requireEqual waits once and checks that the snapshot holds what s holds.
func requireEqual(t *testing.T, f *follower, s store.Store) {
	t.Helper()
	tx, err := f.wait(t.Context())
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	require.Equal(t, inStore(t, s), inSnapshot(t, tx))
}

// eventuallyEqual waits, again as a client does after a Timeout, until the snapshot holds what s holds.
func eventuallyEqual(t *testing.T, f *follower, s store.Store) {
	t.Helper()
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		tx, err := f.wait(t.Context())
		if !assert.NoError(c, err) {
			return
		}
		defer func() { _ = tx.Rollback() }()
		assert.Equal(c, inStore(t, s), inSnapshot(t, tx))
	}, testPatience, 100*time.Millisecond)
}

func TestTheRowsFollowTheEvidence(t *testing.T) {
	eachStore(t, storeOptions, func(t *testing.T, s store.Store) {
		for n := range 3 {
			write(t, s, n, 2) // before the start
		}
		f := follow(t, s, filepath.Join(t.TempDir(), rowsFile))
		for n := 3; n < 8; n++ {
			write(t, s, n, 1)
		}
		write(t, s, 1, 3)
		write(t, s, 4, 0)
		deleteEvidence(t, s, 2)
		deleteEvidence(t, s, 6)
		requireEqual(t, f, s)

		tx, err := f.wait(t.Context())
		require.NoError(t, err)
		e := evidenceOf(1, 3)
		r := held(t, tx)[e.Name]
		require.NoError(t, tx.Rollback())
		require.Equal(t, sbomType, r.evidenceType)
		require.Equal(t, scanner, r.source)
		require.Equal(t, clusterA, r.cluster)
		require.True(t, e.Time.Time.Equal(r.made))
		require.Equal(t, ptr.To[int32](50), r.coverage)
		require.Equal(t, image(e.Subject.Name), r.subject)
		require.Equal(t, []string{"shop-1-0", "shop-1-1", "shop-1-2"},
			[]string{r.resources[0].Name, r.resources[1].Name, r.resources[2].Name})

		deleteEvidence(t, s, 0)
		write(t, s, 8, 1)
		write(t, s, 3, 2)
		requireEqual(t, f, s)
	})
}

func TestAListHoldsWhatWasWrittenBeforeIt(t *testing.T) {
	eachStore(t, storeOptions, func(t *testing.T, s store.Store) {
		f := follow(t, s, filepath.Join(t.TempDir(), rowsFile))
		var stop atomic.Bool
		other := make(chan struct{})
		go func() {
			defer close(other)
			for i := 0; !stop.Load(); i++ {
				o := objectOf(t, evidenceOf(100+i%3, 1))
				if _, err := s.Update(context.Background(), o); errors.Is(err, store.ErrNotFound) {
					_, _ = s.Create(context.Background(), o)
				}
			}
		}()
		defer func() {
			stop.Store(true)
			<-other
		}()
		for round := range 300 {
			name, version := write(t, s, 0, round%3)
			tx, err := f.wait(t.Context())
			require.NoError(t, err, "round %d", round)
			got := inSnapshot(t, tx)[name]
			require.NoError(t, tx.Rollback())
			require.GreaterOrEqual(t, got, version, "round %d", round)
		}
	})
}

func TestAStartMakesOnlyWhatDiffers(t *testing.T) {
	eachStore(t, storeOptions, func(t *testing.T, s store.Store) {
		path := filepath.Join(t.TempDir(), rowsFile)
		setBeat(t, s, beat(clusterA, scanner, time.Now(), []configv1alpha1.ProducedType{withSchema(
			produced(sbomType, 0, imageKind), packagesSchema)}))
		for n := range 10 {
			write(t, s, n, 1)
		}
		first := newTestFollower(s, path, maxTestBytes)
		stop := start(t, first)
		requireEqual(t, first, s)
		stop()

		changed, _ := write(t, s, 1, 2)
		created, _ := write(t, s, 10, 1)
		deleteEvidence(t, s, 3)
		counting := gated(s)
		f := follow(t, counting, path)
		requireEqual(t, f, s)
		require.Equal(t, map[string]int{changed: 1, created: 1}, counting.counted())

		d, _ := f.decl.of(sbomType)
		tx, err := f.wait(t.Context(), d)
		require.NoError(t, err)
		defer func() { _ = tx.Rollback() }()
		packages := rowsIn(t, tx, d, "packages")
		require.Len(t, packages, 10)
		for name := range inStore(t, s) {
			require.Len(t, packages[name], 1, name)
			require.Equal(t, `"log4j-core"`, cell(t, d.table, packages[name][0], "packages.name"))
		}
	})
}

func TestAClosedWatchIsTakenUpAgain(t *testing.T) {
	eachStore(t, store.Options{History: 1, Buffer: 1}, func(t *testing.T, s store.Store) {
		f := follow(t, s, filepath.Join(t.TempDir(), rowsFile))
		requireEqual(t, f, s)
		for i := range 200 {
			write(t, s, i%50, i%3)
		}
		requireEqual(t, f, s)
	})
}

// settled waits until f has every index that its file lacked, and so its worker waits for the next change.
func settled(t *testing.T, f *follower) {
	t.Helper()
	require.Eventually(t, func() bool {
		f.mu.Lock()
		defer f.mu.Unlock()
		_, version := f.decl.shapes()
		return f.indexedFile == f.gen && f.indexedDecl == version
	}, 10*time.Second, 10*time.Millisecond)
}

// corrupt overwrites all of the file at path but its first 4 KiB, once its log is in it.
func corrupt(t *testing.T, path string) {
	t.Helper()
	corruptAfter(t, path, 1)
}

// corruptAfter overwrites every page of the file at path after its first pages, once its log is in it.
func corruptAfter(t *testing.T, path string, pages int64) {
	t.Helper()
	if f := running.Load(); f != nil { // one that made indexes would hold the log, and meet the break first
		settled(t, f)
	}
	db, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	var busy, logged, moved int
	require.NoError(t, db.QueryRowContext(t.Context(), `PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &logged, &moved))
	require.NoError(t, db.Close())
	require.Zero(t, busy)
	info, err := os.Stat(path)
	require.NoError(t, err)
	require.Greater(t, info.Size(), int64(4*pageSize))
	garbage := make([]byte, info.Size()-pages*pageSize)
	for i := range garbage {
		garbage[i] = 0xa5
	}
	fd, err := os.OpenFile(path, os.O_WRONLY, 0)
	require.NoError(t, err)
	_, err = fd.WriteAt(garbage, pages*pageSize)
	require.NoError(t, err)
	require.NoError(t, fd.Close())
}

func generation(f *follower) uint64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.gen
}

func TestAFileThatBreaksLaterIsMadeAnew(t *testing.T) {
	eachStore(t, storeOptions, func(t *testing.T, s store.Store) {
		path := filepath.Join(t.TempDir(), rowsFile)
		for n := range 40 {
			write(t, s, n, 20)
		}
		f := follow(t, s, path)
		requireEqual(t, f, s)

		// The worker learns of it, when it makes a changed record.
		before := generation(f)
		corrupt(t, path)
		write(t, s, 1, 3)
		eventuallyEqual(t, f, s)
		require.Greater(t, generation(f), before)

		// A reader learns of it, and tells the follower.
		before = generation(f)
		corrupt(t, path)
		db, err := sql.Open("sqlite", path)
		require.NoError(t, err)
		var n int
		err = db.QueryRowContext(t.Context(), `SELECT count(*) FROM resources`).Scan(&n)
		require.NoError(t, db.Close())
		require.True(t, broken(err), "%v", err)
		require.True(t, apierrors.IsTimeout(f.failed(err)))
		write(t, s, 2, 3)
		eventuallyEqual(t, f, s)
		require.Greater(t, generation(f), before)

		other := errors.New("not the file's")
		require.Equal(t, other, f.failed(other))
	})
}

func TestAWaitGivesUp(t *testing.T) {
	eachStore(t, storeOptions, func(t *testing.T, s store.Store) {
		hanging := gated(s)
		hanging.shut()
		f := newTestFollower(hanging, filepath.Join(t.TempDir(), rowsFile), maxTestBytes)
		f.patience = 50 * time.Millisecond
		start(t, f)
		write(t, s, 0, 1)
		write(t, s, 1, 1)
		// The follower has noted both, and the shut store holds them back, so the count that the wait says is fixed.
		require.Eventually(t, func() bool {
			waiting, _ := f.behind()
			return waiting == 2
		}, testPatience, 10*time.Millisecond)

		began := time.Now()
		_, err := f.wait(t.Context())
		require.Less(t, time.Since(began), time.Second)
		require.True(t, apierrors.IsTimeout(err), "%v", err)
		var status apierrors.APIStatus
		require.ErrorAs(t, err, &status)
		require.Equal(t, int32(1), status.Status().Details.RetryAfterSeconds)
		require.ErrorContains(t, err, "wait for 2 of the hub's records")
	})
}

// Evidence and results never wait for the rows: nothing of the rows takes a lock of the store, and the store's feed
// never waits for the follower. So writes end while the follower can take nothing in, and while the rows' file is full;
// a write that waited for either would never end, and the test would time out.
func TestWritesNeverWaitForTheRows(t *testing.T) {
	eachStore(t, storeOptions, func(t *testing.T, s store.Store) {
		// A list holds a snapshot of the file, another connection its write lock, and the follower's mutex is held, so
		// that its reader notes no change and its worker makes no row.
		path := filepath.Join(t.TempDir(), rowsFile)
		f := newTestFollower(s, path, maxTestBytes)
		start(t, f)
		requireEqual(t, f, s)
		settled(t, f)
		// The short patience is for the wait that times out below, not for the file's opening, which a busy machine
		// slows; wait alone reads it.
		f.patience = 200 * time.Millisecond
		snapshot, err := f.wait(t.Context())
		require.NoError(t, err)
		db, err := sql.Open("sqlite", "file:"+path+"?_txlock=immediate")
		require.NoError(t, err)
		defer func() { _ = db.Close() }()
		lock, err := db.BeginTx(t.Context(), nil)
		require.NoError(t, err)
		func() {
			f.mu.Lock()
			defer f.mu.Unlock()
			for n := range storeOptions.History + 2*storeOptions.Buffer { // past what the reader's watch holds
				write(t, s, n, 1)
			}
		}()
		_, err = f.wait(t.Context())
		require.True(t, apierrors.IsTimeout(err), "%v", err)
		require.NoError(t, snapshot.Rollback())
		require.NoError(t, lock.Rollback())
		f.patience = testPatience
		eventuallyEqual(t, f, s)

		// The file is full. A wait that waited out its patience would answer a Timeout: a long patience shows that a
		// full file is said as soon as the follower finds it.
		f = newTestFollower(s, filepath.Join(t.TempDir(), rowsFile), 32*pageSize)
		f.patience = time.Minute
		start(t, f)
		for n := range 100 {
			write(t, s, n, 30)
		}
		_, err = f.wait(t.Context())
		require.True(t, apierrors.IsServiceUnavailable(err), "%v", err)
		require.ErrorContains(t, err, "--rows-max-bytes")
	})
}

// scrape returns the rows' two numbers, as Prometheus reads them.
func scrape(t require.TestingT) (missing, upToDate float64) {
	families, err := legacyregistry.DefaultGatherer.Gather()
	require.NoError(t, err)
	var found int
	for _, family := range families {
		switch family.GetName() {
		case "vexplain_rows_missing_records":
			missing = family.GetMetric()[0].GetGauge().GetValue()
			found++
		case "vexplain_up_to_date_timestamp_seconds":
			m := family.GetMetric()[0]
			require.Equal(t, []*dto.LabelPair{{Name: ptr.To("part"), Value: ptr.To("rows")}}, m.GetLabel())
			upToDate = m.GetGauge().GetValue()
			found++
		}
	}
	require.Equal(t, 2, found)
	return missing, upToDate
}

func seconds(t time.Time) float64 { return float64(t.Unix()) }

func TestTheNumbersForPrometheus(t *testing.T) {
	s := gated(store.NewMemory(storeOptions))
	write(t, s, 0, 1)
	s.shut()
	began := time.Now()
	f := newTestFollower(s, filepath.Join(t.TempDir(), rowsFile), maxTestBytes)
	made := time.Now()
	start(t, f)

	// Before the first fill is done.
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		missing, _ := scrape(c)
		assert.Equal(c, 1.0, missing)
	}, 5*time.Second, 10*time.Millisecond)
	_, upToDate := scrape(t)
	require.GreaterOrEqual(t, upToDate, seconds(began))
	require.LessOrEqual(t, upToDate, seconds(made))

	s.open()
	requireEqual(t, f, s)
	scraped := time.Now()
	missing, upToDate := scrape(t)
	require.Zero(t, missing)
	require.GreaterOrEqual(t, upToDate, seconds(scraped))
	require.LessOrEqual(t, upToDate, seconds(time.Now()))

	s.shut()
	written := time.Now()
	write(t, s, 1, 1)
	write(t, s, 2, 1)
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		missing, _ := scrape(c)
		assert.Equal(c, 2.0, missing)
	}, 5*time.Second, 10*time.Millisecond)
	_, first := scrape(t)
	time.Sleep(1100 * time.Millisecond)
	missing, upToDate = scrape(t)
	require.Equal(t, 2.0, missing)
	require.Equal(t, first, upToDate)
	require.LessOrEqual(t, upToDate, seconds(time.Now().Add(-time.Second)))
	require.GreaterOrEqual(t, upToDate, seconds(written))

	s.open()
	requireEqual(t, f, s)
	scraped = time.Now()
	missing, upToDate = scrape(t)
	require.Zero(t, missing)
	require.GreaterOrEqual(t, upToDate, seconds(scraped))
}

func TestTheTimeStandsStillWhileTheFileIsShut(t *testing.T) {
	s := store.NewMemory(storeOptions)
	write(t, s, 0, 1)
	path := filepath.Join(t.TempDir(), rowsFile)
	var refuse atomic.Bool
	refuse.Store(true)
	f := newFollower(s, func(ctx context.Context) (*file, error) {
		if refuse.Load() {
			return openFile(ctx, t.TempDir(), maxTestBytes, testMadeBy) // a folder
		}
		return openFile(ctx, path, maxTestBytes, testMadeBy)
	}, newDeclarations())
	f.reopen = 50 * time.Millisecond
	f.patience = testPatience
	made := time.Now()
	start(t, f)

	// Before the file was ever open.
	require.Eventually(t, func() bool {
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.openErr != nil
	}, 5*time.Second, 10*time.Millisecond)
	began := time.Now()
	_, err := f.wait(t.Context())
	require.Less(t, time.Since(began), time.Second)
	require.True(t, apierrors.IsServiceUnavailable(err), "%v", err)
	require.ErrorContains(t, err, "can't open the rows' file")
	records, heldAll := f.behind()
	require.Equal(t, 1, records)
	require.False(t, heldAll.After(made))

	// After it was, and broke.
	refuse.Store(false)
	eventuallyEqual(t, f, s)
	records, heldAll = f.behind()
	require.Zero(t, records)
	require.True(t, heldAll.After(made))
	refuse.Store(true)
	require.True(t, apierrors.IsTimeout(f.failed(brokenErr(t))))
	require.Eventually(t, func() bool {
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.file == nil && f.openErr != nil
	}, 5*time.Second, 10*time.Millisecond)
	records, shut := f.behind()
	require.Equal(t, 1, records)
	require.False(t, shut.Before(heldAll))
	time.Sleep(1100 * time.Millisecond)
	records, still := f.behind()
	require.Equal(t, 1, records)
	require.Equal(t, shut, still)
}

// brokenErr returns SQLite's error of a file that is damaged.
func brokenErr(t *testing.T) error {
	t.Helper()
	path := filepath.Join(t.TempDir(), "damaged.db")
	fl := openTestFile(t, path, maxTestBytes, testMadeBy)
	for n := range 40 {
		resources := make([]playbook.Ref, 20)
		for i := range resources {
			resources[i] = deployment(fmt.Sprintf("shop-%d-%d", n, i))
		}
		put(t, fl, sbom(fmt.Sprintf("record-%d", n), 1, image(fmt.Sprint(n)), resources...))
	}
	require.NoError(t, fl.close())
	corrupt(t, path)
	db, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	defer func() { _ = db.Close() }()
	var n int
	err = db.QueryRowContext(t.Context(), `SELECT count(*) FROM resources`).Scan(&n)
	require.True(t, broken(err), "%v", err)
	return err
}

func TestAHeartbeatIsDeclaredBeforeAWait(t *testing.T) {
	eachStore(t, storeOptions, func(t *testing.T, s store.Store) {
		f := follow(t, s, filepath.Join(t.TempDir(), rowsFile))
		requireEqual(t, f, s)
		require.Empty(t, f.decl.types())

		h := beat(clusterA, scanner, time.Now(), []configv1alpha1.ProducedType{produced(sbomType, 0, imageKind)})
		data, err := json.Marshal(h)
		require.NoError(t, err)
		key := store.Key{Resource: heartbeats, Name: h.Name}
		_, err = s.Create(t.Context(), store.Object{Key: key, Data: data})
		require.NoError(t, err)
		requireEqual(t, f, s)
		require.Equal(t, []string{sbomType}, f.decl.types())

		_, err = s.Delete(t.Context(), key, 0)
		require.NoError(t, err)
		requireEqual(t, f, s)
		require.Empty(t, f.decl.types())
	})
}

// beatingStore writes a heartbeat again three times before each page of the evidence's list, whose pages it cuts at
// two records.
type beatingStore struct {
	store.Store
	beats atomic.Int32
}

func (b *beatingStore) List(ctx context.Context, resource schema.GroupResource, opts store.ListOptions) (
	store.ListResult, error) {
	if resource == evidence {
		opts.Limit = 2
		for range 3 {
			n := b.beats.Add(1)
			h := beat(clusterA, scanner, time.Now(),
				[]configv1alpha1.ProducedType{produced(fmt.Sprintf("type-%d", n), 0, imageKind)})
			data, err := json.Marshal(h)
			if err != nil {
				return store.ListResult{}, err
			}
			o := store.Object{Key: store.Key{Resource: heartbeats, Name: h.Name}, Data: data}
			if _, err := b.Update(ctx, o); errors.Is(err, store.ErrNotFound) {
				_, _ = b.Create(ctx, o)
			}
		}
	}
	return b.Store.List(ctx, resource, opts)
}

func TestHeartbeatsDuringTheEvidencesListAreTakenUpAlone(t *testing.T) {
	eachStore(t, store.Options{History: 100, Buffer: 1}, func(t *testing.T, s store.Store) {
		for n := range 10 {
			write(t, s, n, 1)
		}
		beating := &beatingStore{Store: s}
		f := follow(t, beating, filepath.Join(t.TempDir(), rowsFile))
		requireEqual(t, f, s)
		require.Equal(t, int32(3*5), beating.beats.Load()) // more than the heartbeats' watch holds, in one list of 5 pages
		require.Equal(t, []string{fmt.Sprintf("type-%d", beating.beats.Load())}, f.decl.types())
	})
}

func TestARecordThatCantBeReadHoldsNothingUp(t *testing.T) {
	eachStore(t, storeOptions, func(t *testing.T, s store.Store) {
		f := follow(t, s, filepath.Join(t.TempDir(), rowsFile))
		for n := range 3 {
			write(t, s, n, 1)
		}
		_, err := s.Create(t.Context(), store.Object{Key: store.Key{Resource: evidence, Name: "scanner-unreadable"},
			Data: []byte(`{"type": 5}`)})
		require.NoError(t, err)

		tx, err := f.wait(t.Context())
		require.NoError(t, err)
		got := inSnapshot(t, tx)
		require.NoError(t, tx.Rollback())
		want := inStore(t, s)
		delete(want, "scanner-unreadable")
		require.Equal(t, want, got)
		records, _ := f.behind()
		require.Zero(t, records)
	})

	// ff66 runs in cluster-a as team-c/batch, and its SBOM isn't the gzip that it says. A subtest of its own keeps its
	// files' paths free of a #, which would end their URIs.
	t.Run("ff66", func(t *testing.T) {
		eachStore(t, storeOptions, func(t *testing.T, s store.Store) { notGzip(t, s) })
	})
}

// notGzip checks that ff66's SBOM, which isn't the gzip that it says, has no rows and holds nothing up.
func notGzip(t *testing.T, s store.Store) {
	{
		records, beats := fixture(t, time.Now())
		broken := sbomOf(t, ff66, 100)
		broken.Data.Raw = nil
		broken.BinaryData = []byte(`{"packages": []}`)
		broken.DataContentEncoding = ptr.To(fleetv1alpha1.DataContentEncodingGzip)
		records = append(records, presenceOf(t, clusterA, ff66, deploymentRef(clusterA, "team-c", "batch")), broken)
		for i := range records {
			_, err := s.Create(t.Context(), objectOf(t, &records[i]))
			require.NoError(t, err)
		}
		for i := range beats {
			setBeat(t, s, &beats[i])
		}
		f := follow(t, s, filepath.Join(t.TempDir(), rowsFile))
		d := sbomNow(t, f)
		tx, err := f.wait(t.Context(), d)
		require.NoError(t, err)
		defer func() { _ = tx.Rollback() }()
		require.Contains(t, held(t, tx), broken.Name)
		for _, l := range d.table.Lists {
			require.NotContains(t, rowsIn(t, tx, d, l.Path), broken.Name, l.Path)
		}
		require.Contains(t, rowsIn(t, tx, d, "packages"), sbomOf(t, aa11, 100).Name)
		r, err := reached(t.Context(), tx, choice{evidenceType: sdkevidence.TypeSBOM}, f.decl, time.Now())
		require.NoError(t, err)
		i := slices.IndexFunc(r.records, func(s standing) bool { return s.name == broken.Name })
		require.GreaterOrEqual(t, i, 0)
		require.Equal(t, fleetv1alpha1.EvidencePartial, r.records[i].state, "whatever its coverage")
		missing, _ := f.behind()
		require.Zero(t, missing)
	}
}

// cutStore fails the heartbeats' list once fail is set, and closes the heartbeats' watch once cut is closed.
type cutStore struct {
	store.Store
	fail atomic.Bool
	cut  chan struct{}
}

func (c *cutStore) List(ctx context.Context, resource schema.GroupResource, opts store.ListOptions) (
	store.ListResult, error) {
	if resource == heartbeats && c.fail.Load() {
		return store.ListResult{}, errors.New("the store is away")
	}
	return c.Store.List(ctx, resource, opts)
}

func (c *cutStore) Watch(ctx context.Context, resource schema.GroupResource, opts store.WatchOptions) (
	<-chan store.Event, error) {
	events, err := c.Store.Watch(ctx, resource, opts)
	if err != nil || resource != heartbeats {
		return events, err
	}
	out := make(chan store.Event)
	go func() {
		defer close(out)
		for {
			select {
			case e, ok := <-events:
				if !ok {
					return
				}
				select {
				case out <- e:
				case <-ctx.Done():
					return
				}
			case <-c.cut:
				return
			case <-ctx.Done():
				return
			}
		}
	}()
	return out, nil
}

func TestAListThatKeepsFailingIsNotUpToDate(t *testing.T) {
	s := store.NewMemory(storeOptions)
	write(t, s, 0, 1)
	failing := &cutStore{Store: s, cut: make(chan struct{})}
	f := follow(t, failing, filepath.Join(t.TempDir(), rowsFile))
	requireEqual(t, f, s)
	records, _ := f.behind()
	require.Zero(t, records)

	failing.fail.Store(true)
	close(failing.cut)
	require.Eventually(t, func() bool {
		records, _ := f.behind()
		return records > 0
	}, 5*time.Second, 10*time.Millisecond)
	_, stands := f.behind()
	time.Sleep(1100 * time.Millisecond)
	_, still := f.behind()
	require.Equal(t, stands, still)
}

func TestTheRowsAreNotUpToDateWhileATypeIsMadeAgain(t *testing.T) {
	s := store.NewMemory(storeOptions)
	write(t, s, 0, 1)
	f := follow(t, s, filepath.Join(t.TempDir(), rowsFile))
	requireEqual(t, f, s)
	settled(t, f) // the worker's last change would overwrite stale
	_, was := f.behind()

	f.mu.Lock()
	f.stale = 1
	f.mu.Unlock()
	time.Sleep(20 * time.Millisecond)
	waiting, held := f.behind()
	require.Equal(t, 1, waiting)
	require.Equal(t, was, held)

	f.mu.Lock()
	f.stale = 0
	f.mu.Unlock()
	_, held = f.behind()
	require.True(t, held.After(was))
}
