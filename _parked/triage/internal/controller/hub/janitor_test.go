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

package hub_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	clocktesting "k8s.io/utils/clock/testing"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	inventoryv1alpha1 "github.com/bedag/vexplain/api/inventory/v1alpha1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/cases"
	"github.com/bedag/vexplain/internal/agent/ledger"
	"github.com/bedag/vexplain/internal/controller/hub"
	"github.com/bedag/vexplain/internal/evidence"
	"github.com/bedag/vexplain/internal/inventory"
	sdkevidence "github.com/bedag/vexplain/sdk/v1alpha1/evidence"
	subjects "github.com/bedag/vexplain/sdk/v1alpha1/subject"
)

// These tests cover the Janitor: when it deletes the evidence and the sheet of a manifest that no
// digest refers to.

// firstEntry is the ID of the first entry of a case's ledger, which the core stores the entry's output under.
const firstEntry = "ev-1"

// grace is how long the evidence of a manifest must have been unreferenced before it is deleted.
const grace = 24 * time.Hour

// longAgo is when the evidence of a test was stored, unless the test is about that time: so long
// before t0 that only the grace that the janitor counts itself keeps the evidence.
var longAgo = t0.Add(-7 * grace)

// janitorFixture is a Janitor over stores on a fake client, with its clock.
type janitorFixture struct {
	janitor  *hub.Janitor
	client   client.Client
	store    inventory.Store
	evidence evidence.Store
	verdicts inventory.VerdictsStore
	ledgers  inventory.LedgerStore
	clock    *clocktesting.FakePassiveClock
}

// newJanitor returns the fixture of a janitor whose client acts with funcs, with the default playbook.
func newJanitor(t *testing.T, funcs interceptor.Funcs) *janitorFixture {
	t.Helper()
	c := newClient(t, funcs)
	require.NoError(t, c.Create(t.Context(), unitPlaybook(t)))
	f := &janitorFixture{
		client:   c,
		store:    inventory.NewCRDStore(c, nil, cluster),
		evidence: evidence.NewCRDStore(c, nil, cluster),
		verdicts: inventory.NewCRDVerdictsStore(c, cluster),
		ledgers:  inventory.NewCRDLedgerStore(c),
		clock:    clocktesting.NewFakePassiveClock(t0),
	}
	f.janitor = &hub.Janitor{Client: c, Store: f.store, Evidence: f.evidence, Verdicts: f.verdicts, Ledgers: f.ledgers,
		Interval: time.Hour, Grace: grace, Clock: f.clock}
	return f
}

// putSheetOf writes the sheet of manifest under the playbook.
func (f *janitorFixture) putSheetOf(t *testing.T, manifest, playbook string) {
	t.Helper()
	status := sheet(v1, missingEvidence, counted{underInvestigation: 2, fixable: 1}, otherReached, exampleUnreached)
	status.Playbook = ptr.To(playbook)
	require.NoError(t, f.verdicts.Put(t.Context(), manifest, playbook, *status))
}

// playbooksOf returns the playbooks of the sheets of manifest, in order.
func (f *janitorFixture) playbooksOf(t *testing.T, manifest string) []string {
	t.Helper()
	sheets, err := f.verdicts.List(t.Context(), manifest)
	require.NoError(t, err)
	playbooks := make([]string, 0, len(sheets))
	for _, sheet := range sheets {
		playbooks = append(playbooks, sheet.Spec.Playbook)
	}
	return playbooks
}

// A playbook keeps sheets only of the manifests that it judges: the janitor deletes, with each round, the sheets of a
// playbook that is gone, and of one whose match selects no cluster that runs the manifest, and keeps the others. The
// assessor deletes them too, as it assesses a manifest; the janitor's rounds find those that it doesn't, as after a
// start.
func TestJanitorDeletesTheSheetsOfPlaybooksThatJudgeTheManifestNoMore(t *testing.T) {
	f := newJanitor(t, interceptor.Funcs{})
	// The manifest's image runs in otherCluster only, which is development.
	labelSpoke(t, f.client, otherCluster, map[string]string{stage: development})
	addPlaybook(t, f.client, strictPlaybook, prodOnly)
	addPlaybook(t, f.client, "container-cves-copy", func(*configv1alpha1.PlaybookSpec) {})
	manifest := digestOf(101)
	f.putEvidence(t, manifest, olderScanner, longAgo)
	f.refer(t, digestOf(1), manifest)
	for _, playbook := range []string{playbookName, "container-cves-copy", strictPlaybook, "gone-cves"} {
		f.putSheetOf(t, manifest, playbook)
	}

	f.sweepAt(t, t0)

	require.Equal(t, []string{playbookName, "container-cves-copy"}, f.playbooksOf(t, manifest))
	f.requireEvidence(t, manifest, true)
}

// A playbook that comes while a round runs keeps the sheet that the assessor writes for it: the janitor tells which
// playbooks judge a manifest after it has listed the manifest's sheets, and not once for the round.
func TestJanitorKeepsTheSheetOfAPlaybookThatComesDuringARound(t *testing.T) {
	manifest := digestOf(101)
	var f *janitorFixture
	var comeNow atomic.Bool
	f = newJanitor(t, interceptor.Funcs{List: func(ctx context.Context, c client.WithWatch, list client.ObjectList,
		opts ...client.ListOption) error {
		// The round looks for the digests that refer to the manifest: a playbook comes, and the assessor writes its sheet.
		if _, ok := list.(*inventoryv1alpha1.ImageInventoryList); ok && comeNow.CompareAndSwap(true, false) {
			addPlaybook(t, c, strictPlaybook, func(*configv1alpha1.PlaybookSpec) {})
			f.putSheetOf(t, manifest, strictPlaybook)
		}
		return c.List(ctx, list, opts...)
	}})
	f.putEvidence(t, manifest, olderScanner, longAgo)
	f.refer(t, digestOf(1), manifest)
	comeNow.Store(true)

	f.sweepAt(t, t0)

	require.False(t, comeNow.Load(), "the playbook came during the round")
	require.Equal(t, []string{strictPlaybook}, f.playbooksOf(t, manifest))
}

// The sheets of a manifest that no digest refers to go with its evidence, whatever playbook keeps them.
func TestJanitorDeletesTheSheetsOfEveryPlaybookWithTheEvidence(t *testing.T) {
	f := newJanitor(t, interceptor.Funcs{})
	addPlaybook(t, f.client, strictPlaybook, func(*configv1alpha1.PlaybookSpec) {})
	manifest := digestOf(101)
	f.putEvidenceAndSheet(t, manifest, longAgo)
	f.putSheetOf(t, manifest, strictPlaybook)
	f.sweepAt(t, t0)
	require.Equal(t, []string{playbookName, strictPlaybook}, f.playbooksOf(t, manifest))

	f.sweepAt(t, t0.Add(grace))

	f.requireRemoved(t, manifest)
	require.Empty(t, f.playbooksOf(t, manifest))
}

// putCase writes the case of exampleMatch in manifest as the agent leaves it: its Assessment, its Ledger, the output of
// its one tool call, and its VexStatement. It returns the name of the case.
func (f *janitorFixture) putCase(t *testing.T, manifest string) string {
	t.Helper()
	name, labels := cases.Name(exampleCVE, manifest), cases.Labels(exampleCVE, manifest)
	subject := triagev1alpha1.AssessmentSubject{Type: triagev1alpha1.SubjectTypeContainerImage,
		ContainerImage: &triagev1alpha1.ContainerImageSubject{Digest: manifest}}
	require.NoError(t, f.client.Create(t.Context(), &triagev1alpha1.Assessment{
		ObjectMeta: metav1.ObjectMeta{Name: name, Labels: labels},
		Spec:       triagev1alpha1.AssessmentSpec{Subject: subject, VulnerabilityID: exampleCVE},
	}))
	require.NoError(t, f.ledgers.Put(t.Context(), &inventoryv1alpha1.Ledger{ObjectMeta: metav1.ObjectMeta{Name: name}}))
	output, err := sdkevidence.New(sdkevidence.TypeToolOutput, ledger.SubjectOf(name),
		sdkevidence.ToolOutput{Entry: firstEntry, Tool: "search_evidence", Output: "found", OutputBytes: 5},
		sdkevidence.WithSource("/hub/agent"))
	require.NoError(t, err)
	require.NoError(t, f.evidence.Put(t.Context(), firstEntry, "run-1", output))
	require.NoError(t, f.client.Create(t.Context(), &triagev1alpha1.VexStatement{
		ObjectMeta: metav1.ObjectMeta{Name: name, Labels: labels},
		Spec: triagev1alpha1.VexStatementSpec{Subject: subject, VulnerabilityID: exampleCVE,
			Status: triagev1alpha1.VEXStatusFixed, Origin: triagev1alpha1.StatementOriginAgent,
			AssessmentRef: triagev1alpha1.AssessmentReference{Name: name}, InputHash: "sha256:" + strings.Repeat("a", 64)},
	}))
	return name
}

// requireCase fails the test unless the Assessment, the Ledger and the tool outputs of the case are there as want
// says, and its VexStatement is there whatever want says.
func (f *janitorFixture) requireCase(t *testing.T, name string, want bool) {
	t.Helper()
	err := f.client.Get(t.Context(), client.ObjectKey{Name: name}, &triagev1alpha1.Assessment{})
	require.Equal(t, want, err == nil, "whether the Assessment is kept: %v", err)
	l, err := f.ledgers.Get(t.Context(), name)
	require.NoError(t, err)
	require.Equal(t, want, l != nil, "whether the Ledger is kept")
	outputs, err := f.evidence.ListBySubject(t.Context(), ledger.SubjectOf(name))
	require.NoError(t, err)
	require.Equal(t, want, len(outputs) > 0, "whether the tool outputs are kept")
	require.NoError(t, f.client.Get(t.Context(), client.ObjectKey{Name: name}, &triagev1alpha1.VexStatement{}),
		"a review can't be rebuilt, so the VexStatement stays")
}

// A case's Assessment, its Ledger and its tool outputs go with the last sheet of its manifest (design of the agent on
// image cases, 5.4). Its VexStatement stays, since a review can't be rebuilt. The cases of another manifest stay.
func TestAnAssessmentAndItsLedgerGoWithTheirSheets(t *testing.T) {
	f := newJanitor(t, interceptor.Funcs{})
	manifest, other := digestOf(101), digestOf(102)
	f.putEvidenceAndSheet(t, manifest, longAgo)
	f.putEvidenceAndSheet(t, other, longAgo)
	f.refer(t, digestOf(2), other)
	gone, kept := f.putCase(t, manifest), f.putCase(t, other)
	f.sweepAt(t, t0)
	f.requireCase(t, gone, true)

	f.sweepAt(t, t0.Add(grace))

	f.requireRemoved(t, manifest)
	f.requireCase(t, gone, false)
	f.requireCase(t, kept, true)
}

// sweepAt runs one round of the janitor at the time now.
func (f *janitorFixture) sweepAt(t *testing.T, now time.Time) {
	t.Helper()
	f.clock.SetTime(now)
	hub.Sweep(f.janitor, t.Context())
}

// putEvidence stores the evidence of manifest, made by the scanner of the version in a scan that
// finished at the time scanned.
func (f *janitorFixture) putEvidence(t *testing.T, manifest, version string, scanned time.Time) {
	t.Helper()
	putScan(t, f.evidence, version, scanned, evidenceOf(manifest))
}

// putEvidenceAndSheet stores the evidence of manifest, made by olderScanner in a scan that finished
// at the time scanned, and a sheet for it.
func (f *janitorFixture) putEvidenceAndSheet(t *testing.T, manifest string, scanned time.Time) {
	t.Helper()
	f.putEvidence(t, manifest, olderScanner, scanned)
	require.NoError(t, f.verdicts.Put(t.Context(), manifest, playbookName,
		*sheet(v1, missingEvidence, counted{underInvestigation: 2, fixable: 1}, otherReached, exampleUnreached)))
}

// refer makes digest refer to the manifests: it runs in another cluster, and its facts name them.
func (f *janitorFixture) refer(t *testing.T, digest string, manifests ...string) {
	t.Helper()
	observe(t, f.store, digest, otherCluster, repository)
	setFacts(t, f.store, digest, scannedBy(olderScanner, manifests...))
}

// requireKept fails the test when the evidence or the sheet of manifest is gone.
func (f *janitorFixture) requireKept(t *testing.T, manifest string) {
	t.Helper()
	f.requireEvidence(t, manifest, true)
	sheet, err := f.verdicts.Get(t.Context(), manifest, playbookName)
	require.NoError(t, err)
	require.NotNil(t, sheet, "the sheet is kept")
}

// requireRemoved fails the test unless the evidence and the sheet of manifest are gone.
func (f *janitorFixture) requireRemoved(t *testing.T, manifest string) {
	t.Helper()
	f.requireEvidence(t, manifest, false)
	sheet, err := f.verdicts.Get(t.Context(), manifest, playbookName)
	require.NoError(t, err)
	require.Nil(t, sheet, "the sheet is deleted")
}

// requireEvidence fails the test unless the evidence of manifest exists as want says. It reads the
// objects themselves, so that evidence that the store can't read counts too.
func (f *janitorFixture) requireEvidence(t *testing.T, manifest string, want bool) {
	t.Helper()
	var list inventoryv1alpha1.EvidenceList
	require.NoError(t, f.client.List(t.Context(), &list))
	found := slices.ContainsFunc(list.Items, func(obj inventoryv1alpha1.Evidence) bool {
		return obj.Spec.Subject == subjects.Manifest(manifest)
	})
	require.Equal(t, want, found, "whether the evidence is kept")
}

func TestJanitorDeletesEvidenceUnreferencedPastTheGraceTogetherWithItsSheet(t *testing.T) {
	f := newJanitor(t, interceptor.Funcs{})
	manifest := digestOf(101)
	f.putEvidenceAndSheet(t, manifest, longAgo)
	f.sweepAt(t, t0)

	f.sweepAt(t, t0.Add(grace))

	f.requireRemoved(t, manifest)
}

func TestJanitorKeepsEvidenceThatAnotherDigestStillRefersTo(t *testing.T) {
	f := newJanitor(t, interceptor.Funcs{})
	manifest := digestOf(101)
	f.putEvidenceAndSheet(t, manifest, longAgo)
	// Two digests share the manifest, such as two indexes of the same image. One of them goes.
	f.refer(t, digestOf(1), manifest)
	f.refer(t, digestOf(2), manifest, digestOf(102))
	forget(t, f.store, digestOf(1), otherCluster)

	for _, now := range []time.Time{t0, t0.Add(grace), t0.Add(2 * grace)} {
		f.sweepAt(t, now)
	}

	f.requireKept(t, manifest)
}

func TestJanitorKeepsEvidenceInsideTheGrace(t *testing.T) {
	f := newJanitor(t, interceptor.Funcs{})
	manifest := digestOf(101)
	f.putEvidenceAndSheet(t, manifest, longAgo)
	f.sweepAt(t, t0)

	f.sweepAt(t, t0.Add(grace-time.Second))

	f.requireKept(t, manifest)
}

func TestJanitorStartsTheGraceAgainWhenAReferenceComesAndGoes(t *testing.T) {
	f := newJanitor(t, interceptor.Funcs{})
	manifest := digestOf(101)
	f.putEvidenceAndSheet(t, manifest, longAgo)
	f.sweepAt(t, t0)
	f.refer(t, digestOf(1), manifest)
	f.sweepAt(t, t0.Add(grace/2))
	forget(t, f.store, digestOf(1), otherCluster)
	unreferencedAgain := t0.Add(grace * 3 / 4)
	f.sweepAt(t, unreferencedAgain)

	f.sweepAt(t, t0.Add(grace))
	f.requireKept(t, manifest)

	f.sweepAt(t, unreferencedAgain.Add(grace))
	f.requireRemoved(t, manifest)
}

// A scan by another scanner replaces the evidence of a manifest that no digest has referred to for
// almost the whole grace. The facts that refer to it come after the evidence: until they do, the new
// evidence must stay.
func TestJanitorKeepsEvidenceStoredAgainWithinTheGrace(t *testing.T) {
	f := newJanitor(t, interceptor.Funcs{})
	manifest := digestOf(101)
	f.putEvidenceAndSheet(t, manifest, longAgo)
	f.sweepAt(t, t0)
	replaced := t0.Add(grace - time.Minute)
	f.putEvidence(t, manifest, scannerVersion, replaced)

	f.sweepAt(t, t0.Add(grace))
	f.requireKept(t, manifest)

	f.sweepAt(t, replaced.Add(grace))
	f.requireRemoved(t, manifest)
}

// A spoke can write the facts that refer to the manifest while the janitor is about to delete its
// evidence: the janitor looks for a reference once more, last.
func TestJanitorKeepsEvidenceThatADigestRefersToJustBeforeTheDelete(t *testing.T) {
	manifest := digestOf(101)
	var f *janitorFixture
	var referNow atomic.Bool
	f = newJanitor(t, interceptor.Funcs{List: func(ctx context.Context, c client.WithWatch, list client.ObjectList,
		opts ...client.ListOption) error {
		if _, ok := list.(*inventoryv1alpha1.EvidenceList); ok && referNow.CompareAndSwap(true, false) {
			f.refer(t, digestOf(1), manifest)
		}
		return c.List(ctx, list, opts...)
	}})
	f.putEvidenceAndSheet(t, manifest, longAgo)
	f.sweepAt(t, t0)

	referNow.Store(true)
	f.sweepAt(t, t0.Add(grace))

	require.False(t, referNow.Load(), "the janitor read the evidence")
	f.requireKept(t, manifest)
}

// A sheet never outlives its evidence: it goes first, and while it can't go, the evidence stays, so
// that the next round tries again.
func TestJanitorDeletesTheSheetBeforeTheEvidence(t *testing.T) {
	// The kinds of what the janitor deleted, in order.
	const sheetDeleted, evidenceDeleted = "sheet", "evidence"
	var deleted []string
	var sheetDeleteFails atomic.Bool
	f := newJanitor(t, interceptor.Funcs{Delete: func(ctx context.Context, c client.WithWatch, obj client.Object,
		opts ...client.DeleteOption) error {
		switch obj.(type) {
		case *inventoryv1alpha1.ImageVerdicts:
			deleted = append(deleted, sheetDeleted)
			if sheetDeleteFails.Load() {
				return errors.New("the API server is unavailable")
			}
		case *inventoryv1alpha1.Evidence:
			deleted = append(deleted, evidenceDeleted)
		}
		return c.Delete(ctx, obj, opts...)
	}})
	manifest := digestOf(101)
	f.putEvidenceAndSheet(t, manifest, longAgo)
	f.sweepAt(t, t0)

	sheetDeleteFails.Store(true)
	f.sweepAt(t, t0.Add(grace))
	require.Equal(t, []string{sheetDeleted}, deleted)
	f.requireKept(t, manifest)

	sheetDeleteFails.Store(false)
	f.sweepAt(t, t0.Add(grace+time.Hour))
	require.Equal(t, []string{sheetDeleted, sheetDeleted, evidenceDeleted, evidenceDeleted}, deleted,
		"the sheet first, and then the SBOM and the contents of the manifest")
	f.requireRemoved(t, manifest)
}

func TestJanitorKeepsEvidenceWhoseReferencesItCantList(t *testing.T) {
	var failList atomic.Bool
	f := newJanitor(t, interceptor.Funcs{List: func(ctx context.Context, c client.WithWatch, list client.ObjectList,
		opts ...client.ListOption) error {
		if _, ok := list.(*inventoryv1alpha1.ImageInventoryList); ok && failList.Load() {
			return errors.New("the API server is unavailable")
		}
		return c.List(ctx, list, opts...)
	}})
	manifest := digestOf(101)
	f.putEvidenceAndSheet(t, manifest, longAgo)
	f.sweepAt(t, t0)

	failList.Store(true)
	f.sweepAt(t, t0.Add(grace))
	f.requireKept(t, manifest)

	failList.Store(false)
	f.sweepAt(t, t0.Add(grace+time.Hour))
	f.requireRemoved(t, manifest)
}

// Evidence in an encoding that this operator doesn't know may come from a newer one. The janitor
// can't tell when it was seen, and keeps it.
func TestJanitorKeepsEvidenceItCantRead(t *testing.T) {
	f := newJanitor(t, interceptor.Funcs{})
	manifest := digestOf(101)
	f.putEvidence(t, manifest, scannerVersion, longAgo)
	var list inventoryv1alpha1.EvidenceList
	require.NoError(t, f.client.List(t.Context(), &list))
	require.Len(t, list.Items, 2, "the SBOM and the contents of the manifest")
	for _, newer := range list.Items {
		newer.Spec.Encoding, newer.Spec.Data = "ZstdJSON", []byte("not gzip")
		require.NoError(t, f.client.Update(t.Context(), &newer)) // the fake client knows no schema
		_, err := f.evidence.Get(t.Context(), evidence.Key{Subject: subjects.Manifest(manifest), Type: newer.Spec.Type, Source: scanner})
		require.Error(t, err, "the store can't read the evidence")
	}

	f.sweepAt(t, t0)
	f.sweepAt(t, t0.Add(2*grace))

	f.requireEvidence(t, manifest, true)
}

// Evidence that goes, and comes back, as from a backup with its old scan time, is unreferenced only
// from the round that sees it again.
func TestJanitorGivesEvidenceThatComesBackAGraceOfItsOwn(t *testing.T) {
	f := newJanitor(t, interceptor.Funcs{})
	manifest := digestOf(101)
	f.putEvidenceAndSheet(t, manifest, longAgo)
	f.sweepAt(t, t0)
	require.NoError(t, f.evidence.DeleteSubject(t.Context(), subjects.Manifest(manifest)))
	f.sweepAt(t, t0.Add(time.Hour))
	f.putEvidence(t, manifest, olderScanner, longAgo)
	back := t0.Add(2 * time.Hour)
	f.sweepAt(t, back)

	f.sweepAt(t, t0.Add(grace))
	f.requireKept(t, manifest)

	f.sweepAt(t, back.Add(grace))
	f.requireRemoved(t, manifest)
}

func TestJanitorRefusesANonPositiveIntervalOrGraceAndNoClient(t *testing.T) {
	c := newClient(t, interceptor.Funcs{})
	for name, janitor := range map[string]*hub.Janitor{
		"no interval":      {Client: c, Grace: grace},
		"a negative grace": {Client: c, Interval: time.Hour, Grace: -grace},
		"no grace":         {Client: c, Interval: time.Hour},
		"no client":        {Interval: time.Hour, Grace: grace},
	} {
		t.Run(name, func(t *testing.T) {
			require.Error(t, janitor.Start(t.Context()))
		})
	}
}

func TestJanitorRunsUntilItsContextEnds(t *testing.T) {
	f := newJanitor(t, interceptor.Funcs{})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- f.janitor.Start(ctx) }()

	cancel()

	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("the janitor did not stop when its context ended")
	}
}
