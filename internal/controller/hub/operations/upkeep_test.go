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

package operations_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/collector/records"
	"github.com/bedag/vexplain/internal/controller/hub"
	"github.com/bedag/vexplain/internal/controller/hub/operations"
	"github.com/bedag/vexplain/internal/engine"
	"github.com/bedag/vexplain/internal/evidenceschema"
	"github.com/bedag/vexplain/internal/playbook"
	collectorv1beta1 "github.com/bedag/vexplain/sdk/api/collector/v1beta1"
	"github.com/bedag/vexplain/sdk/collector"
)

// These tests keep the answers current: on a fake clock, an answer is asked again before it reaches its maximum age,
// when an input or a feed changes, and after a restart when either changed meanwhile, and it goes once nothing needs
// it. A collector of the tests stamps its answer when asked, at the time of the clock.

// An answer of a type with a maximum age is asked again once two thirds of it have passed, here while its subject has a
// stream record, and stays current until the new answer comes. The new answer's time is the collector's, which a
// collector that stamps its answer when asked gives as the ask's.
func TestAnAnswerIsAskedAgainAtTwoThirdsOfItsMaxAge(t *testing.T) {
	d := scannerDeclared()
	d.Capabilities.Produces[0].MaxAge = 90 * time.Minute
	e := newEnv(t, collectorOf(scanner, d))
	e.runs(t, image)
	e.invoker.call(t, 0).answer(t, sbomOf(image, "openssl")) // asked at t0
	name := e.nameOf(scanner, sbom, image)
	first := e.stored(t, name)
	e.waitDeadline(t)

	e.clock.Step(time.Hour - time.Millisecond)
	require.Never(t, func() bool { return e.invoker.count() > 1 }, quiet, poll, "asked again before 60 minutes")
	e.clock.Step(time.Millisecond)
	renewal := e.invoker.call(t, 1)
	asked := e.clock.Now()
	require.Equal(t, scan, renewal.req.GetOperation())
	require.Equal(t, image, renewal.subject())

	e.clock.Step(29 * time.Minute) // at 89 minutes, the renewal unanswered yet
	held, ok := e.get(t, name)
	require.True(t, ok, "the answer goes while it is asked again")
	require.Equal(t, first.ResourceVersion, held.ResourceVersion, "the answer changes while it is asked again")
	require.True(t, e.current(held), "the answer isn't current at 89 minutes")

	renewal.answer(t, at(sbomOf(image, "openssl"), asked))
	require.Eventually(t, func() bool {
		got, ok := e.get(t, name)
		return ok && asked.Equal(got.Time.Time)
	}, wait, poll, "the new answer's time isn't the ask's")
	e.requireCalls(t, 2)
}

// A change of a record that an operation consumes with Ask, about its subject, asks the operation again: a new SBOM
// asks match again, with the new SBOM as its input, while the SBOM written again unchanged, as a renewal writes it,
// asks nothing. A type that an operation consumes with Ignore asks nothing: a changed presence asks scan nothing.
func TestAnInputThatAsksAgainAsksAgainAndAnIgnoredOneDoesnt(t *testing.T) {
	e := newEnv(t, collectorOf(scanner, scannerDeclared()), collectorOf(vulnerabilities, vulnerabilitiesDeclared()))
	runs := e.runs(t, image)
	e.answerCalls(t, 0, 2)
	e.stored(t, e.nameOf(vulnerabilities, vulnerablePackages, image))
	e.requireCalls(t, 2)

	_, _, err := e.store.Put(t.Context(), scanner, at(sbomOf(image, "openssl"), t0.Add(time.Minute)), "", scanned())
	require.NoError(t, err)
	e.requireCalls(t, 2)

	newer := sbomOf(image, "openssl", "zlib")
	_, _, err = e.store.Put(t.Context(), scanner, newer, "", scanned())
	require.NoError(t, err)
	asked := e.invoker.call(t, 2)
	require.Equal(t, match, asked.req.GetOperation())
	inputs := asked.inputs(t)
	require.Len(t, inputs, 1)
	requireInput(t, newer, scanner, "", inputs[0])
	asked.answer(t, vulnerableOf(image))
	e.requireCalls(t, 3)

	scaled := presenceOf(image)
	scaled.Data = json.RawMessage(`{"replicas": 2}`)
	changed, err := records.FleetEvidence(scaled, workloads, local) // with its new digest, as the copier writes it
	require.NoError(t, err)
	changed.ResourceVersion = runs.ResourceVersion
	require.NoError(t, e.api.Update(t.Context(), changed))
	e.requireCalls(t, 3)
}

// A feed's change asks again the answers of its collector's operations about the subjects that it names, and no
// other, and the feed's new version, which the collector's heartbeat carries, reaches the stamps of the answers that
// follow. The deployer's report of the new version, as GetInfo gives it after the change, and the heartbeat's next
// renewal ask nothing more: not even the answer that the change didn't name, whose stamp holds the older version.
func TestAFeedChangeAsksAgainTheSubjectsItNames(t *testing.T) {
	matching := collectorOf(vulnerabilities, vulnerabilitiesDeclared())
	e := newEnv(t, collectorOf(scanner, scannerDeclared()), matching)
	e.renews(matching)
	for i := range 2 {
		e.runs(t, imageOf(i))
	}
	e.answerCalls(t, 0, 4)
	e.requireCalls(t, 4)
	e.declares(matching, movedDB)

	e.runtime.Feed(vulnerabilities, movedDB, []collector.Ref{collector.Ref(imageOf(0))})

	asked := e.invoker.call(t, 4)
	require.Equal(t, match, asked.req.GetOperation())
	require.Equal(t, imageOf(0), asked.subject())
	asked.answer(t, vulnerableOf(imageOf(0)))
	e.requireCalls(t, 5)
	require.Eventually(t, func() bool {
		got, ok := e.get(t, e.nameOf(vulnerabilities, vulnerablePackages, imageOf(0)))
		return ok && got.Annotations[records.AnnotationFeeds] == "vulnerability-db=2026-12-05"
	}, wait, poll, "the answer that follows isn't stamped with the feed's new version")
	other, _ := e.get(t, e.nameOf(vulnerabilities, vulnerablePackages, imageOf(1)))
	require.Equal(t, "vulnerability-db=2026-12-04", other.Annotations[records.AnnotationFeeds])

	e.clock.Step(time.Minute)
	e.runtime.Sync(matching.Collector, matching.declared)
	e.renews(matching)
	e.requireCalls(t, 5)
}

// A feed's change that names no subject asks again every answer of its collector's operations, and no answer of
// another collector.
func TestAFeedChangeWithoutSubjectsAsksAgainEveryAnswer(t *testing.T) {
	matching := collectorOf(vulnerabilities, vulnerabilitiesDeclared())
	e := newEnv(t, collectorOf(scanner, scannerDeclared()), matching)
	for i := range 2 {
		e.runs(t, imageOf(i))
	}
	e.answerCalls(t, 0, 4)
	e.requireCalls(t, 4)
	e.declares(matching, movedDB)

	e.runtime.Feed(vulnerabilities, movedDB, nil)

	asked := make([]playbook.Ref, 0, 2)
	for i := 4; i < 6; i++ {
		c := e.invoker.call(t, i)
		require.Equal(t, match, c.req.GetOperation())
		asked = append(asked, c.subject())
		c.answer(t, vulnerableOf(c.subject()))
	}
	require.ElementsMatch(t, []playbook.Ref{imageOf(0), imageOf(1)}, asked)
	e.requireCalls(t, 6)
}

// After a restart, an answer whose inputs or feeds changed while no runtime ran is asked again, and no other: of three
// answers of match, the one whose SBOM the scanner wrote anew and the one asked with the feed's older version are
// asked again, the third isn't, and neither is an SBOM, whose one input, presence, asks nothing again. The runtime
// compares a collector's answers once the hub has loaded its records and the collector's heartbeat was renewed since
// the start, so that the catalog holds the feeds of the collector of now, not those that an earlier manager last wrote.
func TestARestartAsksAgainOnlyTheAnswersWhoseInputsOrFeedsChanged(t *testing.T) {
	scanning, matching := collectorOf(scanner, scannerDeclared()), collectorOf(vulnerabilities, vulnerabilitiesDeclared())
	e := envOf(t, scanning, matching)
	for i := range 3 {
		e.runs(t, imageOf(i))
		input, digest, err := e.store.Put(t.Context(), scanner, sbomOf(imageOf(i), "openssl"), "", scanned())
		require.NoError(t, err)
		feeds := "vulnerability-db=2026-12-04"
		if i == 2 {
			feeds = "vulnerability-db=2026-12-03" // asked before the feed moved
		}
		_, _, err = e.store.Put(t.Context(), vulnerabilities, vulnerableOf(imageOf(i)), "", map[string]string{
			records.AnnotationInputs: inputsDigest(input + "=" + digest), records.AnnotationFeeds: feeds,
		})
		require.NoError(t, err)
	}
	_, _, err := e.store.Put(t.Context(), scanner, sbomOf(imageOf(1), "openssl", "zlib"), "", scanned())
	require.NoError(t, err)

	e.load(t)
	e.requireCalls(t, 0)
	e.renews(scanning, matching)

	asked := make([]playbook.Ref, 0, 2)
	for i := range 2 {
		c := e.invoker.call(t, i)
		require.Equal(t, match, c.req.GetOperation())
		asked = append(asked, c.subject())
	}
	require.ElementsMatch(t, []playbook.Ref{imageOf(1), imageOf(2)}, asked)
	e.requireCalls(t, 2)
}

// A change of an input while the consuming collector's heartbeat is stale, its stream out of reach for longer than its
// grace, asks nothing then, since the catalog leaves the collector's operations out: once the heartbeat is renewed,
// the runtime compares the collector's answers, and asks again the one whose input changed, with the new input, and
// nothing else.
func TestAnInputThatChangedWhileItsConsumerWasOutOfReachIsAskedOnceItIsBack(t *testing.T) {
	matching := collectorOf(vulnerabilities, vulnerabilitiesDeclared())
	matching.Spec.GraceSeconds = ptr.To[int32](300)
	e := newEnv(t, collectorOf(scanner, scannerDeclared()), matching)
	e.renews(matching)
	e.runs(t, image)
	e.answerCalls(t, 0, 2)
	e.stored(t, e.nameOf(vulnerabilities, vulnerablePackages, image))

	e.clock.Step(6 * time.Minute)
	e.catalog.Tick(e.clock.Now()) // as the Hub tells the catalog the time: the heartbeat went stale
	newer := sbomOf(image, "openssl", "zlib")
	_, _, err := e.store.Put(t.Context(), scanner, newer, "", scanned())
	require.NoError(t, err)
	e.requireCalls(t, 2)
	e.renews(matching)

	asked := e.invoker.call(t, 2)
	require.Equal(t, match, asked.req.GetOperation())
	inputs := asked.inputs(t)
	require.Len(t, inputs, 1)
	requireInput(t, newer, scanner, "", inputs[0])
	e.requireCalls(t, 3)
}

// A feed that moved while its collector's stream was out of reach for longer than its grace, with no feed change heard,
// comes back with the heartbeat: the runtime then asks again the answers stamped with the older version, and not the
// answers of another collector.
func TestAFeedThatMovedWhileItsStreamWasOutOfReachIsAskedOnceItIsBack(t *testing.T) {
	matching := collectorOf(vulnerabilities, vulnerabilitiesDeclared())
	matching.Spec.GraceSeconds = ptr.To[int32](300)
	e := newEnv(t, collectorOf(scanner, scannerDeclared()), matching)
	e.renews(matching)
	for i := range 2 {
		e.runs(t, imageOf(i))
	}
	e.answerCalls(t, 0, 4)
	e.requireCalls(t, 4)

	e.clock.Step(6 * time.Minute)
	e.catalog.Tick(e.clock.Now())
	matching.declared.Feeds = []collector.Feed{movedDB}
	e.renews(matching)

	var asked []playbook.Ref
	for i := 4; i < 6; i++ {
		c := e.invoker.call(t, i)
		require.Equal(t, match, c.req.GetOperation())
		asked = append(asked, c.subject())
		c.answer(t, vulnerableOf(c.subject()))
	}
	require.ElementsMatch(t, []playbook.Ref{imageOf(0), imageOf(1)}, asked)
	e.requireCalls(t, 6)
}

// A collector that restarts with a newer feed reports it through GetInfo, not through a feed change: once the
// deployer reports versions other than those that it last reported, and the collector's heartbeat is renewed after,
// so that the catalog holds them, the runtime asks again exactly the answers stamped with the older version.
func TestAFeedThatTheDeployerReportsAnewIsAskedOnceTheHeartbeatShowsIt(t *testing.T) {
	matching := collectorOf(vulnerabilities, vulnerabilitiesDeclared())
	e := newEnv(t, collectorOf(scanner, scannerDeclared()), matching)
	e.renews(matching)
	e.runs(t, imageOf(0))
	e.answerCalls(t, 0, 2)
	e.stored(t, e.nameOf(vulnerabilities, vulnerablePackages, imageOf(0)))
	e.declares(matching, movedDB) // the collector restarted, and its heartbeat carries the new version
	e.runs(t, imageOf(1))         // and the image that runs from then on is asked with it
	e.answerCalls(t, 2, 4)
	e.requireCalls(t, 4)

	e.clock.Step(time.Minute)
	e.runtime.Sync(matching.Collector, matching.declared)
	e.requireCalls(t, 4)
	e.renews(matching)

	asked := e.invoker.call(t, 4)
	require.Equal(t, match, asked.req.GetOperation())
	require.Equal(t, imageOf(0), asked.subject())
	e.requireCalls(t, 5)
}

// A comparison waits for a heartbeat renewed after each of its reasons: the renewal after a gap longer than the grace
// that the hub takes after the deployer reported another feed, but that the collector wrote before, with the older
// one, doesn't end the wait for the report; the renewal after it does, and asks again the answer of the older feed.
func TestAComparisonWaitsForAHeartbeatAfterEachOfItsReasons(t *testing.T) {
	matching := collectorOf(vulnerabilities, vulnerabilitiesDeclared())
	matching.Spec.GraceSeconds = ptr.To[int32](300)
	e := newEnv(t, collectorOf(scanner, scannerDeclared()), matching)
	e.renews(matching)
	e.runs(t, image)
	e.answerCalls(t, 0, 2)
	e.stored(t, e.nameOf(vulnerabilities, vulnerablePackages, image))

	e.clock.Step(10 * time.Minute)
	reported := *matching.declared
	reported.Feeds = []collector.Feed{movedDB}
	e.runtime.Sync(matching.Collector, &reported)
	e.renewsAt(t0.Add(9*time.Minute), matching)
	e.requireCalls(t, 2)
	matching.declared.Feeds = reported.Feeds
	e.renews(matching)

	asked := e.invoker.call(t, 2)
	require.Equal(t, match, asked.req.GetOperation())
	e.requireCalls(t, 3)
}

// A feed's change heard before the runtime runs, as from a stream that opens while the hub loads its records after a
// restart of the hub's manager, asks nothing and leaves the versions that the runtime knows as the deployer reported
// them: when the first heartbeat renewed after the start still carries the older version, since the deployer's GetInfo
// ran before the collector moved, the start's comparison finds nothing to ask, and the deployer's later report of the
// new version is a change, which asks again the answers stamped with the older one once the heartbeat carries it.
func TestAFeedChangeHeardBeforeTheStartIsAskedOnceTheDeployerReportsIt(t *testing.T) {
	scanning, matching := collectorOf(scanner, scannerDeclared()), collectorOf(vulnerabilities, vulnerabilitiesDeclared())
	e := envOf(t, scanning, matching) // the deployer reported vulnerability-db=2026-12-04, the baseline
	for i := range 2 {
		e.runs(t, imageOf(i))
		input, digest, err := e.store.Put(t.Context(), scanner, sbomOf(imageOf(i), "openssl"), "", scanned())
		require.NoError(t, err)
		_, _, err = e.store.Put(t.Context(), vulnerabilities, vulnerableOf(imageOf(i)), "", map[string]string{
			records.AnnotationInputs: inputsDigest(input + "=" + digest),
			records.AnnotationFeeds:  "vulnerability-db=2026-12-04",
		})
		require.NoError(t, err)
	}

	e.runtime.Feed(vulnerabilities, movedDB, nil)
	e.load(t)
	e.requireCalls(t, 0)
	e.renews(scanning, matching) // with the older version
	e.requireCalls(t, 0)
	e.clock.Step(time.Minute)
	matching.declared.Feeds = []collector.Feed{movedDB}
	e.runtime.Sync(matching.Collector, matching.declared)
	e.requireCalls(t, 0)
	e.renews(scanning, matching)

	asked := make([]playbook.Ref, 0, 2)
	for i := range 2 {
		c := e.invoker.call(t, i)
		require.Equal(t, match, c.req.GetOperation())
		asked = append(asked, c.subject())
	}
	require.ElementsMatch(t, []playbook.Ref{imageOf(0), imageOf(1)}, asked)
	e.requireCalls(t, 2)
}

// The answers of operations of every subject go 24 hours after the last stream record about their subject went: at
// 23h59 they stay, and at 24h they go. A stream record that comes back meanwhile, here a presence back after 2 hours,
// keeps them, and asks nothing again.
func TestEverySubjectAnswersGoADayAfterTheirSubjectsLastStreamRecord(t *testing.T) {
	e := newEnv(t, collectorOf(scanner, scannerDeclared()), collectorOf(vulnerabilities, vulnerabilitiesDeclared()))
	stopped, back := imageOf(0), imageOf(1)
	presences := []*fleetv1alpha1.HubEvidence{e.runs(t, stopped), e.runs(t, back)}
	e.answerCalls(t, 0, 4)
	answersOf := func(subject playbook.Ref) []string {
		return []string{e.nameOf(scanner, sbom, subject), e.nameOf(vulnerabilities, vulnerablePackages, subject)}
	}
	for _, name := range append(answersOf(stopped), answersOf(back)...) {
		e.stored(t, name)
	}
	e.requireCalls(t, 4)

	for _, p := range presences {
		require.NoError(t, e.api.Delete(t.Context(), p))
	}
	for _, subject := range []playbook.Ref{stopped, back} {
		e.waitWhy(t, sbom, subject, "scan of scanner waits for "+presence)
	}
	e.waitDeadline(t)
	e.clock.Step(2 * time.Hour)
	e.runs(t, back)
	e.waitWhy(t, sbom, back, "scan of scanner hasn't answered yet")

	e.clock.Step(21*time.Hour + 59*time.Minute)
	require.Never(t, func() bool { return len(e.from(t, scanner))+len(e.from(t, vulnerabilities)) < 4 }, quiet, poll,
		"an answer goes before a day")
	e.clock.Step(time.Minute)
	require.Eventually(t, func() bool {
		for _, name := range answersOf(stopped) {
			if _, held := e.get(t, name); held {
				return false
			}
		}
		return true
	}, wait, poll, "the answers about the image that stopped stay after a day")
	require.ElementsMatch(t, answersOf(back), append(e.from(t, scanner), e.from(t, vulnerabilities)...),
		"the answers about the image that runs again go")
	e.requireCalls(t, 4)
}

// An answer that isn't whole goes too, a day after the last stream record about its subject went: what is left of it,
// here the licenses once someone deleted the SBOM, doesn't stay, and the image that stopped running isn't asked again.
func TestAnAnswerThatIsntWholeGoesADayAfterItsSubjectsLastStreamRecord(t *testing.T) {
	e := newEnv(t, collectorOf(scanner, licensing(scannerDeclared())))
	stopped, runs := imageOf(0), imageOf(1)
	ran := e.runs(t, stopped)
	e.invoker.call(t, 0).answer(t, sbomOf(stopped, "openssl"), licensesOf(stopped, "MIT"))
	sbomName, licensesName := e.nameOf(scanner, sbom, stopped), e.nameOf(scanner, licenses, stopped)
	e.stored(t, sbomName)
	e.stored(t, licensesName)
	require.NoError(t, e.api.Delete(t.Context(), ran))
	e.waitWhy(t, sbom, stopped, "scan of scanner waits for "+presence)
	require.NoError(t, e.api.Delete(t.Context(), &fleetv1alpha1.HubEvidence{ObjectMeta: metav1.ObjectMeta{Name: sbomName}}))
	// The index tells of the records in order, so that the scan of another image comes once the runtime took in the
	// SBOM's deletion.
	e.runs(t, runs)
	e.invoker.call(t, 1).answer(t, sbomOf(runs, "zlib"), licensesOf(runs, "MIT"))
	e.stored(t, e.nameOf(scanner, licenses, runs))

	e.waitDeadline(t)
	e.clock.Step(24 * time.Hour)

	require.Eventually(t, func() bool {
		_, held := e.get(t, licensesName)
		return !held
	}, wait, poll, "the licenses left of the answer stay after a day")
	e.requireCalls(t, 2)
}

// An answer that the hub still holds under a type's former name isn't a stream record, though no operation produces its
// type any more: a day after the image's presence went, the image's answers go. The former one stays, for an admin to
// delete.
func TestAFormerAnswerKeepsNoAnswer(t *testing.T) {
	e := newEnv(t, collectorOf(scanner, scannerDeclared()), collectorOf(vulnerabilities, vulnerabilitiesDeclared()))
	former := sbomOf(image, "openssl")
	former.Type = evidenceschema.FormerType(sbom)
	formerName, _, err := e.store.Put(t.Context(), scanner, former, "", scanned())
	require.NoError(t, err)
	ran := e.runs(t, image)
	e.answerCalls(t, 0, 2)
	e.stored(t, e.nameOf(vulnerabilities, vulnerablePackages, image))

	require.NoError(t, e.api.Delete(t.Context(), ran))
	e.waitWhy(t, sbom, image, "scan of scanner waits for "+presence)
	e.waitDeadline(t)
	e.clock.Step(24 * time.Hour)

	require.Eventually(t, func() bool {
		_, scanned := e.get(t, e.nameOf(scanner, sbom, image))
		_, matched := e.get(t, e.nameOf(vulnerabilities, vulnerablePackages, image))
		return !scanned && !matched
	}, wait, poll, "the answers about the image that stopped stay after a day")
	require.Equal(t, []string{formerName}, e.from(t, scanner))
	e.requireCalls(t, 2)
}

// An answer isn't a stream record while its collector is away either, though the catalog then leaves its operations
// out: match's answer about an image that stopped running goes after a day, beside the SBOM of a scanner that went away
// meanwhile. The SBOM stays until the scanner is back.
func TestAnAnswerOfACollectorThatIsAwayKeepsNoAnswer(t *testing.T) {
	scanning, matching := collectorOf(scanner, scannerDeclared()), collectorOf(vulnerabilities, vulnerabilitiesDeclared())
	scanning.Spec.GraceSeconds = ptr.To[int32](300)
	e := newEnv(t, scanning, matching)
	ran := e.runs(t, image)
	e.answerCalls(t, 0, 2)
	e.stored(t, e.nameOf(vulnerabilities, vulnerablePackages, image))
	require.NoError(t, e.api.Delete(t.Context(), ran))
	e.waitWhy(t, sbom, image, "scan of scanner waits for "+presence)

	e.clock.Step(6 * time.Minute)
	e.catalog.Tick(e.clock.Now())
	e.renews(matching) // every subject is considered again, without the scanner's operations
	e.waitDeadline(t)
	e.clock.Step(24 * time.Hour)

	require.Eventually(t, func() bool { return len(e.from(t, vulnerabilities)) == 0 }, wait, poll,
		"the answer about the image that stopped stays after a day")
	require.Equal(t, []string{e.nameOf(scanner, sbom, image)}, e.from(t, scanner))
	e.requireCalls(t, 2)
}

// An answer of an operation of every subject isn't asked again at two thirds of its maximum age once no stream record
// is about its subject, also when a heartbeat considers every subject again: match's answer about an image that
// stopped running, whose SBOM stays.
func TestAnEverySubjectAnswerIsntRenewedOnceItsSubjectHasNoStreamRecord(t *testing.T) {
	d := vulnerabilitiesDeclared()
	d.Capabilities.Produces[0].MaxAge = 90 * time.Minute
	matching := collectorOf(vulnerabilities, d)
	e := newEnv(t, collectorOf(scanner, scannerDeclared()), matching)
	ran := e.runs(t, image)
	e.answerCalls(t, 0, 2)
	e.stored(t, e.nameOf(vulnerabilities, vulnerablePackages, image))
	require.NoError(t, e.api.Delete(t.Context(), ran))
	e.waitWhy(t, sbom, image, "scan of scanner waits for "+presence)
	e.waitDeadline(t)

	e.clock.Step(time.Hour) // two thirds of the answer's maximum age
	e.renews(matching)

	e.requireCalls(t, 2)
}

// An answer of an operation asked on request is asked again at two thirds of its maximum age while a run reads it.
// Once no run reads it, it isn't, also when a heartbeat considers every subject again, and it goes at its maximum age.
func TestAnOnRequestAnswerIsRenewedWhileARunReadsItAndGoesAfter(t *testing.T) {
	reviewing := collectorOf(reviewer, reviewerDeclared())
	e := newEnv(t, reviewing)
	e.runtime.Ask(roleVerdict, admin)
	e.invoker.call(t, 0).answer(t, verdictOf(admin)) // asked at t0
	name := e.nameOf(reviewer, roleVerdict, admin)
	e.stored(t, name)
	e.waitDeadline(t)

	e.clock.Step(40 * time.Minute)
	renewal := e.invoker.call(t, 1)
	renewed := e.clock.Now()
	renewal.answer(t, at(verdictOf(admin), renewed))
	require.Eventually(t, func() bool {
		got, ok := e.get(t, name)
		return ok && renewed.Equal(got.Time.Time)
	}, wait, poll, "the renewal isn't stored")
	e.waitDeadline(t)

	e.unread.Store(true)
	e.clock.Step(40 * time.Minute) // two thirds of the renewed answer's maximum age
	e.waitDeadline(t)
	e.renews(reviewing)
	require.Never(t, func() bool { return e.invoker.count() > 2 }, quiet, poll, "asked again while no run reads it")
	_, held := e.get(t, name)
	require.True(t, held, "the answer goes before its maximum age")
	e.waitDeadline(t)
	e.clock.Step(20 * time.Minute) // its maximum age
	require.Eventually(t, func() bool {
		_, held := e.get(t, name)
		return !held
	}, wait, poll, "the answer stays past its maximum age while no run reads it")
	e.requireCalls(t, 2)
}

// An answer of an operation asked on request that a run reads again by its maximum age, after none read it at two
// thirds of it, stays then, and is asked again.
func TestAnOnRequestAnswerThatARunReadsAtItsMaxAgeStays(t *testing.T) {
	e := newEnv(t, collectorOf(reviewer, reviewerDeclared()))
	e.runtime.Ask(roleVerdict, admin)
	e.invoker.call(t, 0).answer(t, verdictOf(admin)) // asked at t0
	name := e.nameOf(reviewer, roleVerdict, admin)
	e.stored(t, name)
	e.unread.Store(true)
	e.waitDeadline(t)
	e.clock.Step(40 * time.Minute)
	e.requireCalls(t, 1)

	e.unread.Store(false)
	e.waitDeadline(t)
	e.clock.Step(20 * time.Minute) // its maximum age

	e.invoker.call(t, 1)
	_, held := e.get(t, name)
	require.True(t, held, "the answer that a run reads goes at its maximum age")
}

// An answer that is stale on arrival, as from a collector that stamps it with the time of data older than its maximum
// age, fails: asked again at once, it would come as stale again, as fast as the collector answers. It is asked again
// after its backoff.
func TestAnAnswerStaleOnArrivalIsAskedAgainAfterItsBackoff(t *testing.T) {
	e := newEnv(t, collectorOf(reviewer, reviewerDeclared()))
	e.runtime.Ask(roleVerdict, admin)

	e.invoker.call(t, 0).answer(t, at(verdictOf(admin), t0.Add(-2*time.Hour)))

	e.waitWhy(t, roleVerdict, admin, "review of role-reviewer failed: Internal: the answer is stale on arrival: its "+
		"record of "+roleVerdict+" is older than two thirds of its maximum age")
	e.requireCalls(t, 1)
	e.waitRetry(t, time.Minute)
	e.clock.Step(time.Minute)
	e.invoker.call(t, 1).answer(t, at(verdictOf(admin), e.clock.Now()))
	e.waitWhy(t, roleVerdict, admin, "review of role-reviewer hasn't answered yet")
	e.requireCalls(t, 2)
}

// An input that carries no digest, as one written by hand, stamps the answer with the digest that its writer would
// have set, of its data, so that a change of its data changes the stamp.
func TestAnInputWithoutADigestStampsTheDigestOfItsData(t *testing.T) {
	e := newEnv(t, collectorOf(scanner, scannerDeclared()), collectorOf(vulnerabilities, vulnerabilitiesDeclared()))
	byHand, err := records.FleetEvidence(sbomOf(image, "openssl"), scanner, "")
	require.NoError(t, err)
	delete(byHand.Annotations, records.AnnotationDigest)
	require.NoError(t, e.api.Create(t.Context(), byHand))
	e.runs(t, image)

	asked := e.invoker.call(t, 0)
	require.Equal(t, match, asked.req.GetOperation(), "the SBOM written by hand answers scan")
	asked.answer(t, vulnerableOf(image))

	answer := e.stored(t, e.nameOf(vulnerabilities, vulnerablePackages, image))
	require.Equal(t, inputsDigest(byHand.Name+"="+records.Digest(sbomOf(image, "openssl"))),
		answer.Annotations[records.AnnotationInputs])
	e.requireCalls(t, 1)
}

// movedDB is the vulnerability database of vulnerabilities, moved to a new version.
var movedDB = collector.Feed{Name: "vulnerability-db", Version: "2026-12-05"}

// scanned returns the stamps of an answer of scan: its one input, presence, asks nothing again, and the scanner has no
// feed.
func scanned() map[string]string {
	return map[string]string{records.AnnotationInputs: inputsDigest(), records.AnnotationFeeds: ""}
}

// at returns r, stamped with the time when.
func at(r collector.Record, when time.Time) collector.Record {
	r.Time = when
	return r
}

// answerOf returns the record that the collector of c answers c with: an SBOM that holds openssl, or no vulnerable
// package, about the subject that c asks about.
func answerOf(c *call) collector.Record {
	if c.req.GetOperation() == scan {
		return sbomOf(c.subject(), "openssl")
	}
	return vulnerableOf(c.subject())
}

// answerCalls answers the calls from the call from on until the call to, in the order in which they come, each with
// answerOf.
func (e *env) answerCalls(t *testing.T, from, to int) {
	t.Helper()
	for i := from; i < to; i++ {
		c := e.invoker.call(t, i)
		c.answer(t, answerOf(c))
	}
}

// waitDeadline waits until no ask runs, and the runtime waits for when it next keeps an answer current: the clock's one
// waiter.
func (e *env) waitDeadline(t *testing.T) {
	t.Helper()
	e.waitAnswered(t)
	require.Eventually(t, func() bool { return e.clock.Waiters() == 1 }, wait, poll,
		"the runtime waits for no deadline")
}

// current says whether r is current at the clock's time, as the engine's runs read it: its collector's heartbeat is
// fresh, and it is within its maximum age, when its type has one.
func (e *env) current(r *fleetv1alpha1.HubEvidence) bool {
	now := e.clock.Now()
	maxAge := e.catalog.MaxAge(r.Type, r.Source)
	return e.catalog.Fresh(r.Source, "", now) && (maxAge == 0 || r.Time.Add(maxAge).After(now))
}

// declares makes c declare feeds, and the catalog hold its heartbeat with them, as the Hub takes the heartbeat that
// the streams runtime writes at a feed's change.
func (e *env) declares(c hubCollector, feeds ...collector.Feed) {
	c.declared.Feeds = feeds
	e.beat(c, e.clock.Now())
}

// beat puts c's heartbeat on the hub, renewed at at, into the catalog.
func (e *env) beat(c hubCollector, at time.Time) {
	b := beatOf(c, "")
	b.Time = at
	e.catalog.Put(b, at)
}

// renews renews the stream on the hub of each of cs at the clock's time, as renewsAt does.
func (e *env) renews(cs ...hubCollector) {
	e.renewsAt(e.clock.Now(), cs...)
}

// renewsAt renews the stream on the hub of each of cs at at, as the Hub takes the renewal of its heartbeat: into the
// catalog, and then to the runtime.
func (e *env) renewsAt(at time.Time, cs ...hubCollector) {
	for _, c := range cs {
		e.beat(c, at)
		e.runtime.Beat(c.Name, "", at)
	}
}

// olderDB and newerDB are vulnerability databases of vulnerabilities that say when they were built, three days and one
// day before the clock of the tests starts.
var (
	olderDB = collector.Feed{Name: movedDB.Name, Version: "2026-12-01", BuiltTime: t0.Add(-72 * time.Hour)}
	newerDB = collector.Feed{Name: movedDB.Name, Version: "2026-12-03", BuiltTime: t0.Add(-24 * time.Hour)}
)

// datedEnv returns an env whose vulnerabilities declares olderDB, and the vulnerabilities, renewed: three images run,
// and each has its answer of match.
func datedEnv(t *testing.T) (*env, hubCollector) {
	t.Helper()
	matching := collectorOf(vulnerabilities, declaredBy(vulnerabilitiesDeclared().Capabilities, olderDB))
	e := newEnv(t, collectorOf(scanner, scannerDeclared()), matching)
	e.renews(matching)
	require.Equal(t, map[string]time.Time{vulnerabilities: olderDB.BuiltTime}, e.runtime.Built(),
		"a collector without answers counts from its current feed")
	for i := range 3 {
		e.runs(t, imageOf(i))
	}
	e.answerCalls(t, 0, 6)
	e.requireCalls(t, 6)
	return e, matching
}

// waitBuilt waits until the answers of vulnerabilities rest on a database built at want.
func (e *env) waitBuilt(t *testing.T, want time.Time) {
	t.Helper()
	require.EventuallyWithT(t, func(collect *assert.CollectT) {
		assert.Equal(collect, map[string]time.Time{vulnerabilities: want}, e.runtime.Built())
	}, wait, poll)
}

// requireStamped waits until the answer of match about subject is stamped with the database built at built.
func (e *env) requireStamped(t *testing.T, subject playbook.Ref, built time.Time) {
	t.Helper()
	require.Eventually(t, func() bool {
		got, ok := e.get(t, e.nameOf(vulnerabilities, vulnerablePackages, subject))
		return ok && got.Annotations[records.AnnotationFeedsBuilt] == built.Format(time.RFC3339)
	}, wait, poll, "the answer about %s isn't stamped with %s", subject.Name, built)
}

// The answers of a collector are as old as the oldest database that an answer in use rests on: of three answers with
// two databases, the older one's time. Once the answer that rests on it is renewed, or its image runs nowhere any more,
// the newer one's. An answer under a type's former name, which its collector no longer gives, is in use no more. While
// the collector is away, nothing says which types it gives, so its answers count on.
func TestTheOldestDatabaseInUseCounts(t *testing.T) {
	// moved has two of the three answers asked again with newerDB, and returns the env.
	moved := func(t *testing.T) *env {
		e, matching := datedEnv(t)
		e.waitBuilt(t, olderDB.BuiltTime)
		e.declares(matching, newerDB)
		e.runtime.Feed(vulnerabilities, newerDB, []collector.Ref{collector.Ref(imageOf(1)), collector.Ref(imageOf(2))})
		e.answerCalls(t, 6, 8)
		e.requireCalls(t, 8)
		for i := 1; i < 3; i++ {
			e.requireStamped(t, imageOf(i), newerDB.BuiltTime)
		}
		e.waitBuilt(t, olderDB.BuiltTime)
		return e
	}

	t.Run("renewed", func(t *testing.T) {
		e := moved(t)
		e.runtime.Feed(vulnerabilities, newerDB, []collector.Ref{collector.Ref(imageOf(0))})
		e.answerCalls(t, 8, 9)
		e.waitBuilt(t, newerDB.BuiltTime)
	})
	t.Run("runs nowhere", func(t *testing.T) {
		e := moved(t)
		ran, err := records.FleetEvidence(presenceOf(imageOf(0)), workloads, local)
		require.NoError(t, err)
		require.NoError(t, e.api.Delete(t.Context(), ran))
		e.waitBuilt(t, newerDB.BuiltTime)
	})
	t.Run("under a former name", func(t *testing.T) {
		e := moved(t)
		former := vulnerableOf(imageOf(0))
		former.Type = evidenceschema.FormerType(vulnerablePackages)
		_, _, err := e.store.Put(t.Context(), vulnerabilities, former, "", map[string]string{
			records.AnnotationInputs: inputsDigest(), records.AnnotationFeeds: feedsOf(olderDB),
			records.AnnotationFeedsBuilt: olderDB.BuiltTime.Format(time.RFC3339),
		})
		require.NoError(t, err)
		// The index tells of the records in order, so that the scan of another image comes once the runtime holds the
		// former answer.
		e.runs(t, imageOf(3))
		e.answerCalls(t, 8, 10)
		e.runtime.Feed(vulnerabilities, newerDB, []collector.Ref{collector.Ref(imageOf(0))})
		e.answerCalls(t, 10, 11)
		e.requireStamped(t, imageOf(0), newerDB.BuiltTime)
		e.waitBuilt(t, newerDB.BuiltTime)
	})
	t.Run("while its collector is away", func(t *testing.T) {
		e := moved(t)
		e.clock.Step((grace + 1) * time.Second)
		e.catalog.Tick(e.clock.Now())
		require.Empty(t, e.catalog.Operations())
		e.waitBuilt(t, olderDB.BuiltTime)
	})
}

// An answer asked right after the collector told of a new database, before a heartbeat brought it into the catalog,
// carries the new database's time, though its versions are still the older ones. Once the collector restarts with an
// older database, which the deployer reports, the next answer carries the older time.
func TestAnAnswerRightAfterAnUpdateHasTheNewTime(t *testing.T) {
	matching := collectorOf(vulnerabilities, declaredBy(vulnerabilitiesDeclared().Capabilities, olderDB))
	e := newEnv(t, collectorOf(scanner, scannerDeclared()), matching)
	e.renews(matching)
	e.runs(t, image)
	e.answerCalls(t, 0, 2)
	e.requireStamped(t, image, olderDB.BuiltTime)

	e.runtime.Feed(vulnerabilities, newerDB, nil)
	e.answerCalls(t, 2, 3)
	e.requireCalls(t, 3)
	e.requireStamped(t, image, newerDB.BuiltTime)
	e.waitBuilt(t, newerDB.BuiltTime)

	e.clock.Step(time.Minute)
	e.runtime.Sync(matching.Collector, matching.declared) // restarted with olderDB
	e.renews(matching)
	_, _, err := e.store.Put(t.Context(), scanner, sbomOf(image, "openssl", "zlib"), "", scanned())
	require.NoError(t, err)
	e.answerCalls(t, 3, 4)
	e.requireCalls(t, 4)
	e.requireStamped(t, image, olderDB.BuiltTime)
	e.waitBuilt(t, olderDB.BuiltTime)
}

// Answers that fail to be renewed after the database moved on keep their age: the time stays the older database's.
func TestAnswersThatFailToBeRenewedKeepTheirAge(t *testing.T) {
	e, matching := datedEnv(t)
	e.declares(matching, newerDB)
	e.runtime.Feed(vulnerabilities, newerDB, nil)
	for i := 6; i < 9; i++ {
		e.invoker.call(t, i).end(unavailable)
	}
	e.requireCalls(t, 9)
	require.Never(t, func() bool { return !e.runtime.Built()[vulnerabilities].Equal(olderDB.BuiltTime) }, quiet, poll,
		"the time moved on though no answer was renewed")
}

// The stamps outlive the runtime: a second runtime over the same hub says the same, before it has asked anything, and
// before the deployer has reported the collector to it.
func TestAfterARestartTheStampsSayIt(t *testing.T) {
	e, matching := datedEnv(t)
	e.declares(matching, newerDB)
	e.runtime.Feed(vulnerabilities, newerDB, []collector.Ref{collector.Ref(imageOf(1))})
	e.answerCalls(t, 6, 7)
	e.requireStamped(t, imageOf(1), newerDB.BuiltTime)

	invoker := &fakeInvoker{}
	second := operations.New(operations.Options{
		Pool: invoker, Catalog: e.catalog, Bodies: hub.NewBodies(e.api), Store: e.store,
		Collectors: collectorsOf(t),
		Context:    func(context.Context) (*collectorv1beta1.Context, error) { return clusterContext, nil },
		Readers:    func(string, playbook.Ref) []engine.Key { return nil },
		Queue:      func([]engine.Key) {},
		Clock:      e.clock,
	})
	index(t, e.api, second)
	require.Equal(t, map[string]time.Time{vulnerabilities: olderDB.BuiltTime}, second.Built())
	require.Equal(t, e.runtime.Built(), second.Built())
	require.Zero(t, invoker.count())
}

// An answer from before the stamp counts from its own time, and the runtime asks nothing again because it lacks the
// stamp. Until the hub has loaded its records, nothing is told, since the current feed alone would seem younger.
func TestAnAnswerFromBeforeTheStampCountsFromItsOwnTime(t *testing.T) {
	scanning := collectorOf(scanner, scannerDeclared())
	matching := collectorOf(vulnerabilities, declaredBy(vulnerabilitiesDeclared().Capabilities, olderDB))
	e := envOf(t, scanning, matching)
	e.runs(t, image)
	input, digest, err := e.store.Put(t.Context(), scanner, sbomOf(image, "openssl"), "", scanned())
	require.NoError(t, err)
	given := t0.Add(-2 * time.Hour)
	_, _, err = e.store.Put(t.Context(), vulnerabilities, at(vulnerableOf(image), given), "", map[string]string{
		records.AnnotationInputs: inputsDigest(input + "=" + digest), records.AnnotationFeeds: feedsOf(olderDB),
	})
	require.NoError(t, err)
	require.Empty(t, e.runtime.Built(), "the current feed is told before the hub has loaded the answer")

	e.load(t)
	e.renews(scanning, matching)
	e.waitBuilt(t, given)
	e.requireCalls(t, 0)
}

// A feed that doesn't say when it was built, as the triage collector's, leaves its collector out, as one without any
// feed: neither their answers nor their feeds tell an age.
func TestAFeedWithoutATimeIsLeftOut(t *testing.T) {
	e := newEnv(t, collectorOf(scanner, scannerDeclared()), collectorOf(vulnerabilities, vulnerabilitiesDeclared()))
	require.Empty(t, e.runtime.Built())
	e.runs(t, image)
	e.answerCalls(t, 0, 2)
	e.stored(t, e.nameOf(vulnerabilities, vulnerablePackages, image))
	require.Never(t, func() bool { return len(e.runtime.Built()) > 0 }, quiet, poll, "a collector is told")
}

// feedsOf returns the stamp of an answer computed with feed alone.
func feedsOf(feed collector.Feed) string { return feed.Name + "=" + feed.Version }
