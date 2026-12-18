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

package match_test

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/bedag/vexplain/collectors/vulnerabilities/internal/grype"
	"github.com/bedag/vexplain/collectors/vulnerabilities/internal/match"
	collectorv1alpha2 "github.com/bedag/vexplain/sdk/api/collector/v1alpha2"
	"github.com/bedag/vexplain/sdk/collector"
	"github.com/bedag/vexplain/sdk/conformance"
	"github.com/bedag/vexplain/sdk/evidence"
)

// These tests run the vulnerabilities collector on a fake Grype, which answers from memory, and call its operation and its
// Watch directly. The wrapper of the real CLI has its own tests, in internal/grype.

const (
	// wait bounds how long a test waits for what must happen, and quiet how long it watches for what must not.
	wait  = 10 * time.Second
	quiet = 200 * time.Millisecond

	collectorName = "vulnerabilities"
	version       = "0.2.0"
	clusterName   = "cluster-a"
	matchName     = "match"
	// databaseSchedule is the schedule on which the operator has the database updated, and databaseFeed the feed that
	// is the version of the database in use.
	databaseSchedule = "database"
	databaseFeed     = "vulnerability-db"
	// The platforms that the image runs on, as its pods run them.
	platform, otherPlatform = "linux/arm64", "linux/amd64"

	pkgA, pkgB = "pkg-a", "pkg-b"
	typeAPK    = "apk"
	typeRPM    = "rpm"
	// The two packages of Alpine 3.12 that the SBOM of the image holds, by their names and versions, and Syft, which
	// found them.
	brotliName, brotliVersion = "brotli-libs", "1.0.9-r1"
	muslName, muslVersion     = "musl", "1.1.24-r8"
	// muslFixed is the version of musl that fixes CVE-2020-28928.
	muslFixed = "1.1.24-r10"
	syft      = "syft"
	// The CVSS version and a severity of the matches.
	cvss31, medium, fixedState = "3.1", "Medium", "fixed"
	// syftVersion is the version of Syft that made the SBOMs of the tests.
	syftVersion = "1.55.0"
)

var (
	// digest is the image that the SBOM is about, and the manifests are the platforms' that were scanned.
	digest        = "sha256:" + strings.Repeat("cd", 32)
	manifestARM64 = "sha256:" + strings.Repeat("ab", 32)
	manifestAMD64 = "sha256:" + strings.Repeat("ef", 32)

	// now is the time of the records.
	now = time.Date(2026, 12, 5, 9, 0, 0, 0, time.UTC)

	dbOne = grype.Database{Version: "v6.1.10+2026-10-30T06:23:28Z", Built: time.Date(2026, 10, 30, 6, 23, 28, 0, time.UTC)}
	dbTwo = grype.Database{Version: "v6.1.10+2026-10-31T06:24:11Z", Built: time.Date(2026, 10, 31, 6, 24, 11, 0, time.UTC)}

	critical = grype.Match{
		VulnerabilityID: "CVE-2026-111497", PackageID: pkgA, Severity: "Critical", FixState: "unknown",
		KnownExploited: true, PackageName: brotliName, PackageVersion: brotliVersion, PackageType: typeAPK,
		CVSS: []grype.CVSS{{Version: cvss31, Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}},
	}
	fixed = grype.Match{
		VulnerabilityID: "CVE-2020-28928", PackageID: pkgB, Severity: medium, FixState: fixedState,
		FixedVersions: []string{muslFixed}, PackageName: muslName, PackageVersion: muslVersion, PackageType: typeAPK,
	}
)

// fakeGrype is a Grype that answers from memory. It is without a database until its db is set, or an update sets it
// to afterUpdate.
type fakeGrype struct {
	mu          sync.Mutex
	db          *grype.Database
	afterUpdate *grype.Database
	matches     []grype.Match
	matchErr    error
	updateErr   error
	updates     int
	// updateGate, when set, holds every update until it is closed or the update's context ends, and updateStarted tells
	// that an update began. updateEnded says that an update has returned.
	updateGate    chan struct{}
	updateStarted chan struct{}
	updateEnded   bool
	// sboms holds the content of the file that each match was asked to read, and paths the paths of the files.
	sboms [][]byte
	paths []string
	// started tells that a match began, and gate, when set, holds every match until it is closed.
	started chan struct{}
	gate    chan struct{}
	// running counts the matches that run, and mostRunning the most that ran at once.
	running, mostRunning int
	// byDocument, when set, answers a match from the document that it is asked to read, instead of matches.
	byDocument func(document []byte) []grype.Match
}

func newGrype(db *grype.Database, matches ...grype.Match) *fakeGrype {
	return &fakeGrype{db: db, matches: matches, started: make(chan struct{}, 16), updateStarted: make(chan struct{}, 16)}
}

func (g *fakeGrype) Match(ctx context.Context, sbomPath string) ([]grype.Match, error) {
	content, err := os.ReadFile(sbomPath)
	g.mu.Lock()
	g.sboms = append(g.sboms, content)
	g.paths = append(g.paths, sbomPath)
	g.running++
	g.mostRunning = max(g.mostRunning, g.running)
	gate, matches, matchErr := g.gate, slices.Clone(g.matches), g.matchErr
	g.mu.Unlock()
	defer func() {
		g.mu.Lock()
		g.running--
		g.mu.Unlock()
	}()
	g.started <- struct{}{}
	if err != nil {
		return nil, err
	}
	if gate != nil {
		select {
		case <-gate:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if g.byDocument != nil {
		return g.byDocument(content), matchErr
	}
	return matches, matchErr
}

func (g *fakeGrype) Update(ctx context.Context) error {
	g.mu.Lock()
	g.updates++
	gate := g.updateGate
	g.mu.Unlock()
	g.updateStarted <- struct{}{}
	if gate != nil {
		select {
		case <-gate:
		case <-ctx.Done():
			g.mu.Lock()
			g.updateEnded = true
			g.mu.Unlock()
			return ctx.Err()
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.updateEnded = true
	if g.updateErr != nil {
		return g.updateErr
	}
	if g.afterUpdate != nil {
		g.db = g.afterUpdate
	}
	return nil
}

func (g *fakeGrype) Status(context.Context) (grype.Database, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.db == nil {
		return grype.Database{}, errors.New("no database")
	}
	return *g.db, nil
}

func (g *fakeGrype) updateCount() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.updates
}

func (g *fakeGrype) matched() (sboms [][]byte, paths []string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.sboms), slices.Clone(g.paths)
}

// clock is the vulnerabilities collector's timer: the test fires each wait of the vulnerabilities collector, and reads how long it asked to wait.
type clock struct {
	waits chan time.Duration
	fire  chan time.Time
}

func newClock() *clock {
	return &clock{waits: make(chan time.Duration, 64), fire: make(chan time.Time)}
}

func (c *clock) After(d time.Duration) <-chan time.Time {
	c.waits <- d
	return c.fire
}

// waited returns the next wait that the vulnerabilities collector asked for.
func (c *clock) waited(t *testing.T) time.Duration {
	t.Helper()
	select {
	case d := <-c.waits:
		return d
	case <-time.After(wait):
		require.FailNow(t, "the vulnerabilities collector asked for no wait")
		return 0
	}
}

// tick lets the wait that the vulnerabilities collector is in end.
func (c *clock) tick(t *testing.T) {
	t.Helper()
	select {
	case c.fire <- time.Now():
	case <-time.After(wait):
		require.FailNow(t, "the vulnerabilities collector waits for no time")
	}
}

// collectorOf returns the vulnerabilities collector on the fake Grype, whose database directory is dir.
func collectorOf(g *fakeGrype, dir string, c *clock) *match.Collector {
	return match.New(match.Options{Name: collectorName, Version: version, Grype: g, DBDir: dir, After: c.After,
		Now: func() time.Time { return now }})
}

// imageRef is the image of the digest, as a record names its subject.
func imageRef(name string) collector.Ref {
	return collector.Ref{Group: evidence.KindImage.Group, Kind: evidence.KindImage.Kind, Name: name}
}

// scanned is a platform of an SBOM that was scanned, with the distribution and the producer that the scan found.
func scanned(name, manifest string) evidence.SBOMPlatform {
	return evidence.SBOMPlatform{
		Platform: name, Digest: manifest, CoveragePercent: 100,
		Distro:   &evidence.Distro{ID: "alpine", Version: "3.12.0"},
		Producer: &evidence.Producer{Name: syft, Version: syftVersion},
	}
}

// exampleSBOM is the SBOM of the image on one platform: two packages of Alpine 3.12, one built from a source package of
// another name, as Syft found them.
func exampleSBOM() evidence.SBOM {
	return evidence.SBOM{
		Packages: []evidence.SBOMPackage{
			{
				ID: pkgA, Name: brotliName, Version: brotliVersion, Type: typeAPK, Platforms: []string{platform},
				PURL: "pkg:apk/alpine/brotli-libs@1.0.9-r1?arch=x86_64&distro=alpine-3.12.0&upstream=brotli",
				CPEs: []string{"cpe:2.3:a:brotli-libs:brotli-libs:1.0.9-r1:*:*:*:*:*:*:*"},
			},
			{
				ID: pkgB, Name: muslName, Version: muslVersion, Type: typeAPK, Platforms: []string{platform},
				PURL: "pkg:apk/alpine/musl@1.1.24-r8?arch=x86_64&distro=alpine-3.12.0",
				CPEs: []string{"cpe:2.3:a:musl-libc:musl:1.1.24-r8:*:*:*:*:*:*:*"},
			},
		},
		Platforms: []evidence.SBOMPlatform{scanned(platform, manifestARM64)},
	}
}

// sbomInput returns the SBOM record of the image, whose data is sbom, with the coverage, as vexplain hands it to match.
func sbomInput(t *testing.T, sbom any, coverage int32) collector.Input {
	t.Helper()
	data, err := json.Marshal(sbom)
	require.NoError(t, err)
	return collector.Input{
		Record: collector.Record{
			Type: evidence.TypeSBOM, Subject: imageRef(digest), Time: now, CoveragePercent: &coverage, Data: data,
		},
		Source: "scanner",
	}
}

// matchRequest is the request of match for the image, with the inputs.
func matchRequest(settings string, inputs ...collector.Input) collector.InvokeRequest {
	return collector.InvokeRequest{
		Operation: matchName, Subject: imageRef(digest), Settings: json.RawMessage(settings), Inputs: inputs,
		Context: collector.Context{Cluster: clusterName},
	}
}

// matchOf matches the SBOM, and returns the answer's one record, after checking it as the SDK's server does.
func matchOf(t *testing.T, m *match.Collector, sbom any) collector.Record {
	t.Helper()
	records, err := m.Invoke(t.Context(), matchRequest(`{}`, sbomInput(t, sbom, 100)))
	require.NoError(t, err)
	require.Len(t, records, 1)
	checker, err := collector.NewChecker(m.Capabilities().Produces)
	require.NoError(t, err)
	require.NoError(t, checker.Check(records[0]))
	return records[0]
}

// vulnerabilitiesOf returns the data of a vulnerable-packages record.
func vulnerabilitiesOf(t *testing.T, r collector.Record) []evidence.Match {
	t.Helper()
	var found evidence.VulnerablePackages
	require.NoError(t, json.Unmarshal(r.Data, &found))
	return found.Vulnerabilities
}

// loaded returns the vulnerabilities collector on the fake Grype, with its database loaded.
func loaded(t *testing.T, g *fakeGrype) *match.Collector {
	t.Helper()
	m := collectorOf(g, t.TempDir(), newClock())
	require.NoError(t, m.Load(t.Context()))
	return m
}

// ---- match ----

func TestMatchAnswersTheVulnerablePackagesOfTheImage(t *testing.T) {
	m := loaded(t, newGrype(&dbOne, fixed, critical))

	r := matchOf(t, m, exampleSBOM())

	require.Equal(t, evidence.TypeVulnerablePackages, r.Type)
	require.Equal(t, imageRef(digest), r.Subject)
	require.Equal(t, now, r.Time)
	require.Empty(t, r.Resources)
	require.Equal(t, []evidence.Match{
		{
			ID: "CVE-2020-28928/" + pkgB, Title: "CVE-2020-28928 in musl 1.1.24-r8",
			VulnerabilityID: "CVE-2020-28928", PackageID: pkgB, PackageName: muslName, PackageVersion: muslVersion,
			PackageType: typeAPK, Severity: medium, FixState: fixedState, FixedVersions: []string{muslFixed},
			FixTarget: muslFixed, UpdateTarget: muslFixed,
		},
		{
			ID: "CVE-2026-111497/" + pkgA, Title: "CVE-2026-111497 in brotli-libs 1.0.9-r1",
			VulnerabilityID: "CVE-2026-111497", PackageID: pkgA, PackageName: brotliName, PackageVersion: brotliVersion,
			PackageType: typeAPK, Severity: "Critical", FixState: "unknown", KnownExploited: true,
			CVSS: []evidence.CVSS{{Version: cvss31, Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}},
		},
	}, vulnerabilitiesOf(t, r), "severities, fix states and fixed versions, KEV and the CVSS vectors, as Grype gives them")
}

// A package that is vulnerable on one platform only is found, and one that is vulnerable on both is found once. Each
// scanned platform is matched from its own packages, and a platform that wasn't scanned is not matched.
func TestMatchFindsTheVulnerabilitiesOfEveryPlatform(t *testing.T) {
	g := newGrype(&dbOne)
	// Grype finds what it is asked about: brotli on every platform, and musl where the document has it.
	g.byDocument = func(document []byte) []grype.Match {
		found := []grype.Match{critical}
		if strings.Contains(string(document), `"id":"`+pkgB+`"`) {
			found = append(found, fixed)
		}
		return found
	}
	m := loaded(t, g)
	sbom := exampleSBOM()
	sbom.Packages[0].Platforms = []string{otherPlatform, platform}
	sbom.Packages[1].Platforms = []string{platform} // musl is on arm64 only
	sbom.Platforms = []evidence.SBOMPlatform{
		scanned(otherPlatform, manifestAMD64), scanned(platform, manifestARM64),
		{Platform: "linux/s390x", Failure: "NoMatchingPlatform"},
	}

	found := vulnerabilitiesOf(t, matchOf(t, m, sbom))

	require.Len(t, found, 2)
	ids := []string{found[0].VulnerabilityID, found[1].VulnerabilityID}
	require.ElementsMatch(t, []string{critical.VulnerabilityID, fixed.VulnerabilityID}, ids)
	documents, _ := g.matched()
	require.Len(t, documents, 2, "one match for each scanned platform")
	require.NotContains(t, string(documents[0]), pkgB, "the first platform runs no musl")
	require.Contains(t, string(documents[1]), pkgB)
}

// Matches of one vulnerability and package that differ, such as two matchers' answers, which Grype gives in no fixed
// order, merge into one that is the same whichever comes first, and as cautious as the most cautious of them.
func TestMatchesOfOneVulnerabilityAndPackageMergeTheSameWayInEveryOrder(t *testing.T) {
	vectorA, vectorB := "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H"
	lenient := grype.Match{
		VulnerabilityID: "CVE-2026-5", PackageID: pkgB, PackageName: muslName, PackageVersion: muslVersion,
		PackageType: typeAPK, Severity: medium, FixState: fixedState, FixedVersions: []string{muslFixed},
		CVSS: []grype.CVSS{{Version: cvss31, Vector: vectorA}}, EPSSPermille: new(int32(100)), EPSSDate: "2026-12-01",
		KnownExploited: true, KnownExploitedSince: "2026-11-03",
	}
	cautious := grype.Match{
		VulnerabilityID: "CVE-2026-5", PackageID: pkgB, PackageName: muslName, PackageVersion: muslVersion,
		PackageType: typeAPK, Severity: "High", FixState: "not-fixed", FixedVersions: []string{"1.1.24-r12"},
		CVSS: []grype.CVSS{{Version: "4.0", Vector: vectorB}}, KnownExploited: true, KnownExploitedSince: "2026-10-27",
		EPSSPermille: new(int32(300)), EPSSDate: "2026-12-02", Aliases: []string{"GHSA-aaaa"},
	}

	answers := make([][]evidence.Match, 0, 2)
	for _, order := range [][]grype.Match{{lenient, cautious}, {cautious, lenient}} {
		m := loaded(t, newGrype(&dbOne, order...))
		answers = append(answers, vulnerabilitiesOf(t, matchOf(t, m, exampleSBOM())))
	}

	require.Equal(t, answers[0], answers[1], "the same answer whichever order Grype gives the matches in")
	require.Len(t, answers[0], 1)
	merged := answers[0][0]
	require.Equal(t, "High", merged.Severity)
	require.Equal(t, "not-fixed", merged.FixState, "a state that names no fix outranks one that does")
	require.True(t, merged.KnownExploited)
	require.Equal(t, "2026-10-27", merged.KnownExploitedSince, "the earlier day")

	// Where only one of them names a day, that day stands, whichever comes first.
	cautious.KnownExploitedSince = ""
	for _, order := range [][]grype.Match{{lenient, cautious}, {cautious, lenient}} {
		m := loaded(t, newGrype(&dbOne, order...))
		one := vulnerabilitiesOf(t, matchOf(t, m, exampleSBOM()))
		require.Len(t, one, 1)
		require.Equal(t, "2026-11-03", one[0].KnownExploitedSince, "the one day that is named")
	}
	cautious.KnownExploitedSince = "2026-10-27"
	require.Equal(t, []string{muslFixed, "1.1.24-r12"}, merged.FixedVersions)
	require.Equal(t, []evidence.CVSS{{Version: cvss31, Vector: vectorA}, {Version: "4.0", Vector: vectorB}}, merged.CVSS)
	require.Equal(t, []string{"GHSA-aaaa"}, merged.Aliases)
	require.Equal(t, new(int32(300)), merged.EPSSPermille)
	require.Equal(t, "2026-12-02", merged.EPSSDate)
	require.Equal(t, merged.FixTarget, merged.UpdateTarget, "the update target follows from the merged match")
	require.NotEmpty(t, merged.UpdateTarget)
}

// Platforms of one name, such as the manifests that an arm node may pull, which scanned alike, make one document.
func TestPlatformsThatScannedAlikeAreMatchedOnce(t *testing.T) {
	g := newGrype(&dbOne, critical)
	m := loaded(t, g)
	sbom := exampleSBOM()
	sbom.Platforms = append(sbom.Platforms, scanned(platform, manifestAMD64))

	require.Len(t, vulnerabilitiesOf(t, matchOf(t, m, sbom)), 1)

	documents, _ := g.matched()
	require.Len(t, documents, 1)
}

// A platform's own document is matched as it is, with the packages of the other platforms' documents left out.
func TestMatchRunsGrypeOnThePlatformsOwnDocument(t *testing.T) {
	g := newGrype(&dbOne)
	m := loaded(t, g)
	sbom := exampleSBOM()
	sbom.Platforms[0].Document = &evidence.SBOMDocument{Format: evidence.SBOMFormatCycloneDXJSON,
		Content: json.RawMessage(`{"bomFormat": "CycloneDX"}`)}

	matchOf(t, m, sbom)

	documents, _ := g.matched()
	require.Len(t, documents, 1)
	require.JSONEq(t, `{"bomFormat": "CycloneDX"}`, string(documents[0]))
}

func TestTheAnswerCarriesTheSBOMsCoverage(t *testing.T) {
	m := loaded(t, newGrype(&dbOne, critical))
	sbom := exampleSBOM()
	sbom.Platforms = append(sbom.Platforms, evidence.SBOMPlatform{Platform: otherPlatform, Failure: "Unauthorized"})
	sbom.Platforms[0].CoveragePercent = 60

	records, err := m.Invoke(t.Context(), matchRequest(`{}`, sbomInput(t, sbom, 0)))

	require.NoError(t, err)
	require.Equal(t, new(int32(0)), records[0].CoveragePercent, "the SBOM record's coverage: the lowest of its platforms")
	records, err = m.Invoke(t.Context(), matchRequest(`{}`, sbomInput(t, sbom, 60)))
	require.NoError(t, err)
	require.Equal(t, new(int32(60)), records[0].CoveragePercent)
}

func TestNoVulnerabilityIsAnEmptyList(t *testing.T) {
	m := loaded(t, newGrype(&dbOne))

	r := matchOf(t, m, exampleSBOM())

	require.JSONEq(t, `{"vulnerabilities": []}`, string(r.Data))
}

// Grype reads the packages of a Syft JSON document. The vulnerabilities collector writes one of the platform's packages:
// each under its ID, which a match names, with its name, version, type, purl and CPEs, and with the source package of an
// OS package where Grype reads it from such a document, in its metadata: here the origin of an Alpine package, which
// its purl names in the qualifier upstream, and which is the package itself where the purl names none, as Syft writes
// it. The distribution and the producer are the platform's.
func TestMatchRunsGrypeOnADocumentOfThePlatformsPackagesAndLeavesNoFile(t *testing.T) {
	g := newGrype(&dbOne)
	m := loaded(t, g)

	matchOf(t, m, exampleSBOM())

	sboms, paths := g.matched()
	require.Len(t, sboms, 1)
	require.JSONEq(t, `{
		"artifacts": [
			{
				"id": "pkg-a", "name": "brotli-libs", "version": "1.0.9-r1", "type": "apk",
				"cpes": ["cpe:2.3:a:brotli-libs:brotli-libs:1.0.9-r1:*:*:*:*:*:*:*"],
				"purl": "pkg:apk/alpine/brotli-libs@1.0.9-r1?arch=x86_64&distro=alpine-3.12.0&upstream=brotli",
				"metadataType": "apk-db-entry", "metadata": {"originPackage": "brotli"}
			},
			{
				"id": "pkg-b", "name": "musl", "version": "1.1.24-r8", "type": "apk",
				"cpes": ["cpe:2.3:a:musl-libc:musl:1.1.24-r8:*:*:*:*:*:*:*"],
				"purl": "pkg:apk/alpine/musl@1.1.24-r8?arch=x86_64&distro=alpine-3.12.0",
				"metadataType": "apk-db-entry", "metadata": {"originPackage": "musl"}
			}
		],
		"artifactRelationships": [],
		"distro": {"id": "alpine", "versionID": "3.12.0"},
		"descriptor": {"name": "syft", "version": "1.55.0"},
		"schema": {
			"version": "16.1.11",
			"url": "https://raw.githubusercontent.com/anchore/syft/main/schema/json/schema-16.1.11.json"
		}
	}`, string(sboms[0]))
	require.NoFileExists(t, paths[0], "the SBOM is the image's, and stays no longer than its match")
}

// Before the collector has a database, a match fails as Unavailable, which vexplain asks again, and runs nothing.
func TestNoDatabaseYetIsUnavailable(t *testing.T) {
	g := newGrype(nil)
	m := collectorOf(g, t.TempDir(), newClock())

	records, err := m.Invoke(t.Context(), matchRequest(`{}`, sbomInput(t, exampleSBOM(), 100)))

	require.Empty(t, records)
	require.Equal(t, codes.Unavailable, status.Code(err))
	require.Equal(t, "no vulnerability database yet", status.Convert(err).Message())
	sboms, _ := g.matched()
	require.Empty(t, sboms, "Grype is not run without a database")
}

func TestMatchRefusesARequestThatDoesNotFitIt(t *testing.T) {
	m := loaded(t, newGrype(&dbOne))

	for name, req := range map[string]collector.InvokeRequest{
		"no input":              matchRequest(`{}`),
		"two inputs":            matchRequest(`{}`, sbomInput(t, exampleSBOM(), 100), sbomInput(t, exampleSBOM(), 100)),
		"settings out of range": matchRequest(`{"maxConcurrent": 9}`, sbomInput(t, exampleSBOM(), 100)),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := m.Invoke(t.Context(), req)

			require.Equal(t, codes.InvalidArgument, status.Code(err))
		})
	}
}

// An SBOM that isn't one, or names a package without an ID or a name, or two of one ID, or holds a document that Grype
// can't read as a document, is no input to match: Grype would take two packages of one ID for one, and a match must
// name its package by an ID of its own. The match fails, and runs nothing.
func TestMatchFailsForAnSBOMThatItCantMatch(t *testing.T) {
	g := newGrype(&dbOne)
	m := loaded(t, g)
	withPackages := func(change func(sbom *evidence.SBOM)) evidence.SBOM {
		sbom := exampleSBOM()
		change(&sbom)
		return sbom
	}
	withDocument := func(document evidence.SBOMDocument) evidence.SBOM {
		return withPackages(func(sbom *evidence.SBOM) { sbom.Platforms[0].Document = &document })
	}

	for name, data := range map[string]any{
		"packages that are null":   map[string]any{"packages": nil, "platforms": []any{}},
		"no packages":              map[string]any{"platforms": []any{}},
		"data that is no object":   []any{},
		"a package without an ID":  withPackages(func(sbom *evidence.SBOM) { sbom.Packages[1].ID = "" }),
		"a package without a name": withPackages(func(sbom *evidence.SBOM) { sbom.Packages[1].Name = "" }),
		"two packages of one ID":   withPackages(func(sbom *evidence.SBOM) { sbom.Packages[1].ID = sbom.Packages[0].ID }),
		"a format that Grype doesn't read": withDocument(evidence.SBOMDocument{Format: "cyclonedx-xml",
			Content: json.RawMessage(`{}`)}),
		"content that is no object": withDocument(evidence.SBOMDocument{Format: evidence.SBOMFormatSyftJSON,
			Content: json.RawMessage(`"{}"`)}),
		"content that is null": withDocument(evidence.SBOMDocument{Format: evidence.SBOMFormatSyftJSON,
			Content: json.RawMessage(`null`)}),
	} {
		t.Run(name, func(t *testing.T) {
			records, err := m.Invoke(t.Context(), matchRequest(`{}`, sbomInput(t, data, 100)))

			require.Empty(t, records)
			require.Equal(t, codes.InvalidArgument, status.Code(err), "%v", err)
		})
	}
	sboms, _ := g.matched()
	require.Empty(t, sboms)
}

// An image without packages, such as that of one static binary, has an SBOM all the same, in which Grype finds nothing.
func TestMatchOfAnSBOMWithoutPackages(t *testing.T) {
	g := newGrype(&dbOne)
	m := loaded(t, g)

	r := matchOf(t, m, evidence.SBOM{Platforms: []evidence.SBOMPlatform{scanned(platform, manifestARM64)}})

	require.JSONEq(t, `{"vulnerabilities": []}`, string(r.Data))
	sboms, _ := g.matched()
	require.Len(t, sboms, 1)
	var doc struct {
		Artifacts []any `json:"artifacts"`
	}
	require.NoError(t, json.Unmarshal(sboms[0], &doc))
	require.NotNil(t, doc.Artifacts)
	require.Empty(t, doc.Artifacts)
}

// A document that Grype can't read fails the match, as any failure of Grype does. The packages are no fallback: a
// document built from them would drop what only the producer's document holds, and match less without saying so.
func TestMatchOfADocumentThatGrypeCantReadFails(t *testing.T) {
	const unreadable = `{"bomFormat": "not CycloneDX"}`
	g := newGrype(&dbOne)
	g.matchErr = errors.New("grype match: exit status 1")
	m := loaded(t, g)
	sbom := exampleSBOM()
	sbom.Platforms[0].Document = &evidence.SBOMDocument{Format: evidence.SBOMFormatCycloneDXJSON,
		Content: json.RawMessage(unreadable)}

	records, err := m.Invoke(t.Context(), matchRequest(`{}`, sbomInput(t, sbom, 100)))

	require.ErrorContains(t, err, "exit status 1")
	require.Empty(t, records, "no answer is not an answer of no vulnerabilities")
	sboms, _ := g.matched()
	require.Len(t, sboms, 1, "Grype ran on the document, and not again on the packages")
	require.JSONEq(t, unreadable, string(sboms[0]))
}

func TestMatchReturnsAnErrorWhenGrypeFails(t *testing.T) {
	g := newGrype(&dbOne)
	g.matchErr = errors.New("grype match: exit status 1")
	m := loaded(t, g)

	records, err := m.Invoke(t.Context(), matchRequest(`{}`, sbomInput(t, exampleSBOM(), 100)))

	require.ErrorContains(t, err, "exit status 1")
	require.Empty(t, records)
}

func TestMatchFailsWhenAMatchIsNoEvidence(t *testing.T) {
	// A match that names no package would be refused by the schema of the vulnerable packages, and so by every reader.
	m := loaded(t, newGrype(&dbOne, grype.Match{VulnerabilityID: "CVE-2026-1", PackageID: pkgA}))

	records, err := m.Invoke(t.Context(), matchRequest(`{}`, sbomInput(t, exampleSBOM(), 100)))

	require.Empty(t, records)
	require.Equal(t, codes.Internal, status.Code(err))
}

// The vulnerabilities collector runs as many matches at once as maxConcurrent says, 2 by default, and the others wait for a place.
func TestMatchesRunAtMostMaxConcurrentAtOnce(t *testing.T) {
	for name, tc := range map[string]struct {
		settings string
		most     int
	}{"the default": {`{}`, 2}, "one": {`{"maxConcurrent": 1}`, 1}, "three": {`{"maxConcurrent": 3}`, 3}} {
		t.Run(name, func(t *testing.T) {
			g := newGrype(&dbOne)
			g.gate = make(chan struct{})
			m := loaded(t, g)
			var done sync.WaitGroup
			for range tc.most + 2 {
				done.Go(func() {
					_, err := m.Invoke(t.Context(), matchRequest(tc.settings, sbomInput(t, exampleSBOM(), 100)))
					assert.NoError(t, err)
				})
			}
			for range tc.most {
				<-g.started
			}
			select {
			case <-g.started:
				require.FailNow(t, "a match started above maxConcurrent")
			case <-time.After(quiet):
			}

			close(g.gate)
			done.Wait()

			require.Equal(t, tc.most, g.mostRunning)
		})
	}
}

func TestAMatchThatWaitsForAPlaceStopsWithItsContext(t *testing.T) {
	g := newGrype(&dbOne)
	g.gate = make(chan struct{})
	m := loaded(t, g)
	ctx, cancel := context.WithCancel(t.Context())
	var done sync.WaitGroup
	done.Go(func() {
		_, _ = m.Invoke(t.Context(), matchRequest(`{"maxConcurrent": 1}`, sbomInput(t, exampleSBOM(), 100)))
	})
	<-g.started
	errs := make(chan error, 1)
	go func() {
		_, err := m.Invoke(ctx, matchRequest(`{"maxConcurrent": 1}`, sbomInput(t, exampleSBOM(), 100)))
		errs <- err
	}()

	cancel()

	select {
	case err := <-errs:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(wait):
		require.FailNow(t, "a match that waits for a place doesn't stop")
	}
	close(g.gate)
	done.Wait()
}

// ---- watch ----

// ---- watch ----

// The calls of the sink, as their names: a feed change is named for its feed and version.
const callSynced = "Synced"

func changed(db grype.Database) string { return "FeedChanged " + databaseFeed + " " + db.Version }

// sink records what a Watch sends, as calls named by their kind.
type sink struct{ calls chan string }

func newSink() *sink { return &sink{calls: make(chan string, 64)} }

func (s *sink) Put(collector.Record) error         { s.calls <- "Put"; return nil }
func (s *sink) Delete(string, collector.Ref) error { s.calls <- "Delete"; return nil }
func (s *sink) Synced() error                      { s.calls <- callSynced; return nil }
func (s *sink) FeedChanged(feed collector.Feed, subjects ...collector.Ref) error {
	if len(subjects) > 0 {
		s.calls <- "FeedChanged with subjects"
		return nil
	}
	s.calls <- "FeedChanged " + feed.Name + " " + feed.Version
	return nil
}

// next returns the next call of the sink.
func (s *sink) next(t *testing.T) string {
	t.Helper()
	select {
	case call := <-s.calls:
		return call
	case <-time.After(wait):
		require.FailNow(t, "the Watch sent nothing")
		return ""
	}
}

// silent checks that the Watch sends nothing for as long as quiet.
func (s *sink) silent(t *testing.T) {
	t.Helper()
	select {
	case call := <-s.calls:
		require.FailNow(t, "the Watch sent "+call)
	case <-time.After(quiet):
	}
}

// watching starts a Watch of the vulnerabilities collector with the settings, and returns what it sends, and a stop that ends it, checks
// that it returned nil, and waits for it.
func watching(t *testing.T, m *match.Collector, settings string) (*sink, func()) {
	t.Helper()
	s := newSink()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- m.Watch(ctx, collector.WatchRequest{
			Role: collector.RoleHub, Settings: json.RawMessage(settings), Context: collector.Context{Cluster: clusterName},
		}, s)
	}()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			cancel()
			select {
			case err := <-done:
				assert.NoError(t, err)
			case <-time.After(wait):
				assert.Fail(t, "the Watch didn't stop with its context")
			}
		})
	}
	t.Cleanup(stop)
	return s, stop
}

// maintaining starts the maintainer of the vulnerabilities collector, which main starts, and returns a stop that ends
// it, checks that it returned nil, and waits for it.
func maintaining(t *testing.T, m *match.Collector) func() {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- m.Maintain(ctx) }()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			cancel()
			select {
			case err := <-done:
				assert.NoError(t, err)
			case <-time.After(wait):
				assert.Fail(t, "the maintainer didn't stop with its context")
			}
		})
	}
	t.Cleanup(stop)
	return stop
}

// maintained starts the maintainer of a collector whose volume holds a database, and waits until it has loaded it, so
// that a Watch that opens next finds it, as one of a running collector does.
func maintained(t *testing.T, m *match.Collector) func() {
	t.Helper()
	stop := maintaining(t, m)
	require.Eventually(t, func() bool { return len(m.Feeds()) == 1 }, wait, 10*time.Millisecond)
	return stop
}

// fire fires the schedule database with the settings.
func fire(m *match.Collector, settings string) error {
	return m.Fire(context.Background(), collector.FireRequest{
		Schedule: databaseSchedule, Settings: json.RawMessage(settings), Context: collector.Context{Cluster: clusterName},
	})
}

// opening checks that a Watch ends its initial events, which hold no record, and says nothing of the database that
// it finds.
func opening(t *testing.T, s *sink) {
	t.Helper()
	require.Equal(t, callSynced, s.next(t))
	s.silent(t)
}

// A Watch sends no record, and says nothing of a database that is in use when it begins: GetInfo's feeds carry its version.
func TestWatchSendsNoRecordAndSaysNothingOfTheDatabaseThatItFinds(t *testing.T) {
	g := newGrype(&dbOne)
	m := collectorOf(g, t.TempDir(), newClock())
	maintained(t, m)

	s, _ := watching(t, m, `{}`)

	opening(t, s)
	require.Zero(t, g.updateCount(), "a database that is there needs no update")
}

// The maintainer loads the database on its own: no request has to tell it where it is.
func TestTheMaintainerLoadsTheDatabaseOfAVolumeBeforeAnyRequest(t *testing.T) {
	g := newGrype(&dbOne)
	m := collectorOf(g, t.TempDir(), newClock())
	require.Empty(t, m.Feeds(), "there is no database before it is loaded")

	maintaining(t, m)

	require.Eventually(t, func() bool { return len(m.Feeds()) == 1 }, wait, 10*time.Millisecond)
	require.Equal(t, []collector.Feed{{Name: databaseFeed, Version: dbOne.Version, BuiltTime: dbOne.Built}}, m.Feeds())
	time.Sleep(quiet)
	require.Zero(t, g.updateCount(), "a restart with a database on the volume downloads nothing")
}

func TestWithoutADatabaseTheFirstSettingsMakeItUpdateOnline(t *testing.T) {
	g := newGrype(nil)
	g.afterUpdate = &dbOne
	m := collectorOf(g, t.TempDir(), newClock())
	maintaining(t, m)
	time.Sleep(quiet)
	require.Zero(t, g.updateCount(), "the maintainer knows no settings yet, so it doesn't know whether it may download")

	s, _ := watching(t, m, `{}`)

	require.Equal(t, callSynced, s.next(t), "the initial events don't wait for a download")
	require.Equal(t, changed(dbOne), s.next(t), "the first database is a change: no answer was made on another")
	require.Equal(t, 1, g.updateCount())
	require.Equal(t, dbOne.Version, m.Feeds()[0].Version)
}

func TestFireUpdatesTheDatabaseAndEveryOpenWatchSaysFeedChanged(t *testing.T) {
	g := newGrype(&dbOne)
	g.afterUpdate = &dbTwo
	m := collectorOf(g, t.TempDir(), newClock())
	maintained(t, m)
	first, _ := watching(t, m, `{}`)
	opening(t, first)
	second, _ := watching(t, m, `{}`)
	opening(t, second)

	require.NoError(t, fire(m, `{}`))

	require.Equal(t, changed(dbTwo), first.next(t))
	require.Equal(t, changed(dbTwo), second.next(t))
	first.silent(t)
	second.silent(t)
	require.Equal(t, 1, g.updateCount(), "two Watches share one maintainer, which updates once")
	require.Equal(t, collector.Feed{Name: databaseFeed, Version: dbTwo.Version, BuiltTime: dbTwo.Built}, m.Feeds()[0])

	// A fire that finds the same database says nothing.
	require.NoError(t, fire(m, `{}`))
	require.Eventually(t, func() bool { return g.updateCount() == 2 }, wait, 10*time.Millisecond)
	first.silent(t)
	second.silent(t)
}

func TestFireReturnsAtOnceAndAFireDuringAnUpdateDoesNothing(t *testing.T) {
	g := newGrype(&dbOne)
	g.afterUpdate = &dbTwo
	g.updateGate = make(chan struct{})
	m := collectorOf(g, t.TempDir(), newClock())
	maintained(t, m)
	s, _ := watching(t, m, `{}`)
	opening(t, s)

	require.NoError(t, fire(m, `{}`), "the update runs in the background")
	<-g.updateStarted
	require.NoError(t, fire(m, `{}`))
	require.NoError(t, fire(m, `{}`))
	s.silent(t)

	close(g.updateGate)
	require.Equal(t, changed(dbTwo), s.next(t))
	require.Equal(t, 1, g.updateCount(), "the fires during the update started none")
}

func TestFireKeepsTheDatabaseWhenTheUpdateFails(t *testing.T) {
	g := newGrype(&dbOne)
	g.updateErr = errors.New("grype update: exit status 1")
	m := collectorOf(g, t.TempDir(), newClock())
	maintained(t, m)
	s, _ := watching(t, m, `{}`)
	opening(t, s)

	require.NoError(t, fire(m, `{}`))

	require.Eventually(t, func() bool { return g.updateCount() == 1 }, wait, 10*time.Millisecond)
	s.silent(t)
	require.Equal(t, dbOne.Version, m.Feeds()[0].Version)
	_, err := m.Invoke(t.Context(), matchRequest(`{}`, sbomInput(t, exampleSBOM(), 100)))
	require.NoError(t, err, "the vulnerabilities collector still matches with the database that it has")
}

func TestWithoutADatabaseItTriesAgainSoon(t *testing.T) {
	g := newGrype(nil)
	g.updateErr = errors.New("grype update: exit status 1")
	c := newClock()
	m := collectorOf(g, t.TempDir(), c)
	maintaining(t, m)
	s, _ := watching(t, m, `{}`)
	require.Equal(t, callSynced, s.next(t))

	require.Equal(t, time.Minute, c.waited(t), "without a database the vulnerabilities collector doesn't wait for a schedule")
	g.mu.Lock()
	g.updateErr, g.afterUpdate = nil, &dbOne
	g.mu.Unlock()
	c.tick(t)

	require.Equal(t, changed(dbOne), s.next(t))
}

func TestOfflineNeverUpdatesNotEvenOnAFire(t *testing.T) {
	for name, db := range map[string]*grype.Database{"with a database": &dbOne, "without one": nil} {
		t.Run(name, func(t *testing.T) {
			g := newGrype(db)
			g.afterUpdate = &dbTwo
			c := newClock()
			m := collectorOf(g, t.TempDir(), c)
			if db != nil {
				maintained(t, m)
			} else {
				maintaining(t, m)
			}

			s, _ := watching(t, m, `{"databaseUpdates": "Offline"}`)

			require.Equal(t, callSynced, s.next(t))
			require.NoError(t, fire(m, `{"databaseUpdates": "Offline"}`))
			s.silent(t)
			select {
			case d := <-c.waits:
				require.FailNow(t, "an offline vulnerabilities collector waits", d.String())
			default:
			}
			require.Zero(t, g.updateCount())
		})
	}
}

// The settings that the latest request carried are the ones that count: a fire with Online updates a collector that a
// Watch had set Offline.
func TestTheLatestSettingsCount(t *testing.T) {
	g := newGrype(&dbOne)
	g.afterUpdate = &dbTwo
	m := collectorOf(g, t.TempDir(), newClock())
	maintained(t, m)
	s, _ := watching(t, m, `{"databaseUpdates": "Offline"}`)
	opening(t, s)
	require.NoError(t, fire(m, `{"databaseUpdates": "Offline"}`))
	s.silent(t)

	require.NoError(t, fire(m, `{"databaseUpdates": "Online"}`))

	require.Equal(t, changed(dbTwo), s.next(t))
}

func TestFireRefusesSettingsThatAreWrong(t *testing.T) {
	m := collectorOf(newGrype(&dbOne), t.TempDir(), newClock())
	maintained(t, m)

	require.Error(t, fire(m, `{"databaseUpdates": "Sometimes"}`))
	require.Error(t, fire(m, `{"updateIntervalSeconds": 3600}`), "spec.triggers sets the schedule now")
}

// A seed is copied into the database directory when it holds no database, and the vulnerabilities collector then has one, offline too.
func TestTheFirstSettingsSeedTheDatabaseDirectoryWhenItHoldsNoDatabase(t *testing.T) {
	seed := filepath.Join(t.TempDir(), "grype-db")
	require.NoError(t, os.MkdirAll(filepath.Join(seed, "6"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(seed, databaseFile), []byte("database"), 0o644))
	dir := filepath.Join(t.TempDir(), "db")
	g := newGrype(nil)
	// The fake's database is valid once the seeded file is there, as Grype's is.
	m := match.New(match.Options{Name: collectorName, Version: version, DBDir: dir, After: newClock().After,
		Grype: &seededGrype{fakeGrype: g, file: filepath.Join(dir, databaseFile)}})
	maintaining(t, m)

	s, _ := watching(t, m, `{"databaseUpdates": "Offline", "seedDatabase": "`+seed+`"}`)

	require.Equal(t, callSynced, s.next(t))
	require.Equal(t, changed(dbOne), s.next(t), "the seeded database is the first one")
	require.FileExists(t, filepath.Join(dir, databaseFile))
	require.Zero(t, g.updateCount())
}

// databaseFile is where a database that Grype calls valid keeps its content, under the database directory.
const databaseFile = "6/vulnerability.db"

// seededGrype is a Grype whose database is valid when its file is there.
type seededGrype struct {
	*fakeGrype
	file string
}

func (g *seededGrype) Status(ctx context.Context) (grype.Database, error) {
	if _, err := os.Stat(g.file); err != nil {
		return grype.Database{}, errors.New("no database")
	}
	return dbOne, nil
}

func TestASeedIsNotCopiedOverADatabaseThatIsThere(t *testing.T) {
	seed := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(seed, "from-seed"), []byte("x"), 0o644))
	dir := t.TempDir()
	m := collectorOf(newGrype(&dbOne), dir, newClock())
	maintained(t, m)

	s, _ := watching(t, m, `{"databaseUpdates": "Offline", "seedDatabase": "`+seed+`"}`)

	opening(t, s)
	require.NoFileExists(t, filepath.Join(dir, "from-seed"))
}

// A Watch that opens again, for new settings or after a break, says nothing of a database that was replaced while none
// was open: GetInfo's feeds carry its version, which vexplain compares with the versions that it matched on.
func TestANewWatchSaysNothingOfADatabaseThatWasReplacedBeforeItOpened(t *testing.T) {
	g := newGrype(&dbOne)
	g.afterUpdate = &dbTwo
	m := collectorOf(g, t.TempDir(), newClock())
	maintained(t, m)
	s, stop := watching(t, m, `{}`)
	opening(t, s)
	stop()

	require.NoError(t, fire(m, `{}`))
	require.Eventually(t, func() bool { return m.Feeds()[0].Version == dbTwo.Version }, wait, 10*time.Millisecond)
	s, _ = watching(t, m, `{}`)

	opening(t, s)
}

func TestWatchRefusesSettingsThatAreOutOfRange(t *testing.T) {
	m := collectorOf(newGrype(&dbOne), t.TempDir(), newClock())

	for _, settings := range []string{`{"databaseUpdates": "Sometimes"}`, `{"updateIntervalSeconds": 3600}`} {
		err := m.Watch(t.Context(), collector.WatchRequest{Role: collector.RoleHub, Settings: json.RawMessage(settings)}, newSink())

		require.Error(t, err, settings)
	}
}

func TestAnUpdateWaitsForTheMatchesThatRun(t *testing.T) {
	g := newGrype(&dbOne)
	g.afterUpdate = &dbTwo
	g.gate = make(chan struct{})
	m := collectorOf(g, t.TempDir(), newClock())
	maintained(t, m)
	s, _ := watching(t, m, `{}`)
	opening(t, s)
	matched := make(chan error, 1)
	go func() {
		_, err := m.Invoke(t.Context(), matchRequest(`{}`, sbomInput(t, exampleSBOM(), 100)))
		matched <- err
	}()
	<-g.started

	require.NoError(t, fire(m, `{}`))
	s.silent(t) // the update waits for the match

	close(g.gate)
	require.NoError(t, <-matched)
	require.Equal(t, changed(dbTwo), s.next(t))
}

// The maintainer leaves no update running when it stops.
func TestTheMaintainerWaitsForAnUpdateThatRunsWhenItStops(t *testing.T) {
	g := newGrype(&dbOne)
	g.updateGate = make(chan struct{})
	m := collectorOf(g, t.TempDir(), newClock())
	stop := maintained(t, m)
	s, _ := watching(t, m, `{}`)
	opening(t, s)
	require.NoError(t, fire(m, `{}`))
	<-g.updateStarted

	stop() // the update's context ends, which ends the fake's update

	g.mu.Lock()
	defer g.mu.Unlock()
	require.True(t, g.updateEnded, "the update was over when the maintainer returned")
}

// ---- what the collector declares ----

// The capabilities say what the collector and vexplain's install agree on: the hub role, the operation match, about an
// image, which reads the SBOM and is asked again when it changes, and produces the image's vulnerable packages, which
// stay until they are replaced; a stream that carries no record, the schedule that updates the database, and the
// database as a feed.
func TestTheCapabilitiesOfTheCollector(t *testing.T) {
	m := collectorOf(newGrype(nil), t.TempDir(), newClock())

	require.Equal(t, collector.Info{Name: collectorName, Version: version}, m.Info())
	caps := m.Capabilities()
	require.Equal(t, []collector.Role{collector.RoleHub}, caps.Roles)
	require.True(t, caps.Watches, "it watches, to signal the changes of its database")
	require.Empty(t, caps.Kinds)
	data, ok := evidence.Schema(evidence.TypeVulnerablePackages)
	require.True(t, ok)
	require.Equal(t, []collector.EvidenceType{
		{Type: evidence.TypeVulnerablePackages, Subjects: []schema.GroupKind{evidence.KindImage}, Schema: data},
	}, caps.Produces)
	require.Equal(t, []collector.Operation{{
		Name: matchName, Description: caps.Operations[0].Description, Subject: evidence.KindImage,
		Produces: []string{evidence.TypeVulnerablePackages},
		Consumes: []collector.Consumed{{Type: evidence.TypeSBOM, OnChange: collector.OnChangeAsk}},
		When:     collector.WhenEverySubject, Timeout: 300 * time.Second,
	}}, caps.Operations)
	require.Empty(t, caps.Permissions, "the vulnerabilities collector reads nothing of the Kubernetes API")
	require.Equal(t, []collector.Schedule{{Name: databaseSchedule, Cron: "0 */6 * * *"}}, caps.Schedules)
	require.NoError(t, collector.CheckCapabilities(caps))
}

// serve serves the vulnerabilities collector on a listener that only the test reaches, until the test ends, and returns a connection to
// it.
func serve(t *testing.T, m *match.Collector) *grpc.ClientConn {
	t.Helper()
	listener := bufconn.Listen(1 << 20)
	health, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- collector.Serve(ctx, m, collector.Options{Insecure: true, GRPCListener: listener, HealthListener: health})
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			assert.NoError(t, err)
		case <-time.After(wait):
			assert.Fail(t, "the vulnerabilities collector didn't stop")
		}
	})
	conn, err := grpc.NewClient("passthrough:///bufconn",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return listener.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func validate(t *testing.T, conn *grpc.ClientConn, settings string) []string {
	t.Helper()
	resp, err := collectorv1alpha2.NewIdentityClient(conn).ValidateSettings(t.Context(),
		&collectorv1alpha2.ValidateSettingsRequest{Settings: []byte(settings)})
	require.NoError(t, err)
	return resp.GetProblems()
}

func TestTheSettingsAreChecked(t *testing.T) {
	conn := serve(t, collectorOf(newGrype(nil), t.TempDir(), newClock()))

	for _, valid := range []string{
		`{}`,
		`{"maxConcurrent": 8, "databaseUpdates": "Online"}`,
		`{"maxConcurrent": 1, "databaseUpdates": "Offline", "seedDatabase": "/opt/grype-db"}`,
	} {
		require.Empty(t, validate(t, conn, valid), valid)
	}
	for _, invalid := range []string{
		`{"maxConcurrent": 0}`,
		`{"maxConcurrent": 9}`,
		`{"maxConcurrent": 1.5}`,
		`{"updateIntervalSeconds": 21600}`,
		`{"databaseUpdates": "Sometimes"}`,
		`{"databaseUpdates": "offline"}`,
		`{"seedDatabase": ""}`,
		`{"seedDatabase": "opt/grype-db"}`,
		`{"seedDatabase": 3}`,
		`{"listen": ":8080"}`,
	} {
		require.NotEmpty(t, validate(t, conn, invalid), invalid)
	}
}

// A missing database fails each match, and is no failure of the collector: the health check that the deployer reads
// stays SERVING, since a first download can take longer than the deployer's grace.
func TestWithoutADatabaseTheHealthStaysServing(t *testing.T) {
	conn := serve(t, collectorOf(newGrype(nil), t.TempDir(), newClock()))

	resp, err := healthpb.NewHealthClient(conn).Check(t.Context(), &healthpb.HealthCheckRequest{})

	require.NoError(t, err)
	require.Equal(t, healthpb.HealthCheckResponse_SERVING, resp.GetStatus())
}

// After an update, the stream of the collector sends a change of its feed, without subjects, at the new version, and
// GetInfo lists the feed at that version.
func TestANewDatabaseIsAFeedChangeWithoutSubjects(t *testing.T) {
	g := newGrype(&dbOne)
	g.afterUpdate = &dbTwo
	m := collectorOf(g, t.TempDir(), newClock())
	maintained(t, m)
	conn := serve(t, m)
	ctx, cancel := context.WithTimeout(t.Context(), wait)
	defer cancel()
	info, err := collectorv1alpha2.NewIdentityClient(conn).GetInfo(ctx, &collectorv1alpha2.GetInfoRequest{})
	require.NoError(t, err)
	require.Len(t, info.GetFeeds(), 1)
	require.Equal(t, databaseFeed, info.GetFeeds()[0].GetName())
	require.Equal(t, dbOne.Version, info.GetFeeds()[0].GetVersion())
	stream, err := collectorv1alpha2.NewEvidenceClient(conn).Watch(ctx, &collectorv1alpha2.WatchRequest{
		Role: collectorv1alpha2.Role_ROLE_HUB, Settings: []byte(`{}`), Context: &collectorv1alpha2.Context{Cluster: clusterName},
	})
	require.NoError(t, err)
	first, err := stream.Recv()
	require.NoError(t, err)
	require.True(t, first.GetEvent().GetInitialEventsEnd(), "the stream carries no record: it is in sync at once")

	require.NoError(t, fire(m, `{}`))

	for {
		item, err := stream.Recv()
		require.NoError(t, err)
		if change := item.GetFeedChange(); change != nil {
			require.Equal(t, databaseFeed, change.GetFeed().GetName())
			require.Equal(t, dbTwo.Version, change.GetFeed().GetVersion())
			require.True(t, dbTwo.Built.Equal(change.GetFeed().GetBuiltTime().AsTime()))
			require.Empty(t, change.GetSubjects(), "none means every subject")
			break
		}
	}
	info, err = collectorv1alpha2.NewIdentityClient(conn).GetInfo(ctx, &collectorv1alpha2.GetInfoRequest{})
	require.NoError(t, err)
	require.Equal(t, dbTwo.Version, info.GetFeeds()[0].GetVersion())
}

// TestTheCollectorConforms runs the conformance suite of the SDK against the vulnerabilities collector, on a fake Grype
// with a database that it doesn't update.
func TestTheCollectorConforms(t *testing.T) {
	m := loaded(t, newGrype(&dbOne, fixed, critical))
	conn := serve(t, m)
	conformance.Run(t, conformance.Target{
		Dial:            func(context.Context) (*grpc.ClientConn, error) { return conn, nil },
		Settings:        json.RawMessage(`{"databaseUpdates": "Offline", "maxConcurrent": 3}`),
		InvalidSettings: json.RawMessage(`{"maxConcurrent": 9}`),
		Context:         collector.Context{Cluster: clusterName},
		Invocations: []conformance.Invocation{{
			Operation: matchName, Subject: imageRef(digest), Inputs: []collector.Input{sbomInput(t, exampleSBOM(), 100)},
		}},
	})
}
