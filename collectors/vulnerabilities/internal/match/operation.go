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

// Package match is the vulnerabilities collector: the hub's one vulnerability database. Its operation match turns the
// SBOM of an image into the image's vulnerable packages, by running the Grype CLI on the document of each platform
// that the SBOM scanned, or on a document of Syft's JSON that it makes of the platform's packages when the producer
// sent none. The database is one of its feeds: its Watch sends no record, and only says when the database in use has
// been replaced, so that vexplain matches the images again.
//
// The SBOM, and everything Grype writes about it, can hold text from an image that anyone may have built. So no
// failure, error or log line carries Grype's stderr, a piece of the SBOM, or the text of an error that holds one:
// package grype's errors are fixed texts, and Grype's stderr is logged at debug level only.
package match

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	grypeversion "github.com/anchore/grype/grype/version"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/bedag/vexplain/collectors/vulnerabilities/internal/grype"
	"github.com/bedag/vexplain/sdk/collector"
	"github.com/bedag/vexplain/sdk/evidence"
)

const (
	// operationName is the name of the operation that matches an image's SBOM, and matchTimeout how long a match may
	// take: it waits for a place, and for an update that holds the database.
	operationName = "match"
	matchTimeout  = 300 * time.Second
	// maxAge is how long an image's vulnerable packages count without a new match. In normal running a new database
	// renews them every day. When the matches fail or the SBOM is gone, a pass would otherwise stand for good. Five days
	// outlast a long weekend, and are the age at which Grype itself refuses its database.
	maxAge = 5 * 24 * time.Hour
	// scheduleName is the name of the collector's one schedule, which updates the database, and scheduleCron when the
	// operator fires it: every six hours, in UTC.
	scheduleName = "database"
	scheduleCron = "0 */6 * * *"
	// feedName is the name of the feed that is the version of the database in use.
	feedName = "vulnerability-db"
)

// Options configure a Collector.
type Options struct {
	// Name is the name of the collector's Collector, and Version the version that GetInfo reports.
	Name, Version string
	// Grype is the Grype CLI on the database in DBDir.
	Grype grype.Grype
	// DBDir is the database directory of Grype, into which a seed is copied.
	DBDir string
	// After returns a channel that gets the time once d has passed: how the vulnerabilities collector waits to update
	// the database again when it still has none. Nil means time.After. A test passes its own.
	After func(d time.Duration) <-chan time.Time
	// RetryDelay is how long the vulnerabilities collector waits to update again when it still has no database; the
	// next schedule can be hours away. Zero means a minute.
	RetryDelay time.Duration
	// Now tells the time of the records. Nil means time.Now.
	Now func() time.Time
}

// Collector is the vulnerabilities collector. It takes the hub role, watches only to say that its database has been
// replaced, has one operation, match, one schedule, database, which updates the database, and one feed, the
// database's version.
type Collector struct {
	opts Options

	// mu keeps matches and updates apart. Matches share it, and an update holds it alone, because an update replaces
	// the database's files under a match that reads them. The database that db names is replaced under the same lock,
	// so a match runs on one version of the database from start to end.
	mu sync.RWMutex
	// db is the database in use, or nil while there is none. It is read without mu, so that a match asked for during
	// an update, which can take minutes, learns that there is a database. Once set, it is never cleared: a failed
	// update keeps the old database.
	db atomic.Pointer[grype.Database]

	// notifyMu guards wake, which closes when the database in use is replaced: Watches come and go, and each says a
	// version once.
	notifyMu sync.Mutex
	wake     chan struct{}

	// settingsMu guards set, the settings that the latest request carried, known once there was a request, and
	// settingsChanged, which closes when they change.
	settingsMu      sync.Mutex
	set             settings
	known           bool
	settingsChanged chan struct{}

	// runMu guards runCtx, the context of the maintainer while it runs, which the updates that a fire starts run in.
	// updating is set while an update runs, and updates counts the updates that a fire started.
	runMu    sync.Mutex
	runCtx   context.Context
	updating atomic.Bool
	updates  sync.WaitGroup

	// slotsMu guards running, the matches that hold a place, and freed, which closes when one gives it back.
	slotsMu sync.Mutex
	running int
	freed   chan struct{}
}

// New returns the vulnerabilities collector.
func New(opts Options) *Collector {
	if opts.After == nil {
		opts.After = time.After
	}
	if opts.RetryDelay == 0 {
		opts.RetryDelay = time.Minute
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return &Collector{opts: opts, freed: make(chan struct{}), wake: make(chan struct{}), settingsChanged: make(chan struct{})}
}

// Info says that the collector is the vulnerabilities collector, at its version.
func (m *Collector) Info() collector.Info {
	return collector.Info{Name: m.opts.Name, Version: m.opts.Version}
}

// settingsSchema is the schema of the collector's settings.
const settingsSchema = `{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "description": "How the vulnerabilities collector keeps its vulnerability database and how many SBOMs it matches at once. A setting that is left out takes its default.",
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "maxConcurrent": {
      "description": "How many images are matched at once: a match that finds them all busy waits for one. 2 by default.",
      "type": "integer", "minimum": 1, "maximum": 8
    },
    "databaseUpdates": {
      "description": "Online updates the database, through the proxy of the collector's environment, when it has none and whenever the schedule database fires (spec.triggers). Offline never updates it: the database is the one that is there, or the seed. Online by default. More values may follow.",
      "type": "string", "enum": ["Online", "Offline"]
    },
    "seedDatabase": {
      "description": "The absolute path of a directory that holds a database, such as the one that the image carries for a cluster without internet. When the database directory holds no database, it is copied there before the database is loaded, once the collector has its settings.",
      "type": "string", "minLength": 1, "maxLength": 4096
    }
  }
}`

// Capabilities say that the collector takes the hub role. It watches, only to say that its database has been replaced,
// and has the operation match, which reads the SBOM of an image, asked again when it changes, and answers the image's
// vulnerable packages, for every image. The database's feed says when the records may have changed, and maxAge ends
// those that no match renews.
func (m *Collector) Capabilities() collector.Capabilities {
	data, _ := evidence.Schema(evidence.TypeVulnerablePackages)
	images := []schema.GroupKind{evidence.KindImage}
	return collector.Capabilities{
		Roles: []collector.Role{collector.RoleHub},
		Produces: []collector.EvidenceType{{Type: evidence.TypeVulnerablePackages, Subjects: images, Schema: data,
			MaxAge: maxAge}},
		Watches: true,
		Operations: []collector.Operation{{
			Name: operationName,
			Description: "Matches the packages of an image's SBOM against the vulnerability database: the image's " +
				"vulnerable packages, with severities, fixes, known exploitation and CVSS vectors.",
			Subject:  evidence.KindImage,
			Produces: []string{evidence.TypeVulnerablePackages},
			Consumes: []collector.Consumed{{Type: evidence.TypeSBOM, OnChange: collector.OnChangeAsk}},
			When:     collector.WhenEverySubject,
			Timeout:  matchTimeout,
		}},
		Schedules:      []collector.Schedule{{Name: scheduleName, Cron: scheduleCron}},
		SettingsSchema: []byte(settingsSchema),
	}
}

// The values of databaseUpdates. More values may follow.
const (
	updatesOnline  = "Online"
	updatesOffline = "Offline"
)

// settings are the collector's settings, with the defaults filled in.
type settings struct {
	MaxConcurrent   int32  `json:"maxConcurrent,omitempty"`
	DatabaseUpdates string `json:"databaseUpdates,omitempty"`
	SeedDatabase    string `json:"seedDatabase,omitempty"`
}

// ValidateSettings checks what the settings' schema can't: that the seed is an absolute path. It also holds the
// settings to their ranges, which the schema checks first, so that no caller needs to know the order.
func (m *Collector) ValidateSettings(raw json.RawMessage) []string {
	_, problems := settingsOf(raw)
	return problems
}

// settingsOf reads the settings, with the defaults for what they leave out, and returns what is wrong with them.
func settingsOf(raw json.RawMessage) (settings, []string) {
	set := settings{MaxConcurrent: 2, DatabaseUpdates: updatesOnline}
	if len(bytes.TrimSpace(raw)) > 0 {
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&set); err != nil {
			// The settings are the admin's own, so the decoder's error may name what it couldn't read.
			return settings{}, []string{"the settings can't be read: " + err.Error()}
		}
	}
	var problems []string
	if set.MaxConcurrent < 1 || set.MaxConcurrent > 8 {
		problems = append(problems, "maxConcurrent must be from 1 to 8")
	}
	if set.DatabaseUpdates != updatesOnline && set.DatabaseUpdates != updatesOffline {
		problems = append(problems, "databaseUpdates must be Online or Offline")
	}
	if set.SeedDatabase != "" && !strings.HasPrefix(set.SeedDatabase, "/") {
		problems = append(problems, "seedDatabase must be an absolute path")
	}
	return set, problems
}

// Invoke runs match for an image, with the SBOM of the image as the input:
//   - Without a database it fails with Unavailable, and runs nothing.
//   - It waits for one of maxConcurrent places, and runs Grype on the document of each platform that the SBOM
//     scanned, as it is. A platform without a document gets one of Syft's JSON that match makes of its packages
//     (documentOf). Grype reads each document from a file of match's own, which it removes afterwards. The documents
//     are matched on one database: an update waits for the match.
//   - It answers one record about the image: the union of the platforms' matches by vulnerability and package ID,
//     with the SBOM's coverage. The matches carry severities, fix states and fixed versions, and known exploitation
//     from Grype's own field, with the CVSS vectors besides. Each names its package by the package's ID in the SBOM.
//
// An input that holds no SBOM that match can match fails with InvalidArgument, and Grype's matches that no evidence
// can hold fail with Internal. An error is for no answer: Grype that fails, or a context that ended. It never means
// that there are no vulnerabilities. A document that Grype can't read is such an error: match never falls back to the
// packages, which would drop, without saying so, what only the document holds.
func (m *Collector) Invoke(ctx context.Context, req collector.InvokeRequest) ([]collector.Record, error) {
	set, problems := settingsOf(req.Settings)
	if len(problems) > 0 {
		return nil, status.Error(codes.InvalidArgument, "the settings: "+strings.Join(problems, "; "))
	}
	m.useSettings(set)
	if len(req.Inputs) != 1 {
		return nil, status.Error(codes.InvalidArgument, "the vulnerabilities collector takes the SBOM of the image as its one input")
	}
	input := req.Inputs[0]
	if m.db.Load() == nil {
		return nil, status.Error(codes.Unavailable, "no vulnerability database yet")
	}
	documents, why := documentsOf(input.Data)
	if why != "" {
		return nil, status.Error(codes.InvalidArgument, why)
	}
	release, err := m.takeSlot(ctx, int(set.MaxConcurrent))
	if err != nil {
		return nil, err
	}
	defer release()

	matches, err := m.run(ctx, documents)
	if err != nil {
		return nil, fmt.Errorf("match the packages of %s: %w", req.Subject.Name, err)
	}
	found := evidence.VulnerablePackages{Vulnerabilities: make([]evidence.Match, 0, len(matches))}
	formats := make([]grypeversion.Format, 0, len(matches))
	for _, match := range matches {
		m, format := matchOf(match)
		found.Vulnerabilities = append(found.Vulnerabilities, m)
		formats = append(formats, format)
	}
	setUpdateTargets(found.Vulnerabilities, formats)
	if !holdable(found) {
		// Grype's strings, which an image's SBOM chose, may be in the error, so it isn't passed on.
		return nil, status.Error(codes.Internal, "the matches of the database can't be made into evidence")
	}
	data, err := json.Marshal(found)
	if err != nil {
		return nil, status.Error(codes.Internal, "the matches of the database can't be made into evidence")
	}
	return []collector.Record{{
		Type: evidence.TypeVulnerablePackages, Subject: req.Subject, Time: m.opts.Now(),
		CoveragePercent: input.CoveragePercent, Data: data,
	}}, nil
}

// documentsOf returns the documents that Grype matches the SBOM from, one for each platform that the SBOM scanned
// (a platform without a digest wasn't), or why there are none, in a fixed text: the data must be an SBOM, whose
// packages each have a name and an ID of its own. Grype would take two packages of one ID for one, and a match names
// its package by the ID, as the rules that join a vulnerability to its package do. A platform's document is the
// producer's own, which must be in a format that Grype reads and a JSON object, or else one of Syft's JSON that
// documentOf makes of the platform's packages. The platforms that run an image alike make one document.
func documentsOf(data []byte) ([][]byte, string) {
	var sbom evidence.SBOM
	if json.Unmarshal(data, &sbom) != nil || sbom.Packages == nil {
		return nil, "the evidence holds no SBOM to match"
	}
	ids := make(map[string]bool, len(sbom.Packages))
	for _, p := range sbom.Packages {
		if p.ID == "" || p.Name == "" || ids[p.ID] {
			return nil, "the SBOM has a package without a name or an ID, or two of one ID"
		}
		ids[p.ID] = true
	}
	var documents [][]byte
	for _, platform := range sbom.Platforms {
		if platform.Digest == "" {
			continue
		}
		var document []byte
		if d := platform.Document; d != nil {
			trimmed := bytes.TrimLeft(d.Content, " \t\r\n")
			if !slices.Contains(documentFormats, d.Format) || len(trimmed) == 0 || trimmed[0] != '{' {
				return nil, "the SBOM's document is in no format that Grype reads, or is no JSON object"
			}
			document = d.Content
		} else {
			var err error
			if document, err = documentOf(platform, sbom.Packages); err != nil {
				// What can't be written is in the SBOM, which an image's scan made, so the error isn't passed on.
				return nil, "the SBOM can't be made into a document that Grype reads"
			}
		}
		if !slices.ContainsFunc(documents, func(d []byte) bool { return bytes.Equal(d, document) }) {
			documents = append(documents, document)
		}
	}
	return documents, ""
}

// documentFormats are the formats of an SBOM document that Grype reads.
var documentFormats = []string{
	evidence.SBOMFormatSyftJSON, evidence.SBOMFormatCycloneDXJSON, evidence.SBOMFormatSPDXJSON,
}

// run runs Grype on each document while it holds the database for reading, so that all of them are matched on one
// version, and returns the matches by vulnerability and package ID, sorted by them. Matches of one vulnerability and
// package, which two platforms or two of Grype's matchers can make, are merged into one that is the same whatever order
// they came in (mergeMatches).
func (m *Collector) run(ctx context.Context, documents [][]byte) ([]grype.Match, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var union []grype.Match
	at := map[[2]string]int{}
	for _, document := range documents {
		matches, err := m.runOne(ctx, document)
		if err != nil {
			return nil, err
		}
		for _, match := range matches {
			key := [2]string{match.VulnerabilityID, match.PackageID}
			if i, ok := at[key]; ok {
				union[i] = mergeMatches(union[i], match)
			} else {
				at[key] = len(union)
				union = append(union, match)
			}
		}
	}
	slices.SortStableFunc(union, func(a, b grype.Match) int {
		return cmp.Or(cmp.Compare(a.VulnerabilityID, b.VulnerabilityID), cmp.Compare(a.PackageID, b.PackageID))
	})
	return union, nil
}

// runOne runs Grype on a document, which it writes to a file that it removes afterwards.
func (m *Collector) runOne(ctx context.Context, document []byte) ([]grype.Match, error) {
	path, err := writeSBOM(document)
	if err != nil {
		return nil, errors.New("write the SBOM to a file")
	}
	defer func() { _ = os.Remove(path) }()
	return m.opts.Grype.Match(ctx, path)
}

// writeSBOM writes the SBOM to a file of its own under os.TempDir(), and returns its path. The Collector's runtime
// config mounts a volume there, because the root filesystem is read-only.
func writeSBOM(sbom []byte) (string, error) {
	f, err := os.CreateTemp("", "sbom-*.json")
	if err != nil {
		return "", err
	}
	_, err = f.Write(sbom)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

// holdable reports whether the schema of the vulnerable packages takes every match: it asks for a vulnerability, a package ID and
// a package name, and for a version, a fixed version and a CVSS vector that aren't empty where they are given. Grype
// gives each in practice, but what it gives follows its database and the SBOM, which an image's scan made, and evidence
// that a reader refuses is worse than a failure that says so.
func holdable(found evidence.VulnerablePackages) bool {
	for _, m := range found.Vulnerabilities {
		if m.VulnerabilityID == "" || m.PackageID == "" || m.PackageName == "" ||
			slices.Contains(m.FixedVersions, "") {
			return false
		}
		for _, score := range m.CVSS {
			if score.Version == "" || score.Vector == "" {
				return false
			}
		}
	}
	return true
}

// ---- the places of the matches ----

// takeSlot waits until fewer than maxConcurrent matches hold a place, and takes one, until ctx ends. It returns the
// function that gives the place back.
func (m *Collector) takeSlot(ctx context.Context, maxConcurrent int) (func(), error) {
	for {
		m.slotsMu.Lock()
		if m.running < maxConcurrent {
			m.running++
			m.slotsMu.Unlock()
			var once sync.Once
			return func() { once.Do(m.giveSlotBack) }, nil
		}
		freed := m.freed
		m.slotsMu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-freed:
		}
	}
}

// giveSlotBack frees a place, and tells the matches that wait.
func (m *Collector) giveSlotBack() {
	m.slotsMu.Lock()
	defer m.slotsMu.Unlock()
	m.running--
	close(m.freed)
	m.freed = make(chan struct{})
}
