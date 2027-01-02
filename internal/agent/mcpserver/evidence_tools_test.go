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

package mcpserver_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/utils/ptr"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	fleetv1beta1 "github.com/bedag/vexplain/api/fleet/v1beta1"
	"github.com/bedag/vexplain/internal/agent/cases"
	"github.com/bedag/vexplain/internal/agent/evidence"
	"github.com/bedag/vexplain/internal/agent/mcpserver/mcpservertest"
)

// advisoryType is a type whose records are about a vulnerability, which a key names.
const advisoryType = "ch.bedag.vexplain.advisory.v1alpha1"

// vulnerability is the kind that advisoryType's records are about.
var vulnerability = schema.GroupKind{Group: "vexplain.bedag.ch", Kind: "Vulnerability"}

// withAdvisories lets the agent ask for the advisory of the case's vulnerability, and puts that advisory and another
// vulnerability's into the hub.
func withAdvisories(c *mcpservertest.Setup) {
	c.Playbook.Spec.Triage.Evidence.OnDemand = append(c.Playbook.Spec.Triage.Evidence.OnDemand,
		configv1beta1.TriageEvidenceType{Name: "advisory", Type: advisoryType, Key: ptr.To("case.finding.vulnerabilityID")})
	c.Types[advisoryType] = evidence.Type{Subjects: []schema.GroupKind{vulnerability}}
	for _, id := range []string{"CVE-2026-0001", otherVulnerability} {
		c.Records = append(c.Records, evidence.Record{
			Name: id, Type: advisoryType, Source: "advisories", Time: mcpservertest.Start,
			Subject: fleetv1beta1.ObjectRef{Group: ptr.To(vulnerability.Group), Kind: vulnerability.Kind, Name: id},
			Data:    json.RawMessage(`{"id":"` + id + `"}`),
		})
	}
}

func TestATypeThatThePlaybookDoesntNameIsRefused(t *testing.T) {
	const secrets = "ch.bedag.vexplain.secrets.v1alpha1"
	s := mcpservertest.Serve(t, func(c *mcpservertest.Setup) {
		c.Types[secrets] = c.Types[mcpservertest.SBOMType]
		c.Records = append(c.Records, evidence.Record{Name: "secrets", Type: secrets, Source: mcpservertest.Source,
			Subject: cases.Ref(mcpservertest.Subject()), Time: mcpservertest.Start, Data: json.RawMessage(`{"found":"a-key"}`)})
	})
	session := s.Session(t, mcpservertest.BuiltinRunner)
	readCase(t, s, session)

	// The findings type is the finding's alone: the playbook lists it under neither include nor onDemand.
	for _, evidenceType := range []string{secrets, mcpservertest.FindingsType, "", "no-such-type"} {
		for tool, args := range map[string]map[string]any{
			queryEvidence:  {argCase: s.Handle, argType: evidenceType},
			searchEvidence: {argCase: s.Handle, argType: evidenceType, argQuery: "key"},
		} {
			text := refused(t, session, tool, args)
			require.NotContains(t, text, "a-key")
			if evidenceType != "" {
				require.Contains(t, text, "names no type", "%s refuses the type, and not something else", tool)
			}
		}
	}
	require.Len(t, entries(t, s), 3)
}

func TestATypeThatNothingServesIsRefused(t *testing.T) {
	s := mcpservertest.Serve(t, func(c *mcpservertest.Setup) { delete(c.Types, mcpservertest.PresenceType) })
	session := s.Session(t, mcpservertest.BuiltinRunner)
	text := refused(t, session, queryEvidence, map[string]any{argCase: s.Handle, argType: mcpservertest.PresenceType})
	require.Contains(t, text, mcpservertest.PresenceType)
	require.NotContains(t, text, "team-a", "nobody knows what an unserved type withholds")
	require.Empty(t, entries(t, s))
}

func TestAnotherSubjectIsRefused(t *testing.T) {
	s := mcpservertest.Serve(t, withAdvisories)
	session := s.Session(t, mcpservertest.BuiltinRunner)

	t.Run("a key before the case was read", func(t *testing.T) {
		text := refused(t, session, queryEvidence, map[string]any{argCase: s.Handle, argType: advisoryType})
		require.Contains(t, text, getCase)
		require.Empty(t, entries(t, s))
	})
	readCase(t, s, session)

	t.Run("a key for an entry without one", func(t *testing.T) {
		refused(t, session, queryEvidence,
			map[string]any{argCase: s.Handle, argType: mcpservertest.PresenceType, argKey: "sha256:bb22"})
	})
	t.Run("a key other than the entry's", func(t *testing.T) {
		text := refused(t, session, queryEvidence, map[string]any{argCase: s.Handle, argType: advisoryType, argKey: otherVulnerability})
		require.NotContains(t, text, `"id"`)
	})
	require.Len(t, entries(t, s), 3)

	t.Run("the entry's key, named or not", func(t *testing.T) {
		for _, args := range []map[string]any{
			{argCase: s.Handle, argType: advisoryType},
			{argCase: s.Handle, argType: advisoryType, argKey: "CVE-2026-0001"},
		} {
			got := records(t, session, args)
			require.Len(t, got, 1)
			require.Equal(t, "ev-4", got[0].ID)
			require.Contains(t, got[0].Excerpt, "CVE-2026-0001")
			require.Equal(t, "CVE-2026-0001", got[0].Record["subject"].(map[string]any)["name"])
		}
		require.Len(t, entries(t, s), 4)
	})
}

// A key is evaluated over the whole finding, withheld fields included, so the text of its error is not the caller's
// to read: the refusal names the type alone.
func TestAKeyThatFailsSaysNothingOfTheFinding(t *testing.T) {
	for name, key := range map[string]string{
		"a key that fails":            `case.finding.sources[7]`,
		"a key that gives no text":    `case.finding.sources`,
		"a key that doesn't compile":  `case.finding.`,
		"a key that names no subject": `""`,
	} {
		t.Run(name, func(t *testing.T) {
			s := mcpservertest.Serve(t, withAdvisories, func(c *mcpservertest.Setup) {
				onDemand := c.Playbook.Spec.Triage.Evidence.OnDemand
				onDemand[len(onDemand)-1].Key = ptr.To(key)
			})
			session := s.Session(t, mcpservertest.BuiltinRunner)
			readCase(t, s, session)
			text := refused(t, session, queryEvidence, map[string]any{argCase: s.Handle, argType: advisoryType})
			require.Contains(t, text, advisoryType)
			for _, leaked := range []string{"security.example", "sources", "index", "list", "Syntax"} {
				require.NotContains(t, text, leaked)
			}
			require.Len(t, entries(t, s), 3)
		})
	}
}

// A key can read the counts of the case, which nobody knows once the hub holds no result of it.
func TestAKeyedQueryForACaseWithoutAResultInTheHubIsRefused(t *testing.T) {
	s := mcpservertest.Serve(t, withAdvisories)
	session := s.Session(t, mcpservertest.BuiltinRunner)
	readCase(t, s, session)
	var results fleetv1beta1.ResultList
	require.NoError(t, s.Client.List(t.Context(), &results))
	for i := range results.Items {
		require.NoError(t, s.Client.Delete(t.Context(), &results.Items[i]))
	}

	text := refused(t, session, queryEvidence, map[string]any{argCase: s.Handle, argType: advisoryType})
	require.Contains(t, text, noResult)
	require.Len(t, entries(t, s), 3)

	// A type without a key reads the case's subject alone, and is still served.
	require.Len(t, records(t, session, arguments(s.Handle)[queryEvidence]), 1)
}

func TestAStaleRecordIsShownAsStale(t *testing.T) {
	since := mcpservertest.Start.Add(-time.Hour)
	s := mcpservertest.Serve(t, func(c *mcpservertest.Setup) {
		for i := range c.Records {
			if c.Records[i].Type == mcpservertest.PresenceType {
				c.Records[i].StaleSince = &since
			}
		}
	})
	got := records(t, s.Session(t, mcpservertest.BuiltinRunner), arguments(s.Handle)[queryEvidence])
	require.Len(t, got, 1)
	require.True(t, got[0].Stale)
	require.Equal(t, "Evidence", got[0].Kind)
	require.Equal(t, "cluster-a", got[0].Record["cluster"])

	stored := entries(t, s)
	require.Len(t, stored, 1)
	require.Equal(t, since, *stored[0].Record.StaleSince, "the ledger says so too, for the check of a proposal")
	require.Equal(t, queryEvidence, stored[0].Tool)
}

func TestAQueryThatFindsNoRecordWritesNothing(t *testing.T) {
	s := mcpservertest.Serve(t, func(c *mcpservertest.Setup) {
		c.Records = c.Records[:2] // without the presence record
	})
	got := records(t, s.Session(t, mcpservertest.BuiltinRunner), arguments(s.Handle)[queryEvidence])
	require.NotNil(t, got)
	require.Empty(t, got)
	require.Empty(t, entries(t, s))
}

func TestTheSameQueryTwiceReturnsTheFirstEntry(t *testing.T) {
	s := mcpservertest.Serve(t)
	session := s.Session(t, mcpservertest.BuiltinRunner)
	readCase(t, s, session)

	first := records(t, session, arguments(s.Handle)[queryEvidence])
	require.Len(t, first, 1)
	require.Equal(t, "ev-4", first[0].ID)
	require.Equal(t, first, records(t, session, arguments(s.Handle)[queryEvidence]))
	require.Len(t, entries(t, s), 4)

	// A record that the case included is the entry that get_case wrote.
	included := records(t, session, map[string]any{argCase: s.Handle, argType: mcpservertest.SBOMType})
	require.Len(t, included, 1)
	require.Equal(t, ev2, included[0].ID)
	require.Len(t, entries(t, s), 4)

	// The same record with other data is another entry.
	changed := record(t, mcpservertest.PresenceType)
	changed.Cluster, changed.Data = ptr.To("cluster-b"), json.RawMessage(`{"workloads":[]}`)
	s.Evidence.Put(changed)
	both := records(t, session, arguments(s.Handle)[queryEvidence])
	require.Len(t, both, 2)
	require.Equal(t, []string{"ev-4", "ev-5"}, []string{both[0].ID, both[1].ID})
}

// A playbook's validation asks for an entry of a type, so a record that equals another type's but for its type is an
// entry of its own.
func TestARecordOfAnotherTypeIsAnotherEntry(t *testing.T) {
	s := mcpservertest.Serve(t, func(c *mcpservertest.Setup) {
		presence := record(t, mcpservertest.SBOMType)
		presence.Name, presence.Type = "presence", mcpservertest.PresenceType
		c.Records = append(c.Records[:2], presence) // in place of the presence record
	})
	session := s.Session(t, mcpservertest.BuiltinRunner)
	readCase(t, s, session) // writes the SBOM as ev-2

	got := records(t, session, arguments(s.Handle)[queryEvidence])
	require.Len(t, got, 1)
	require.Equal(t, "ev-4", got[0].ID)
	require.Equal(t, mcpservertest.PresenceType, got[0].Record["type"])
	require.Len(t, entries(t, s), 4)
}

// matches is search_evidence's result.
type matches struct {
	Matches []struct {
		ID    string `json:"id"`
		Path  string `json:"path"`
		Value string `json:"value"`
	} `json:"matches"`
	Total int `json:"total"`
}

// search calls search_evidence for the SBOM, which must succeed.
func search(t *testing.T, s *mcpservertest.Served, query string) matches {
	t.Helper()
	text, isError := call(t, s.Session(t, mcpservertest.BuiltinRunner), searchEvidence,
		map[string]any{argCase: s.Handle, argType: mcpservertest.SBOMType, argQuery: query})
	require.False(t, isError, text)
	var found matches
	require.NoError(t, json.Unmarshal([]byte(text), &found))
	return found
}

func TestSearchFindsPathsAndValues(t *testing.T) {
	s := mcpservertest.Serve(t)
	readCase(t, s, s.Session(t, mcpservertest.BuiltinRunner))

	found := search(t, s, "brotli|zlib")
	require.Equal(t, 2, found.Total)
	require.Len(t, found.Matches, 2)
	require.Equal(t, ev2, found.Matches[0].ID)
	require.Equal(t, "/packages/2/name", found.Matches[0].Path)
	require.Equal(t, "zlib1g", found.Matches[0].Value)
	require.Equal(t, "/packages/3/name", found.Matches[1].Path)
	require.Equal(t, "libbrotli1", found.Matches[1].Value)

	byPath := search(t, s, "DISTRIBUTION")
	require.Equal(t, 1, byPath.Total)
	require.Equal(t, "/distribution", byPath.Matches[0].Path)
	require.Equal(t, "debian-12", byPath.Matches[0].Value)

	none := search(t, s, " openssl | ")
	require.Zero(t, none.Total)
	require.NotNil(t, none.Matches)

	require.Len(t, entries(t, s), 3, "a search writes no entry")
}

func TestSearchReturnsAtMostFiftyMatches(t *testing.T) {
	s := mcpservertest.Serve(t, withData(mcpservertest.SBOMType, sbom(60, func(i int) string { return fmt.Sprintf("lib-%d", i) })))
	readCase(t, s, s.Session(t, mcpservertest.BuiltinRunner))
	found := search(t, s, "lib-")
	require.Equal(t, 60, found.Total)
	require.Len(t, found.Matches, 50)
}

func TestSearchRefusesWhatItCantAnswer(t *testing.T) {
	s := mcpservertest.Serve(t)
	session := s.Session(t, mcpservertest.BuiltinRunner)
	readCase(t, s, session)

	// No record of the type is in the run: an empty answer would read as "nothing matches".
	text := refused(t, session, searchEvidence,
		map[string]any{argCase: s.Handle, argType: mcpservertest.PresenceType, argQuery: "web"})
	require.Contains(t, text, queryEvidence)
	refused(t, session, searchEvidence, map[string]any{argCase: s.Handle, argType: mcpservertest.SBOMType, argQuery: " | "})
}

func TestReadPagesThroughAnEntry(t *testing.T) {
	data := sbom(400, func(i int) string { return fmt.Sprintf("bibliothèque-%d", i) })
	s := mcpservertest.Serve(t, withData(mcpservertest.SBOMType, data))
	session := s.Session(t, mcpservertest.BuiltinRunner)
	file := readCase(t, s, session)
	require.Less(t, file.Records[0].Bytes, file.Records[0].Total)

	var whole strings.Builder
	whole.WriteString(file.Records[0].Excerpt)
	offset, pages := file.Records[0].Bytes, 0
	for offset < file.Records[0].Total {
		page := answer(t, session, readEvidence, map[string]any{argCase: s.Handle, fieldID: ev2, argOffset: offset, "limit": 1001})
		require.Equal(t, ev2, page[fieldID])
		require.InDelta(t, offset, page[argOffset], 0)
		require.InDelta(t, file.Records[0].Total, page["total"], 0)
		text := page[argText].(string)
		require.InDelta(t, len(text), page["bytes"], 0)
		require.NotEmpty(t, text)
		require.LessOrEqual(t, len(text), 1001)
		whole.WriteString(text)
		offset += len(text)
		pages++
	}
	require.Greater(t, pages, 3)
	var want bytes.Buffer
	require.NoError(t, json.Indent(&want, data, "", " "))
	require.JSONEq(t, want.String(), whole.String(), "the pages add up to the record")

	past := answer(t, session, readEvidence, map[string]any{argCase: s.Handle, fieldID: ev2, argOffset: offset})
	require.Empty(t, past[argText])
	require.Len(t, entries(t, s), 3, "reading writes no entry")
}

func TestReadTakesAtMostAToolResult(t *testing.T) {
	data := sbom(600, func(i int) string { return fmt.Sprintf("library-%d", i) })
	s := mcpservertest.Serve(t, withData(mcpservertest.SBOMType, data),
		withLimits(configv1alpha1.AgentLimits{ToolResultMaxTokens: ptr.To(int32(256))}))
	session := s.Session(t, mcpservertest.BuiltinRunner)
	readCase(t, s, session)
	for _, args := range []map[string]any{
		{argCase: s.Handle, fieldID: ev2},
		{argCase: s.Handle, fieldID: ev2, "limit": 1000000},
	} {
		page := answer(t, session, readEvidence, args)
		require.LessOrEqual(t, len(page[argText].(string)), 1024)
		require.NotEmpty(t, page[argText])
	}
}

func TestReadRefusesAnEntryThatTheRunLacks(t *testing.T) {
	s := mcpservertest.Serve(t)
	session := s.Session(t, mcpservertest.BuiltinRunner)
	readCase(t, s, session)
	for _, id := range []string{"ev-4", "ev-0", "4", ""} {
		refused(t, session, readEvidence, map[string]any{argCase: s.Handle, fieldID: id})
	}
}
