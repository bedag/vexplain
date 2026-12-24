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
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/cases"
	"github.com/bedag/vexplain/internal/agent/evidence"
	"github.com/bedag/vexplain/internal/agent/ledger"
	"github.com/bedag/vexplain/internal/agent/mcpserver"
	"github.com/bedag/vexplain/internal/agent/mcpserver/mcpservertest"
	"github.com/bedag/vexplain/internal/agent/prompt"
)

// kindEvidence is the kind of a record's entry, as a tool shows it.
const kindEvidence = "Evidence"

// record returns the record of the type that the default case's hub holds.
func record(t *testing.T, evidenceType string) evidence.Record {
	t.Helper()
	all := mcpservertest.Default().Records
	i := slices.IndexFunc(all, func(r evidence.Record) bool { return r.Type == evidenceType })
	require.GreaterOrEqual(t, i, 0)
	return all[i]
}

func TestGetCaseWritesTheFindingThenTheIncludedRecords(t *testing.T) {
	s := mcpservertest.Serve(t)
	file := readCase(t, s, s.Session(t, mcpservertest.BuiltinRunner))

	got := entries(t, s)
	require.Len(t, got, 3)
	finding, sbomEntry, note := got[0], got[1], got[2]
	require.Equal(t, ev1, finding.ID)
	require.Equal(t, fleetv1alpha1.LedgerEntryEvidence, finding.Kind)
	require.Equal(t, mcpservertest.FindingsType, finding.Record.Type)
	require.JSONEq(t, `{"vulnerabilityID":"CVE-2026-0001","packageID":"pkg:deb/debian/libbrotli1@1.0.9",`+
		`"fixedVersion":"1.0.9-2+deb12u2","sources":["https://security.example/CVE-2026-0001"]}`, string(finding.Output))
	require.Equal(t, ev2, sbomEntry.ID)
	require.Equal(t, fleetv1alpha1.LedgerEntryEvidence, sbomEntry.Kind)
	require.Equal(t, mcpservertest.SBOMType, sbomEntry.Record.Type)
	require.Equal(t, mcpservertest.Source, sbomEntry.Record.Source)
	require.Equal(t, int32(100), *sbomEntry.Record.CoveragePercent)
	require.Equal(t, string(record(t, mcpservertest.SBOMType).Data), string(sbomEntry.Output), "the ledger keeps the record whole")
	require.Equal(t, "ev-3", note.ID)
	require.Equal(t, fleetv1alpha1.LedgerEntryContext, note.Kind)
	require.Equal(t, mcpservertest.Context, string(note.Output))
	for _, e := range got {
		require.True(t, e.OK, e.ID)
		require.Equal(t, mcpservertest.Start, e.Time, e.ID)
		require.Equal(t, getCase, e.Tool, e.ID)
	}

	want, err := cases.InputHash(mcpservertest.FindingKey(),
		map[string][]evidence.Record{mcpservertest.SBOMType: {record(t, mcpservertest.SBOMType)}})
	require.NoError(t, err)
	require.Equal(t, want, file.InputHash)

	require.Equal(t, ev1, file.Finding.ID)
	require.Equal(t, kindEvidence, file.Finding.Kind)
	require.False(t, file.Finding.Stale)
	require.Contains(t, file.Finding.Excerpt, "CVE-2026-0001")
	require.Len(t, file.Records, 1)
	require.Equal(t, ev2, file.Records[0].ID)
	require.Equal(t, kindEvidence, file.Records[0].Kind)
	require.Contains(t, file.Records[0].Excerpt, "libbrotli1")
	require.Equal(t, len(file.Records[0].Excerpt), file.Records[0].Bytes)
	require.Equal(t, file.Records[0].Bytes, file.Records[0].Total, "an entry that fits is whole")
	require.Equal(t, mcpservertest.SBOMType, file.Records[0].Record["type"])
	require.Equal(t, mcpservertest.Source, file.Records[0].Record["source"])
	require.InDelta(t, 100, file.Records[0].Record["coveragePercent"], 0)
	require.Equal(t, "Image", file.Records[0].Record["subject"].(map[string]any)["kind"])

	require.Equal(t, mcpservertest.Playbook, file.Case["playbook"])
	require.Equal(t, "sha256:aa11", file.Case["subject"].(map[string]any)["name"])
	require.InDelta(t, 2, file.Case["results"].(map[string]any)["warn"], 0, "the counts are those of the hub's results")
	require.InDelta(t, 2, file.Case["results"].(map[string]any)["resources"], 0)
	require.NotContains(t, file.Case, "finding", "the finding is shown once, as its entry")
	require.Equal(t, "default", file.ModelRef)
	require.InDelta(t, 900, file.Limits["timeoutSeconds"], 0)
	require.InDelta(t, 4000, file.Limits["toolResultMaxTokens"], 0)
	require.NotNil(t, file.Tools)
	require.Empty(t, file.Tools)
}

func TestGetCaseTwiceWritesOnce(t *testing.T) {
	s := mcpservertest.Serve(t)
	session := s.Session(t, mcpservertest.BuiltinRunner)
	first := readCase(t, s, session)

	// A record that changes after the hand-out changes nothing of what the run was given.
	changed := record(t, mcpservertest.SBOMType)
	changed.Source, changed.Data = "another-scanner", json.RawMessage(`{"packages":[]}`)
	s.Evidence.Put(changed)
	s.Clock.SetTime(mcpservertest.Start.Add(time.Minute))

	require.Equal(t, first, readCase(t, s, session))
	require.Len(t, entries(t, s), 3)
}

func TestGetCaseWithAMissingIncludedRecordEndsNothingAndWritesNothing(t *testing.T) {
	without := func(evidenceType string) func(*mcpservertest.Setup) {
		return func(c *mcpservertest.Setup) {
			c.Records = slices.DeleteFunc(c.Records, func(r evidence.Record) bool { return r.Type == evidenceType })
		}
	}
	stale := func(c *mcpservertest.Setup) {
		for i := range c.Records {
			if c.Records[i].Type == mcpservertest.SBOMType {
				c.Records[i].StaleSince = ptr.To(mcpservertest.Start)
			}
		}
	}
	unserved := func(c *mcpservertest.Setup) { delete(c.Types, mcpservertest.SBOMType) }
	for name, tc := range map[string]struct {
		prepare func(*mcpservertest.Setup)
		names   string
	}{
		"no record of an included type":    {without(mcpservertest.SBOMType), mcpservertest.SBOMType},
		"a stale record of one":            {stale, mcpservertest.SBOMType},
		"an included type nothing serves":  {unserved, mcpservertest.SBOMType},
		"no fresh record with the finding": {without(mcpservertest.FindingsType), mcpservertest.FindingsType},
	} {
		t.Run(name, func(t *testing.T) {
			s := mcpservertest.Serve(t, tc.prepare)
			text := refused(t, s.Session(t, mcpservertest.BuiltinRunner), getCase, map[string]any{argCase: s.Handle})
			require.Contains(t, text, tc.names)
			require.Empty(t, entries(t, s))
			require.Nil(t, submission(t, s))
		})
	}
}

func TestACaseWithoutAFindingsLineStartsAtItsRecords(t *testing.T) {
	s := mcpservertest.Serve(t, func(c *mcpservertest.Setup) {
		c.Playbook.Spec.Findings = nil
		c.Assessment.Spec.FindingKey = nil
		c.Assessment.Status.InvestigationRef = nil
	})
	file := readCase(t, s, s.Session(t, mcpservertest.BuiltinRunner))
	require.Nil(t, file.Finding)
	require.Equal(t, ev1, file.Records[0].ID)
	require.Empty(t, file.Instructions["investigation"])
	got := entries(t, s)
	require.Len(t, got, 1, "no finding, and no context without an Investigation")
	require.Equal(t, mcpservertest.SBOMType, got[0].Record.Type)
}

func TestTheInstructionsComeInFourParts(t *testing.T) {
	const procedure = "Settle whether the fix is installed before anything else."
	s := mcpservertest.Serve(t, func(c *mcpservertest.Setup) {
		c.Playbook.Spec.Triage.Instructions = &configv1alpha1.Instructions{
			ConfigMapKeyRef: &configv1alpha1.ConfigMapKeyRef{Name: "container-cves-instructions", Key: instructionsKey}}
		c.Objects = append(c.Objects, &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Namespace: mcpservertest.Namespace, Name: "container-cves-instructions"},
			Data:       map[string]string{instructionsKey: procedure}})
	})
	file := readCase(t, s, s.Session(t, mcpservertest.BuiltinRunner))
	require.Equal(t, map[string]string{
		"contract":      prompt.Contract(),
		"playbook":      procedure,
		"profile":       "Write for an operator on call.",
		"investigation": mcpservertest.Context,
	}, file.Instructions)
}

func TestInstructionsThatAreMissingAreNeverReplaced(t *testing.T) {
	s := mcpservertest.Serve(t, func(c *mcpservertest.Setup) {
		c.Playbook.Spec.Triage.Instructions = &configv1alpha1.Instructions{
			ConfigMapKeyRef: &configv1alpha1.ConfigMapKeyRef{Name: "gone", Key: instructionsKey}}
	})
	text := refused(t, s.Session(t, mcpservertest.BuiltinRunner), getCase, map[string]any{argCase: s.Handle})
	require.Contains(t, text, "gone")
	require.Empty(t, entries(t, s))
}

func TestTheContextOfAnotherInvestigationOfTheSameNameIsNotGiven(t *testing.T) {
	s := mcpservertest.Serve(t, func(c *mcpservertest.Setup) { c.Investigation.UID = "5b0c1f8e-0000-4000-8000-000000000002" })
	file := readCase(t, s, s.Session(t, mcpservertest.BuiltinRunner))
	require.Empty(t, file.Instructions["investigation"])
	require.Len(t, entries(t, s), 2)
}

func TestOwnerValuesNeverReachWhatIsShown(t *testing.T) {
	const owner = "owner-of-the-shop"
	s := mcpservertest.Serve(t,
		withData(mcpservertest.PresenceType, json.RawMessage(
			`{"workloads":[{"namespace":"shop","name":"web","labels":{"owner":"`+owner+`"}}]}`)),
		func(c *mcpservertest.Setup) {
			c.Types[mcpservertest.PresenceType] = evidence.Type{
				Subjects: c.Types[mcpservertest.PresenceType].Subjects, Withheld: []string{"/workloads/0/labels"}}
			c.Playbook.Spec.Triage.Evidence = &configv1alpha1.TriageEvidence{Include: []configv1alpha1.TriageEvidenceType{
				{Type: mcpservertest.SBOMType}, {Type: mcpservertest.PresenceType}}}
		})
	session := s.Session(t, mcpservertest.BuiltinRunner)

	file := readCase(t, s, session)
	presence := file.Records[1]
	require.Contains(t, presence.Excerpt, `"web"`)
	for name, args := range map[string]map[string]any{
		getCase:        {argCase: s.Handle},
		queryEvidence:  {argCase: s.Handle, argType: mcpservertest.PresenceType},
		searchEvidence: {argCase: s.Handle, argType: mcpservertest.PresenceType, argQuery: "owner|labels|shop"},
		readEvidence:   {argCase: s.Handle, fieldID: presence.ID},
	} {
		text, isError := call(t, session, name, args)
		require.False(t, isError, text)
		require.NotContains(t, text, owner, name)
		require.NotContains(t, text, "labels", name)
	}

	got := entries(t, s)
	require.Len(t, got, 4)
	require.Contains(t, string(got[2].Output), owner, "the ledger keeps the record whole, for people")
}

// The case shows what its results say, as its results do in find_cases: the most common messages and property values, and
// how many more there are, while the playbook's validations read every value and no message.
func TestTheModelSeesWhatTheResultsSay(t *testing.T) {
	s := mcpservertest.Serve(t, func(c *mcpservertest.Setup) {
		n := 0
		for _, obj := range c.Objects {
			if result, isResult := obj.(*fleetv1alpha1.Result); isResult {
				result.Message, result.Properties = ptr.To("no fix exists"), map[string]string{epss: fmt.Sprintf("0.%d", n)}
				n++
			}
		}
		for i := range 5 {
			c.Objects = append(c.Objects, said(found(mcpservertest.Playbook, c.Assessment.Spec.Subject.Name,
				c.Assessment.Spec.FindingKey, fleetv1alpha1.OutcomeWarn, fmt.Sprintf("more-%d", i),
				map[string]string{epss: fmt.Sprintf("0.%d", i+2)}), fmt.Sprintf("message %d", i)))
		}
		c.Objects = append(c.Objects, said(found(mcpservertest.Playbook, c.Assessment.Spec.Subject.Name, keyOf(lookedUp),
			fleetv1alpha1.OutcomeWarn, "web", map[string]string{"other": "case"}), "another case of the image"))
		c.Playbook.Spec.Triage.Validations = []configv1alpha1.TriageValidation{{Name: "whole",
			Expression: `case.results.propertyValues.epss.size() == 7 && !has(case.results.messages)`, Message: "Not whole."}}
	})
	session := s.Session(t, mcpservertest.BuiltinRunner)

	file := readCase(t, s, session)
	results := file.Case["results"].(map[string]any)
	require.InDelta(t, 7, results["warn"], 0)
	require.Equal(t, []any{"no fix exists", "message 0", "message 1"}, results["messages"])
	require.InDelta(t, 3, results["messagesLeft"], 0)
	require.Equal(t, map[string]any{epss: []any{"0.0", "0.1", "0.2", "0.3", "0.4"}}, results["propertyValues"])
	require.Equal(t, map[string]any{epss: float64(2)}, results["propertyValuesLeft"])
	for _, e := range entries(t, s) {
		require.NotContains(t, string(e.Output), "no fix exists", "what the results say is no entry, so no claim cites it")
	}

	require.Equal(t, ended, answer(t, session, submitProposal, proposal(s.Handle, pass, ev2)),
		"the validation reads every value")
}

// The texts of a case's results count within its budget, and leave room for its finding.
func TestTheResultsTextsCountWithinTheCasesBudget(t *testing.T) {
	const tokens = 2500
	size := func(texts bool) int {
		s := mcpservertest.Serve(t, withLimits(configv1alpha1.AgentLimits{CaseFileMaxTokens: ptr.To[int32](tokens)}),
			withData(mcpservertest.SBOMType, sbom(500, func(i int) string { return fmt.Sprintf("package-%d", i) })),
			func(c *mcpservertest.Setup) {
				for _, obj := range c.Objects {
					if result, isResult := obj.(*fleetv1alpha1.Result); isResult && texts {
						result.Properties = map[string]string{}
						for p := range 32 {
							result.Properties[fmt.Sprintf("p%02d", p)] = strings.Repeat("x", 1000)
						}
					}
				}
			})
		file := readCase(t, s, s.Session(t, mcpservertest.BuiltinRunner))
		require.Positive(t, file.Finding.Bytes)
		return file.Finding.Bytes + file.Records[0].Bytes
	}
	without, with := size(false), size(true)
	require.LessOrEqual(t, without, tokens*4)
	require.InDelta(t, without-4000, with, 700, "the texts take at most 4000 bytes of it")
}

// At the smallest budget of a case, long texts take half of it, and the finding is still there.
func TestLongTextsLeaveRoomForTheFinding(t *testing.T) {
	s := mcpservertest.Serve(t, withLimits(configv1alpha1.AgentLimits{CaseFileMaxTokens: ptr.To[int32](1000)}),
		func(c *mcpservertest.Setup) {
			for _, obj := range c.Objects {
				if result, isResult := obj.(*fleetv1alpha1.Result); isResult {
					result.Message, result.Properties = ptr.To(strings.Repeat("m", 1300)), map[string]string{}
					for p := range 200 {
						result.Properties[fmt.Sprintf("p%03d-%s", p, strings.Repeat("n", 50))] = strings.Repeat("x", 100)
					}
				}
			}
		})

	file := readCase(t, s, s.Session(t, mcpservertest.BuiltinRunner))
	require.Positive(t, file.Finding.Bytes)
	require.Positive(t, file.Case["results"].(map[string]any)["propertyNamesLeft"])
}

func TestAFindingLosesWhatItsTypeWithholds(t *testing.T) {
	for _, pointer := range []string{"/vulnerabilities/*/sources", "/vulnerabilities/7/sources", "/*/*/sources"} {
		t.Run(pointer, func(t *testing.T) {
			s := mcpservertest.Serve(t, func(c *mcpservertest.Setup) {
				c.Types[mcpservertest.FindingsType] = evidence.Type{
					Subjects: c.Types[mcpservertest.FindingsType].Subjects, Withheld: []string{pointer}}
			})
			session := s.Session(t, mcpservertest.BuiltinRunner)
			file := readCase(t, s, session)
			require.Contains(t, file.Finding.Excerpt, "fixedVersion")
			require.NotContains(t, file.Finding.Excerpt, "security.example")
			text, _ := call(t, session, readEvidence, map[string]any{argCase: s.Handle, fieldID: ev1})
			require.NotContains(t, text, "security.example")
			require.Contains(t, string(entries(t, s)[0].Output), "security.example")
		})
	}
	for _, pointer := range []string{"", "/vulnerabilities", "/vulnerabilities/0", "vulnerabilities/*/sources"} {
		t.Run("all of it: "+pointer, func(t *testing.T) {
			s := mcpservertest.Serve(t, func(c *mcpservertest.Setup) {
				c.Types[mcpservertest.FindingsType] = evidence.Type{
					Subjects: c.Types[mcpservertest.FindingsType].Subjects, Withheld: []string{pointer}}
			})
			file := readCase(t, s, s.Session(t, mcpservertest.BuiltinRunner))
			require.Empty(t, file.Finding.Excerpt)
		})
	}
}

func TestTheCaseIsCutToItsLimit(t *testing.T) {
	big := sbom(600, func(i int) string { return fmt.Sprintf("library-%d", i) })
	s := mcpservertest.Serve(t, withData(mcpservertest.SBOMType, big),
		withLimits(configv1alpha1.AgentLimits{CaseFileMaxTokens: ptr.To(int32(1000))}),
		func(c *mcpservertest.Setup) {
			c.Playbook.Spec.Triage.Evidence.Include = append(c.Playbook.Spec.Triage.Evidence.Include,
				configv1alpha1.TriageEvidenceType{Type: mcpservertest.PresenceType})
		})
	file := readCase(t, s, s.Session(t, mcpservertest.BuiltinRunner))

	require.Equal(t, file.Finding.Bytes, file.Finding.Total, "the finding comes first, and whole")
	total := len(file.Finding.Excerpt)
	cut := 0
	for _, r := range file.Records {
		total += len(r.Excerpt)
		require.Equal(t, len(r.Excerpt), r.Bytes, r.ID)
		if r.Bytes < r.Total {
			cut++
			require.True(t, r.Excerpt == "" || strings.HasSuffix(r.Excerpt, "\n"), "%s is cut at a line", r.ID)
		}
	}
	require.LessOrEqual(t, total, 4000)
	require.Greater(t, total, 3000, "the case uses what it may")
	require.Equal(t, 2, cut, "the SBOM is cut, and nothing is left for the record after it")
	require.Equal(t, string(big), string(entries(t, s)[1].Output), "the ledger holds what the case cut")
}

func TestAnEntryIsCutToTheToolResultsLimit(t *testing.T) {
	big := sbom(600, func(i int) string { return fmt.Sprintf("library-%d", i) })
	s := mcpservertest.Serve(t, withData(mcpservertest.SBOMType, big),
		withLimits(configv1alpha1.AgentLimits{ToolResultMaxTokens: ptr.To(int32(256))}))
	session := s.Session(t, mcpservertest.BuiltinRunner)
	file := readCase(t, s, session)
	require.LessOrEqual(t, file.Records[0].Bytes, 1024)
	require.Less(t, file.Records[0].Bytes, file.Records[0].Total)

	again := records(t, session, map[string]any{argCase: s.Handle, argType: mcpservertest.SBOMType})
	require.Len(t, again, 1)
	require.LessOrEqual(t, again[0].Bytes, 1024)
}

// A runner ends its run before the gate closes, and the gate closes at the hand-out plus the timeout of the profile
// that the case was handed out to: a runner that received the case late learns how much of its time is left.
func TestGetCaseGivesTheDeadlineOfTheHandOut(t *testing.T) {
	s := mcpservertest.Serve(t, withLimits(configv1alpha1.AgentLimits{TimeoutSeconds: ptr.To(int32(600))}))
	s.Clock.SetTime(mcpservertest.Start.Add(time.Minute))
	text, isError := call(t, s.Session(t, mcpservertest.BuiltinRunner), getCase, map[string]any{argCase: s.Handle})
	require.False(t, isError, text)
	var file struct {
		Deadline string `json:"deadline"`
	}
	require.NoError(t, json.Unmarshal([]byte(text), &file))
	deadline, err := time.Parse(time.RFC3339, file.Deadline)
	require.NoError(t, err, "an RFC 3339 time")
	require.True(t, mcpservertest.Start.Add(10*time.Minute).Equal(deadline), "the hand-out plus timeoutSeconds: %s", deadline)
}

func TestGetCaseNamesTheToolsOfTheProfilesMCPServers(t *testing.T) {
	s := mcpservertest.Serve(t, forwarding(fetching()))
	require.Equal(t, []string{fetchTool}, readCase(t, s, s.Session(t, mcpservertest.BuiltinRunner)).Tools)
}

// The counts of a case that has no result in the hub are unknown, and a validation over them, such as "no result
// fails", would hold on zeros that nobody counted. So such a case is not served at all.
func TestACaseWithoutAResultInTheHubIsNotServed(t *testing.T) {
	s := mcpservertest.Serve(t, func(c *mcpservertest.Setup) {
		// The hub holds results of the subject's other finding alone.
		for _, object := range c.Objects {
			object.(*fleetv1alpha1.Result).Finding = map[string]string{"vulnerabilityID": otherVulnerability, "packageID": "pkg:deb/debian/zlib1g@1.2.13"}
		}
	})
	text := refused(t, s.Session(t, mcpservertest.BuiltinRunner), getCase, map[string]any{argCase: s.Handle})
	require.Contains(t, text, noResult)
	require.Empty(t, entries(t, s))
}

// What is withheld of an entry is decided by the entry and by the catalog's word on its type, never by the playbook as
// it is now: a playbook that is edited during a run must not uncover a finding's withheld fields.
func TestWhatAFindingWithholdsDoesntFollowThePlaybook(t *testing.T) {
	for name, edit := range map[string]func(*configv1alpha1.Playbook){
		"the findings line is gone":        func(p *configv1alpha1.Playbook) { p.Spec.Findings = nil },
		"the list has another name":        func(p *configv1alpha1.Playbook) { p.Spec.Findings.Each = "findings" },
		"the findings are of another type": func(p *configv1alpha1.Playbook) { p.Spec.Findings.Type = mcpservertest.SBOMType },
	} {
		t.Run(name, func(t *testing.T) {
			s := mcpservertest.Serve(t, func(c *mcpservertest.Setup) {
				c.Types[mcpservertest.FindingsType] = evidence.Type{
					Subjects: c.Types[mcpservertest.FindingsType].Subjects, Withheld: []string{"/vulnerabilities/*/sources"}}
				// The findings record is in the case too, so that a search reaches both its entry and the finding's.
				c.Playbook.Spec.Triage.Evidence.Include = append(c.Playbook.Spec.Triage.Evidence.Include,
					configv1alpha1.TriageEvidenceType{Type: mcpservertest.FindingsType})
			})
			session := s.Session(t, mcpservertest.BuiltinRunner)
			readCase(t, s, session)

			playbook := &configv1alpha1.Playbook{}
			require.NoError(t, s.Client.Get(t.Context(), client.ObjectKey{Name: mcpservertest.Playbook}, playbook))
			edit(playbook)
			require.NoError(t, s.Client.Update(t.Context(), playbook))

			for tool, args := range map[string]map[string]any{
				getCase:        {argCase: s.Handle},
				readEvidence:   {argCase: s.Handle, fieldID: ev1},
				searchEvidence: {argCase: s.Handle, argType: mcpservertest.FindingsType, argQuery: "security|sources|fixed"},
			} {
				text, _ := call(t, session, tool, args)
				require.NotContains(t, text, "security.example", tool)
			}
			text, isError := call(t, session, readEvidence, map[string]any{argCase: s.Handle, fieldID: ev1})
			require.False(t, isError, text)
			require.Contains(t, text, "fixedVersion", "the rest of the finding is still shown")
		})
	}
}

// appendEntry writes an entry into the served run's ledger, as a server of another version could have.
func appendEntry(t *testing.T, s *mcpservertest.Served, e ledger.Entry) {
	t.Helper()
	e.OK, e.Time = true, mcpservertest.Start
	_, err := s.Ledger.Append(t.Context(), s.Assessment.Name, 1, e)
	require.NoError(t, err)
}

// An entry of which nobody can say what it withholds shows nothing, and says so: read as an empty record, it would
// tell the agent that the record holds nothing.
func TestAnEntryThatCantBeShownSaysSo(t *testing.T) {
	sbomRecord := record(t, mcpservertest.SBOMType)
	t.Run("a finding that doesn't name its list", func(t *testing.T) {
		s := mcpservertest.Serve(t)
		findings := record(t, mcpservertest.FindingsType)
		appendEntry(t, s, ledger.Entry{Kind: fleetv1alpha1.LedgerEntryEvidence, Tool: getCase, Record: &findings,
			Arguments: json.RawMessage(`{"part":"finding"}`), Output: []byte(`{"sources":["https://security.example/x"]}`)})
		text := refused(t, s.Session(t, mcpservertest.BuiltinRunner), readEvidence, map[string]any{argCase: s.Handle, fieldID: ev1})
		require.Contains(t, text, cantBeShown)
		require.NotContains(t, text, "security.example")
	})
	t.Run("a record without its envelope", func(t *testing.T) {
		s := mcpservertest.Serve(t)
		appendEntry(t, s, ledger.Entry{Kind: fleetv1alpha1.LedgerEntryEvidence, Tool: queryEvidence, Output: sbomRecord.Data})
		text := refused(t, s.Session(t, mcpservertest.BuiltinRunner), readEvidence, map[string]any{argCase: s.Handle, fieldID: ev1})
		require.Contains(t, text, cantBeShown)
		require.NotContains(t, text, "libbrotli1")
	})
	t.Run("a record whose type is no longer served", func(t *testing.T) {
		var gone atomic.Bool
		s := mcpservertest.Serve(t, func(c *mcpservertest.Setup) {
			c.Options = func(o *mcpserver.Options) { o.Evidence = unserved{Reader: o.Evidence, gone: &gone} }
		})
		session := s.Session(t, mcpservertest.BuiltinRunner)
		require.Empty(t, readCase(t, s, session).Records[0].Note)
		gone.Store(true)

		shownNow := readCase(t, s, session).Records[0]
		require.Contains(t, shownNow.Note, cantBeShown)
		require.Empty(t, shownNow.Excerpt)
		require.Zero(t, shownNow.Total)
		for tool, args := range map[string]map[string]any{
			readEvidence:   {argCase: s.Handle, fieldID: ev2},
			searchEvidence: {argCase: s.Handle, argType: mcpservertest.SBOMType, argQuery: brotli},
		} {
			text := refused(t, session, tool, args)
			require.Contains(t, text, cantBeShown, tool)
			require.NotContains(t, text, "libbrotli1", tool)
		}
	})
	t.Run("a record whose data is no JSON", func(t *testing.T) {
		s := mcpservertest.Serve(t, withData(mcpservertest.SBOMType, json.RawMessage(`libbrotli1 1.0.9`)))
		session := s.Session(t, mcpservertest.BuiltinRunner)
		shownNow := readCase(t, s, session).Records[0]
		require.Contains(t, shownNow.Note, cantBeShown)
		require.Empty(t, shownNow.Excerpt)
		text := refused(t, session, searchEvidence, map[string]any{argCase: s.Handle, argType: mcpservertest.SBOMType, argQuery: brotli})
		require.Contains(t, text, cantBeShown)
	})
}

// unserved is the hub's evidence whose catalog stops serving the SBOM's type once gone is set.
type unserved struct {
	evidence.Reader
	gone *atomic.Bool
}

func (u unserved) Type(evidenceType string) (evidence.Type, bool, error) {
	if u.gone.Load() && evidenceType == mcpservertest.SBOMType {
		return evidence.Type{}, false, nil
	}
	return u.Reader.Type(evidenceType)
}

// unsynced is the hub's evidence before its reader has read the hub, once behind is set.
type unsynced struct {
	evidence.Reader
	behind *atomic.Bool
}

func (u unsynced) Type(evidenceType string) (evidence.Type, bool, error) {
	if u.behind.Load() {
		return evidence.Type{}, false, evidence.ErrNotSynced
	}
	return u.Reader.Type(evidenceType)
}

func (u unsynced) Records(ctx context.Context, evidenceType string, subject fleetv1alpha1.ObjectRef) (
	[]evidence.Record, error) {
	if u.behind.Load() {
		return nil, evidence.ErrNotSynced
	}
	return u.Reader.Records(ctx, evidenceType, subject)
}

// Before vexplain-mcp has read the hub's evidence, the evidence tools say that the call may be tried again, and refuse
// nothing for good.
func TestTheEvidenceToolsAskForAnotherTryUntilTheHubIsRead(t *testing.T) {
	var behind atomic.Bool
	behind.Store(true)
	s := mcpservertest.Serve(t, func(c *mcpservertest.Setup) {
		c.Options = func(o *mcpserver.Options) { o.Evidence = unsynced{Reader: o.Evidence, behind: &behind} }
	})
	session := s.Session(t, mcpservertest.BuiltinRunner)
	require.Contains(t, refused(t, session, getCase, map[string]any{argCase: s.Handle}), "try again")
	require.Empty(t, entries(t, s))

	behind.Store(false)
	readCase(t, s, session)
	behind.Store(true)
	for tool, args := range map[string]map[string]any{
		queryEvidence:  {argCase: s.Handle, argType: mcpservertest.SBOMType},
		readEvidence:   {argCase: s.Handle, fieldID: ev2},
		searchEvidence: {argCase: s.Handle, argType: mcpservertest.SBOMType, argQuery: brotli},
	} {
		require.Contains(t, refused(t, session, tool, args), "try again", tool)
	}
}

// A record that the ledger can't take is found before the first entry is written: a case of which only a part is in
// the ledger can't be judged, and can't be written again.
func TestGetCaseWithARecordTheLedgerCantTakeWritesNothing(t *testing.T) {
	huge := json.RawMessage(`{"blob":"` + strings.Repeat("a", ledger.MaxOutputBytes) + `"}`)
	s := mcpservertest.Serve(t, withData(mcpservertest.SBOMType, huge))
	text := refused(t, s.Session(t, mcpservertest.BuiltinRunner), getCase, map[string]any{argCase: s.Handle})
	require.Contains(t, text, "larger than the ledger takes")
	require.Contains(t, text, mcpservertest.SBOMType)
	require.Empty(t, entries(t, s))
}

// A run reads records without their details: get_case and query_evidence write them so into the ledger, and a record
// whose details alone pass what the ledger takes is handed over.
func TestTheLedgerHoldsRecordsWithoutTheirDetails(t *testing.T) {
	sbomWith := func(document string) json.RawMessage {
		return json.RawMessage(`{"packages":[{"name":"libbrotli1","version":"1.0.9-2+deb12u2"}],"platforms":[` +
			`{"platform":"linux/amd64","coveragePercent":100,"document":{"format":"syft-json","content":{"blob":"` +
			document + `"}}}]}`)
	}
	const without = `{"packages":[{"name":"libbrotli1","version":"1.0.9-2+deb12u2"}],` +
		`"platforms":[{"platform":"linux/amd64","coveragePercent":100}]}`
	s := mcpservertest.Serve(t, withData(mcpservertest.SBOMType, sbomWith(strings.Repeat("a", ledger.MaxOutputBytes))),
		func(c *mcpservertest.Setup) {
			served := c.Types[mcpservertest.SBOMType]
			served.Details = []string{"/platforms/*/document"}
			c.Types[mcpservertest.SBOMType] = served
		})
	session := s.Session(t, mcpservertest.BuiltinRunner)

	file := readCase(t, s, session)
	require.Len(t, file.Records, 1)
	require.NotContains(t, file.Records[0].Excerpt, "syft-json")
	require.JSONEq(t, without, string(entries(t, s)[1].Output))

	// Another cluster's record of the type, which the agent asks for with the one that the case holds already.
	other := record(t, mcpservertest.SBOMType)
	other.Cluster, other.Data = ptr.To("cluster-b"), sbomWith("another")
	s.Evidence.Put(other)
	got := records(t, session, map[string]any{argCase: s.Handle, argType: mcpservertest.SBOMType})
	stored := entries(t, s)
	require.Len(t, got, 2)
	require.Len(t, stored, 4)
	require.Equal(t, []string{ev2, stored[3].ID}, []string{got[0].ID, got[1].ID},
		"the record that the case holds is its entry, and the other one is written")
	require.Equal(t, queryEvidence, stored[3].Tool)
	require.JSONEq(t, without, string(stored[3].Output))
}

// A get_case whose writes failed midway leaves a part of the case. Every later call that needs the case names that,
// and the run can only end without a verdict.
func TestACaseThatWasWrittenInPartIsNamedAsSuch(t *testing.T) {
	s := mcpservertest.Serve(t)
	findings := record(t, mcpservertest.FindingsType)
	appendEntry(t, s, ledger.Entry{Kind: fleetv1alpha1.LedgerEntryEvidence, Tool: getCase, Record: &findings,
		Arguments: json.RawMessage(`{"part":"finding","each":"vulnerabilities","of":3}`),
		Output:    []byte(`{"vulnerabilityID":"CVE-2026-0001","packageID":"pkg:deb/debian/libbrotli1@1.0.9"}`)})
	session := s.Session(t, mcpservertest.BuiltinRunner)

	for tool, args := range map[string]map[string]any{
		getCase:        {argCase: s.Handle},
		submitProposal: proposal(s.Handle, "Fail", ev1),
	} {
		text := refused(t, session, tool, args)
		require.Contains(t, text, "1 of its 3 entries", tool)
	}
	require.Len(t, entries(t, s), 1)

	require.Equal(t, ended, answer(t, session, submitNoVerdict, arguments(s.Handle)[submitNoVerdict]))
	require.Empty(t, submission(t, s).InputHash)
}

// Two replicas that serve a run's first get_case at once each write the case. Its records then count twice, and a
// hash over them equals nothing that the triage controller computes, so the case is named as written twice instead.
func TestACaseThatWasWrittenTwiceIsNamedAsSuch(t *testing.T) {
	s := mcpservertest.Serve(t)
	session := s.Session(t, mcpservertest.BuiltinRunner)
	readCase(t, s, session)
	for _, e := range entries(t, s) {
		e.ID = ""
		appendEntry(t, s, e)
	}

	for tool, args := range map[string]map[string]any{
		getCase:        {argCase: s.Handle},
		submitProposal: proposal(s.Handle, "Fail", ev1),
	} {
		text := refused(t, session, tool, args)
		require.Contains(t, text, "6 of its 3 entries", tool)
	}
	require.Len(t, entries(t, s), 6)

	require.Equal(t, ended, answer(t, session, submitNoVerdict, arguments(s.Handle)[submitNoVerdict]))
	require.Empty(t, submission(t, s).InputHash)
}
