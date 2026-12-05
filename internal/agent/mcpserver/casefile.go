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

package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	k8sjson "k8s.io/apimachinery/pkg/util/json"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/cases"
	"github.com/bedag/vexplain/internal/agent/evidence"
	"github.com/bedag/vexplain/internal/agent/ledger"
	"github.com/bedag/vexplain/internal/agent/profile"
	"github.com/bedag/vexplain/internal/agent/prompt"
)

// The parts of a case that get_case writes into the ledger, as the arguments of its entries name them.
const (
	partFinding = "finding"
	partInclude = "include"
	partContext = "context"
)

// part is the arguments of an entry that get_case wrote: which part of the case the entry is, and for an included
// record its type as the playbook names it.
type part struct {
	Part string `json:"part"`
	Type string `json:"type,omitempty"`
}

// partOf returns the part of the case that e is, and nothing for an entry that get_case didn't write.
func partOf(e ledger.Entry) part {
	var p part
	if e.Tool != toolGetCase || json.Unmarshal(e.Arguments, &p) != nil {
		return part{}
	}
	return p
}

// errNoCase refuses what needs the case's finding or its included records before the run was given them.
var errNoCase = errors.New("the run has not read its case: call " + toolGetCase + " first")

// instructions are the four texts that an agent follows, in their order.
type instructions struct {
	Contract      string `json:"contract"`
	Playbook      string `json:"playbook"`
	Profile       string `json:"profile"`
	Investigation string `json:"investigation"`
}

// caseFile is get_case's result.
type caseFile struct {
	Case         map[string]any             `json:"case"`
	Finding      *shown                     `json:"finding"`
	Records      []shown                    `json:"records"`
	Instructions instructions               `json:"instructions"`
	Limits       configv1alpha1.AgentLimits `json:"limits"`
	ModelRef     string                     `json:"modelRef"`
	InputHash    string                     `json:"inputHash"`
	Tools        []string                   `json:"tools"`
}

// getCase returns the case. Its first call for a run writes the case into the ledger: the finding, each included
// record, and the note of the Investigation. Every later call returns those entries, whatever the hub holds by then.
// Everything that can fail is read before the first entry is written, so that a call that fails leaves no part of a
// case behind.
func (s *Server) getCase(ctx context.Context, r *run, _ json.RawMessage) (any, error) {
	c, err := s.counted(ctx, r)
	if err != nil {
		return nil, err
	}
	file := caseFile{Records: []shown{}, Tools: []string{}, Limits: limitsOf(r.limits)}
	if file.Instructions, err = s.instructions(ctx, r); err != nil {
		return nil, err
	}
	if s.o.Forwarder != nil {
		tools, err := s.o.Forwarder.Tools(ctx, r.profile)
		if err != nil {
			return nil, s.unavailable(ctx, "list the tools of the profile's MCP servers", err)
		}
		for _, tool := range tools {
			file.Tools = append(file.Tools, tool.Name)
		}
	}
	if builtin := r.profile.Spec.Runner.Builtin; builtin != nil {
		file.ModelRef = builtin.ModelRef.Name
	}

	if !slices.ContainsFunc(r.entries, func(e ledger.Entry) bool { return e.Tool == toolGetCase }) {
		if err := s.handOver(ctx, r, c, file.Instructions.Investigation); err != nil {
			return nil, err
		}
	}
	if file.InputHash, err = inputHash(r); err != nil {
		return nil, err
	}
	// The finding is shown once, as its entry: within the case's budget, and without what its type withholds.
	file.Case = c.Object()
	delete(file.Case, "finding")
	budget := r.limits.CaseFileMaxTokens * 4
	for _, e := range r.entries {
		switch partOf(e).Part {
		case partFinding:
			file.Finding = ptr.To(s.show(r, e, &budget))
		case partInclude:
			file.Records = append(file.Records, s.show(r, e, &budget))
		}
	}
	return file, nil
}

// handOver writes the case into the run's ledger, and reads the run's entries anew: the finding first, then each
// included record, then the Investigation's note. It writes nothing when the finding or an included record is missing
// or stale, since the agent would judge on less than the playbook promises.
func (s *Server) handOver(ctx context.Context, r *run, c cases.Case, note string) error {
	given := func(p part, record *evidence.Record, output []byte) ledger.Entry {
		arguments, _ := json.Marshal(p) // two strings cannot fail to marshal
		kind := fleetv1alpha1.LedgerEntryEvidence
		if record == nil {
			kind = fleetv1alpha1.LedgerEntryContext
		}
		return ledger.Entry{Kind: kind, Tool: toolGetCase, Arguments: arguments, OK: true, Record: record, Output: output,
			Time: s.o.Clock.Now()}
	}
	var wanted []ledger.Entry
	if findings := r.playbook.Spec.Findings; findings != nil {
		if _, served := s.o.Evidence.Type(findings.Type); !served {
			return fmt.Errorf("nothing serves the type %s of the case's finding", findings.Type)
		}
		records, err := s.o.Evidence.Records(ctx, findings.Type, cases.Ref(c.Subject))
		if err != nil {
			return s.unavailable(ctx, "read the record of the case's finding", err)
		}
		finding, record := evidence.Finding(*findings, records, c.FindingKey)
		if record == nil {
			return fmt.Errorf("no fresh record of %s holds the case's finding", findings.Type)
		}
		output, err := json.Marshal(finding)
		if err != nil {
			return s.unavailable(ctx, "write the case's finding", err)
		}
		c.Finding = finding
		wanted = append(wanted, given(part{Part: partFinding}, record, output))
	}
	include := map[string][]evidence.Record{}
	for _, t := range included(r.playbook) {
		records, err := s.records(ctx, c, t, "")
		if err != nil {
			return err
		}
		// Every included type is hashed, also one without a record, which makes the case incomplete.
		include[t.Type] = records
		for i := range records {
			wanted = append(wanted, given(part{Part: partInclude, Type: t.Type}, &records[i], records[i].Data))
		}
	}
	if _, err := cases.InputHash(c.FindingKey, include); err != nil {
		return err
	}
	if note != "" {
		wanted = append(wanted, given(part{Part: partContext}, nil, []byte(note)))
	}
	for _, e := range wanted {
		if _, err := s.write(ctx, r, e); err != nil {
			return err
		}
	}
	return s.reread(ctx, r)
}

// write appends e to the run's ledger, and returns the ID that the entry got.
func (s *Server) write(ctx context.Context, r *run, e ledger.Entry) (string, error) {
	stored, err := s.o.Ledger.Append(ctx, r.assessment.Name, r.attempt, e)
	switch {
	case errors.Is(err, ledger.ErrEnded), errors.Is(err, ledger.ErrTooLarge):
		return "", err
	case err != nil:
		return "", s.unavailable(ctx, "write the ledger", err)
	}
	return stored.ID, nil
}

// reread reads the run's entries anew, as the ledger keeps them, after a tool wrote some.
func (s *Server) reread(ctx context.Context, r *run) error {
	entries, err := s.o.Ledger.Entries(ctx, r.assessment.Name, r.attempt)
	if err != nil {
		return s.unavailable(ctx, "read the ledger", err)
	}
	r.entries = entries
	return nil
}

// included returns the types whose records are in the case from the start.
func included(p *configv1alpha1.Playbook) []configv1alpha1.TriageEvidenceType {
	if p.Spec.Triage.Evidence == nil {
		return nil
	}
	return p.Spec.Triage.Evidence.Include
}

// inputHash returns the hash of what the run was given: the finding's key and the included records, as get_case wrote
// them into the ledger, whose outputs are the records' data as the hub gave it. The triage controller hashes the hub's
// records the same way, so the two agree while the evidence is what the run read. It is cases.ErrIncomplete for a run
// that wasn't given a record of every included type.
func inputHash(r *run) (string, error) {
	include := map[string][]evidence.Record{}
	for _, t := range included(r.playbook) {
		include[t.Type] = nil
	}
	for _, e := range r.entries {
		if p := partOf(e); p.Part == partInclude && e.Record != nil {
			record := *e.Record
			record.Data = e.Output
			include[p.Type] = append(include[p.Type], record)
		}
	}
	return cases.InputHash(r.assessment.Spec.FindingKey, include)
}

// counted returns the case of the run with the counts of its results, which the hub's Results give, and without its
// finding. A case without a result, such as one whose finding is gone, counts nothing.
//
// shortcut: it lists every result of the playbook about the subject, of every finding, since a Result has no label of
// its finding; give it one when a subject's results show in the time of a call.
func (s *Server) counted(ctx context.Context, r *run) (cases.Case, error) {
	spec := r.assessment.Spec
	c := cases.Case{Playbook: r.playbook.Name, Subject: spec.Subject, FindingKey: spec.FindingKey}
	var results fleetv1alpha1.ResultList
	if err := s.o.Hub.List(ctx, &results, client.MatchingLabels{
		fleetv1alpha1.LabelPlaybook: c.Playbook, fleetv1alpha1.LabelSubject: cases.Ref(c.Subject).LabelValue(),
	}); err != nil {
		return cases.Case{}, s.unavailable(ctx, "read the results of the case", err)
	}
	for _, grouped := range cases.Group(c.Playbook, results.Items) {
		if grouped.Name() == r.assessment.Name {
			c.Results, c.Since = grouped.Results, grouped.Since
		}
	}
	return c, nil
}

// caseOf returns the case as the expressions of its playbook read it: with its counts, and with the finding that the
// run was given, which is the ledger's and not the hub's of now. It is errNoCase before get_case wrote the finding.
func (s *Server) caseOf(ctx context.Context, r *run) (cases.Case, error) {
	c, err := s.counted(ctx, r)
	if err != nil || r.playbook.Spec.Findings == nil {
		return c, err
	}
	i := slices.IndexFunc(r.entries, func(e ledger.Entry) bool { return partOf(e).Part == partFinding })
	if i < 0 {
		return cases.Case{}, errNoCase
	}
	// Integers decode as int64, as the engine decodes a finding for a rule.
	if err := k8sjson.Unmarshal(r.entries[i].Output, &c.Finding); err != nil {
		return cases.Case{}, s.unavailable(ctx, "read the case's finding", err)
	}
	return c, nil
}

// instructions returns the four texts of the case. Text that a ConfigMap should hold and doesn't is an error, and
// never replaced by other text.
func (s *Server) instructions(ctx context.Context, r *run) (instructions, error) {
	in := instructions{Contract: prompt.Contract()}
	read := func(what string, from *configv1alpha1.Instructions) (string, error) {
		text, _, err := profile.InstructionsOf(ctx, s.o.Client, s.o.OperatorNamespace, from)
		var problem *profile.Problem
		switch {
		case errors.As(err, &problem):
			return "", fmt.Errorf("the instructions of the %s are missing: %s", what, problem.Message)
		case err != nil:
			return "", s.unavailable(ctx, "read the instructions of the "+what, err)
		}
		return text, nil
	}
	var err error
	// A playbook without instructions has none; only a profile without any gets the ones that vexplain ships.
	if from := r.playbook.Spec.Triage.Instructions; from != nil && (from.Inline != nil || from.ConfigMapKeyRef != nil) {
		if in.Playbook, err = read("playbook", from); err != nil {
			return in, err
		}
	}
	if in.Profile, err = read("profile", r.profile.Spec.Instructions); err != nil {
		return in, err
	}
	in.Investigation, err = s.note(ctx, r.assessment)
	return in, err
}

// note returns the context of the Investigation that handed the case out, and nothing when that Investigation is gone:
// one of the same name that came later is another's note.
func (s *Server) note(ctx context.Context, a *triagev1alpha1.Assessment) (string, error) {
	ref := a.Status.InvestigationRef
	if ref == nil {
		return "", nil
	}
	var investigation triagev1alpha1.Investigation
	switch err := s.o.Client.Get(ctx, client.ObjectKey{Namespace: ref.Namespace, Name: ref.Name}, &investigation); {
	case apierrors.IsNotFound(err):
		return "", nil
	case err != nil:
		return "", s.unavailable(ctx, "read the Investigation of the case", err)
	}
	if string(investigation.UID) != ref.UID {
		return "", nil
	}
	return ptr.Deref(investigation.Spec.Context, ""), nil
}

// limitsOf returns l under the names of an AgentProfile's limits, each set.
func limitsOf(l profile.Limits) configv1alpha1.AgentLimits {
	n := func(v int) *int32 { return ptr.To(int32(v)) }
	return configv1alpha1.AgentLimits{
		MaxConcurrentCases: n(l.MaxConcurrentCases), MaxSteps: n(l.MaxSteps), MaxTokens: n(l.MaxTokens),
		TimeoutSeconds: n(l.TimeoutSeconds), ToolTimeoutSeconds: n(l.ToolTimeoutSeconds),
		ReservedTokens: n(l.ReservedTokens), ToolResultMaxTokens: n(l.ToolResultMaxTokens),
		CaseFileMaxTokens: n(l.CaseFileMaxTokens),
		Compaction: &configv1alpha1.AgentCompaction{
			TriggerPercent: n(l.CompactionTriggerPercent), KeepRecentToolResults: n(l.KeepRecentToolResults)},
	}
}
