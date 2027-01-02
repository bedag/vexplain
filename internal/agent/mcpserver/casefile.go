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
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	k8sjson "k8s.io/apimachinery/pkg/util/json"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	fleetv1beta1 "github.com/bedag/vexplain/api/fleet/v1beta1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/cases"
	"github.com/bedag/vexplain/internal/agent/evidence"
	"github.com/bedag/vexplain/internal/agent/gateway"
	"github.com/bedag/vexplain/internal/agent/ledger"
	"github.com/bedag/vexplain/internal/agent/profile"
	"github.com/bedag/vexplain/internal/agent/prompt"
	"github.com/bedag/vexplain/internal/fleetclient"
)

// The parts of a case that get_case writes into the ledger, as the arguments of its entries name them.
const (
	partFinding = "finding"
	partInclude = "include"
	partContext = "context"
)

// part is the arguments of an entry that get_case wrote: which part of the case the entry is, and what a later call
// must know of it without asking the playbook, which can change during a run. Type is an included record's type as
// the playbook named it. Each is the list of its record that a finding is an entry of, by which the fields that its
// type withholds are found. Of is how many entries the whole case has, by which a case that was written in part, or
// twice, is told from a whole one.
type part struct {
	Part string `json:"part"`
	Type string `json:"type,omitempty"`
	Each string `json:"each,omitempty"`
	Of   int    `json:"of,omitempty"`
}

// partOf returns the part of the case that e is, and nothing for an entry that get_case didn't write.
func partOf(e ledger.Entry) part {
	var p part
	if e.Tool != toolGetCase || json.Unmarshal(e.Arguments, &p) != nil {
		return part{}
	}
	return p
}

var (
	// errNoCase refuses what needs the case's finding or its included records before the run was given them.
	errNoCase = gateway.Refuse("the run has not read its case: call " + toolGetCase + " first")
	// errPartial refuses what needs the case when the ledger doesn't hold the case exactly once: a call of get_case
	// failed after it had written a part of it, or two replicas each wrote it. An entry is never written again nor
	// taken back, so the run has no case to be judged on, and can only end without a verdict.
	errPartial = errors.New("the ledger doesn't hold the case exactly once: an earlier " + toolGetCase + " failed " +
		"while it wrote the case, or two wrote it at once. The run can't be judged: end it with " + toolSubmitNoVerdict)
	// errNoResult refuses a case of which the hub holds no result: its counts are unknown, and an expression over
	// them would hold or fail on zeros that nobody counted.
	errNoResult = gateway.Refuse("the hub holds no result of the case now, so nobody knows its counts")
)

// instructions are the four texts that an agent follows, in their order. The Investigation's note is a person's text,
// which a person's agent is shown quoted.
type instructions struct {
	Contract      string `json:"contract"`
	Playbook      string `json:"playbook"`
	Profile       string `json:"profile"`
	Investigation any    `json:"investigation"`
}

// caseFile is get_case's result, and with the handle of the case take_case's.
type caseFile struct {
	Handle       string                     `json:"handle,omitempty"`
	Case         map[string]any             `json:"case"`
	Finding      *shown                     `json:"finding"`
	Records      []shown                    `json:"records"`
	Instructions instructions               `json:"instructions"`
	Limits       configv1alpha1.AgentLimits `json:"limits"`
	ModelRef     string                     `json:"modelRef"`
	InputHash    string                     `json:"inputHash"`
	Tools        []string                   `json:"tools"`
	// Deadline is when the gate closes: the hand-out plus the timeout of the profile that the case was handed out to.
	Deadline time.Time `json:"deadline"`
}

// getCase returns the case. Its first call for a run writes the case into the ledger: the finding, each included
// record, and the note of the Investigation. Every later call returns those entries, whatever the hub holds by then.
// Everything is read, and every entry's size checked, before the first entry is written, so that a call that fails
// until then leaves nothing behind. Only a write that fails leaves a part of the case, which every later call names.
func (s *Server) getCase(ctx context.Context, r *run, _ json.RawMessage) (any, error) {
	c, wrote, err := s.counted(ctx, r)
	if err != nil {
		return nil, err
	}
	file := caseFile{Records: []shown{}, Tools: []string{}, Limits: limitsOf(r.limits),
		Deadline: r.assessment.Status.StartTime.Add(time.Duration(r.limits.TimeoutSeconds) * time.Second)}
	if file.Instructions, err = s.instructions(ctx, r); err != nil {
		return nil, err
	}
	if s.o.Forwarder != nil {
		// What the profile allows, which the Kubernetes API says: the case asks no MCP server.
		allowed, err := s.o.Forwarder.Allowed(ctx, r.profile)
		if err != nil {
			return nil, s.unavailable(ctx, readTheAllowedTools, err)
		}
		file.Tools = append(file.Tools, allowed...)
	}
	if builtin := r.profile.Spec.Runner.Builtin; builtin != nil {
		file.ModelRef = builtin.ModelRef.Name
	}

	note, _ := file.Instructions.Investigation.(string)
	file.Instructions.Investigation = r.others(note)
	if !slices.ContainsFunc(r.entries, func(e ledger.Entry) bool { return e.Tool == toolGetCase }) {
		if err := s.handOver(ctx, r, c, note); err != nil {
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
	if results, isObject := file.Case["results"].(map[string]any); isObject {
		// Half of a small budget stays for the finding and the records.
		budget -= wrote.details(min(maxDetails, budget/2), r.others).into(results)
	}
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
// or stale, since the agent would judge on less than the playbook promises, nor when the ledger can't take an entry.
func (s *Server) handOver(ctx context.Context, r *run, c cases.Case, note string) error {
	wanted, err := s.caseEntries(ctx, r.playbook, c, note)
	if err != nil {
		return err
	}
	for _, e := range wanted {
		if _, err := s.write(ctx, r, e); err != nil {
			return err
		}
	}
	return s.reread(ctx, r)
}

// caseEntries returns the entries that hand the case of the playbook over, as handOver writes them, or why the case
// can't be handed over now.
func (s *Server) caseEntries(ctx context.Context, playbook *configv1beta1.Playbook, c cases.Case, note string) (
	[]ledger.Entry, error) {
	var wanted []ledger.Entry
	var parts []part
	want := func(p part, record *evidence.Record, output []byte) {
		kind := fleetv1alpha1.LedgerEntryEvidence
		if record == nil {
			kind = fleetv1alpha1.LedgerEntryContext
		}
		parts = append(parts, p)
		wanted = append(wanted, ledger.Entry{Kind: kind, Tool: toolGetCase, OK: true, Record: record, Output: output,
			Time: s.o.Clock.Now()})
	}
	if findings := playbook.Spec.Findings; findings != nil {
		switch _, served, err := s.o.Evidence.Type(findings.Type); {
		case err != nil:
			return nil, s.unavailable(ctx, "read the catalog's word on the type of the case's finding", err)
		case !served:
			return nil, fmt.Errorf("nothing serves the type %s of the case's finding", findings.Type)
		}
		records, err := s.o.Evidence.Records(ctx, findings.Type, cases.Ref(c.Subject))
		if err != nil {
			return nil, s.unavailable(ctx, "read the record of the case's finding", err)
		}
		finding, record := evidence.Finding(*findings, records, c.FindingKey)
		if record == nil {
			return nil, gateway.Refuse("no fresh record of %s holds the case's finding", findings.Type)
		}
		output, err := json.Marshal(finding)
		if err != nil {
			return nil, s.unavailable(ctx, "write the case's finding", err)
		}
		c.Finding = finding
		want(part{Part: partFinding, Type: findings.Type, Each: findings.Each}, record, output)
	}
	// Every included type is hashed, also one without a record, which makes the case incomplete.
	include, err := cases.Included(ctx, s.o.Evidence, included(playbook), c)
	if err != nil {
		return nil, s.explained(ctx, err)
	}
	for _, t := range included(playbook) {
		for i := range include[t.Type] {
			want(part{Part: partInclude, Type: t.Type}, &include[t.Type][i], include[t.Type][i].Data)
		}
	}
	if _, err := cases.InputHash(c.FindingKey, include); err != nil {
		return nil, err
	}
	if note != "" {
		want(part{Part: partContext}, nil, []byte(note))
	}
	for i := range wanted {
		if len(wanted[i].Output) > ledger.MaxOutputBytes {
			return nil, fmt.Errorf("a record of the type %s is larger than the ledger takes, so the case can't be "+
				"handed over", parts[i].Type)
		}
		parts[i].Of = len(wanted)
		wanted[i].Arguments, _ = json.Marshal(parts[i]) // strings and a number cannot fail to marshal
	}
	return wanted, nil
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
func included(p *configv1beta1.Playbook) []configv1beta1.TriageEvidenceType {
	if p.Spec.Triage.Evidence == nil {
		return nil
	}
	return p.Spec.Triage.Evidence.Include
}

// inputHash returns the hash of what the run was given: the finding's key and the included records, as get_case wrote
// them into the ledger, whose outputs are the records' data as the evidence reader gave it, without their details. The
// triage controller hashes the hub's records the same way, so the two agree while the evidence is what the run read. It
// is errPartial for a case that was written in part or more than once, and cases.ErrIncomplete for a run that wasn't
// given a record of every included type.
func inputHash(r *run) (string, error) {
	include := map[string][]evidence.Record{}
	for _, t := range included(r.playbook) {
		include[t.Type] = nil
	}
	written, whole := 0, 0
	for _, e := range r.entries {
		p := partOf(e)
		if p.Part == "" {
			continue
		}
		written, whole = written+1, max(whole, p.Of)
		if p.Part == partInclude && e.Record != nil {
			record := *e.Record
			record.Data = e.Output
			include[p.Type] = append(include[p.Type], record)
		}
	}
	// More entries than the case has are as bad as fewer: records that count twice hash to nothing that the triage
	// controller computes.
	if written != whole {
		return "", fmt.Errorf("%w (the ledger holds %d of its %d entries)", errPartial, written, whole)
	}
	return cases.InputHash(r.assessment.Spec.FindingKey, include)
}

// A case's results are listed in the hub API server, without a cache.
// +kubebuilder:rbac:groups=fleet.vexplain.bedag.ch,resources=results,verbs=list

// counted returns the case of the run with the counts of its results, which the hub's Results give, and without its
// finding, and the texts of those results. It is errNoResult for a case without a result, such as one whose finding is
// gone: its counts would be zeros that nobody counted, over which a validation such as "no result fails" would hold.
//
// shortcut: it reads every result of the playbook about the subject, of every finding, in pages, since a Result has no
// label of its finding; give it one when a subject's results show in the time of a call.
func (s *Server) counted(ctx context.Context, r *run) (cases.Case, texts, error) {
	spec := r.assessment.Spec
	c := cases.Case{Playbook: r.playbook.Name, Subject: spec.Subject, FindingKey: spec.FindingKey}
	groups, wrote := cases.NewGroups(c.Playbook), texts{}
	if err := fleetclient.ListResults(ctx, s.o.Hub, func(page []fleetv1beta1.Result) {
		groups.Add(page)
		for _, result := range page {
			if caseNameOf(c.Playbook, result) == r.assessment.Name {
				wrote.add(result)
			}
		}
	}, client.MatchingLabels{
		fleetv1beta1.LabelPlaybook: c.Playbook, fleetv1beta1.LabelSubject: cases.Ref(c.Subject).LabelValue(),
	}); err != nil {
		return cases.Case{}, nil, s.unavailable(ctx, "read the results of the case", err)
	}
	for _, grouped := range groups.Cases() {
		if grouped.Name() == r.assessment.Name {
			c.Results, c.Since = grouped.Results, grouped.Since
			return c, wrote, nil
		}
	}
	return cases.Case{}, nil, errNoResult
}

// findingOf returns the index of the run's entry that holds the case's finding, -1 for none.
func findingOf(r *run) int {
	return slices.IndexFunc(r.entries, func(e ledger.Entry) bool { return partOf(e).Part == partFinding })
}

// caseOf returns the case as the expressions of its playbook read it: with its counts, and with the finding that the
// run was given, which is the ledger's and not the hub's of now. It is errNoCase when the playbook has a findings line
// and get_case wrote no finding.
func (s *Server) caseOf(ctx context.Context, r *run) (cases.Case, error) {
	c, _, err := s.counted(ctx, r)
	if err != nil {
		return c, err
	}
	i := findingOf(r)
	switch {
	case i < 0 && r.playbook.Spec.Findings != nil:
		return cases.Case{}, errNoCase
	case i < 0:
		return c, nil
	}
	// Integers decode as int64, as the engine decodes a finding for a rule.
	if err := k8sjson.Unmarshal(r.entries[i].Output, &c.Finding); err != nil {
		return cases.Case{}, s.unavailable(ctx, "read the case's finding", err)
	}
	return c, nil
}

// The instructions' ConfigMaps are the operator namespace's, the hub's, and the Investigation that handed a case out is
// in any namespace: both are read from the cache, which lists and watches them and sends no get. The role on the
// ConfigMaps is in another namespace than vexplain-mcp, so its marker is in internal/remote/triageaccess.
// +kubebuilder:rbac:groups=triage.vexplain.bedag.ch,resources=investigations,verbs=list;watch

// instructions returns the four texts of the case. Text that a ConfigMap should hold and doesn't is an error, and
// never replaced by other text.
func (s *Server) instructions(ctx context.Context, r *run) (instructions, error) {
	in := instructions{Contract: prompt.Contract()}
	read := func(what string, from *configv1beta1.Instructions) (string, error) {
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
