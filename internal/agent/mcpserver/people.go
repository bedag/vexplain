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
	"fmt"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/labels"
	"sigs.k8s.io/controller-runtime/pkg/client"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/cases"
	"github.com/bedag/vexplain/internal/agent/evidence"
	"github.com/bedag/vexplain/internal/agent/gateway"
	"github.com/bedag/vexplain/internal/agent/identity"
	"github.com/bedag/vexplain/internal/fleetclient"
)

// The people's view: a caller that is no runner, a person or a person's assistant, gets these tools. Each asks the
// API server whether the caller may read what the tool reads, and only then reads it with vexplain-mcp's own account.
// None writes, none calls an MCP server's tool, and none takes a case: what a case's tools or an MCP server's tools do
// is a runner's, and a person's token doesn't make a person a runner. A tool's right is the Kubernetes resource it
// reads, so that whoever may read the resource with kubectl may read it here, and nobody else.
//
// The people's query_evidence has the case tool's name, for another call: a caller is given one list or the other.
const (
	toolListOpenFindings = "list_open_findings"
	toolGetAssessment    = "get_assessment"
	toolListAssessments  = "list_assessments"
	toolListVerdicts     = "list_verdicts"
	toolGetLedger        = "get_ledger"
)

// The bounds of what a list answers, and of a ledger entry's output.
const (
	defaultLimit    = 50
	maxLimit        = 200
	maxLedgerOutput = 4000
)

// The verbs that the people's tools ask for.
const (
	verbList = "list"
	verbGet  = "get"
)

// The groups of the resources that the people's tools read.
const (
	fleetGroup  = "fleet.vexplain.bedag.ch"
	triageGroup = "triage.vexplain.bedag.ch"
)

// The schemas of the people's tools' arguments.
const (
	limitArg = `{"type": "integer", "minimum": 1, "description": "The most to return: 50 without it, and at most 200."}`

	listOpenFindingsArg = `{"type": "object", "additionalProperties": false, "required": ["playbook"], "properties": {
  "playbook": {"type": "string", "minLength": 1, "maxLength": 253, "description": "The name of a Playbook."},
  "limit": ` + limitArg + `}}`
	listVerdictsArg  = `{"type": "object", "additionalProperties": false, "properties": {}}`
	getAssessmentArg = `{"type": "object", "additionalProperties": false, "required": ["name"], "properties": {
  "name": {"type": "string", "minLength": 1, "maxLength": 253, "description": "The name of an Assessment."}}}`
	listAssessmentsArg = `{"type": "object", "additionalProperties": false, "properties": {
  "selector": {"type": "string", "maxLength": 1024, "description": "A label selector, such as team=a. Without it, every Assessment."},
  "limit": ` + limitArg + `}}`
	getLedgerArg = `{"type": "object", "additionalProperties": false, "required": ["assessment", "attempt"], "properties": {
  "assessment": {"type": "string", "minLength": 1, "maxLength": 253, "description": "The name of an Assessment."},
  "attempt": {"type": "integer", "minimum": 1, "maximum": 2147483647, "description": "The run: the Assessment's attempt."}}}`
	peopleQueryEvidenceArg = `{"type": "object", "additionalProperties": false, "required": ["type", "subject"], "properties": {
  "type": {"type": "string", "minLength": 1, "maxLength": 253, "description": "A type of evidence, such as ch.bedag.vexplain.sbom.v1alpha1."},
  "subject": {"type": "object", "additionalProperties": false, "required": ["kind", "name"], "properties": {
    "cluster": {"type": "string", "minLength": 1, "maxLength": 63},
    "group": {"type": "string", "minLength": 1, "maxLength": 253, "description": "The API group; without it, the core group."},
    "kind": {"type": "string", "minLength": 1, "maxLength": 63},
    "namespace": {"type": "string", "minLength": 1, "maxLength": 63},
    "name": {"type": "string", "minLength": 1, "maxLength": 253}}}}}`
)

// right is what a caller must be allowed to do to the Kubernetes resource that a tool reads.
type right struct{ verb, group, resource string }

// personTool is one tool of the people's view: what tools/list says of it, and what answers a call.
type personTool struct {
	definition *mcp.Tool
	serve      func(ctx context.Context, who identity.Caller, arguments json.RawMessage) (any, error)
}

// personal returns the people's tool whose arguments are those of the schema, a type A: a call's arguments are checked
// against the schema, the caller's right to read what the tool reads is asked, with the name of the object when read is
// of one, and only then is read run. A call that isn't allowed reads nothing.
func personal[A any](s *Server, name, description, schema string, needs right, object func(A) string,
	read func(ctx context.Context, args A) (any, error)) personTool {
	raw := json.RawMessage(schema)
	compiled := compile(name, raw)
	return personTool{
		definition: &mcp.Tool{Name: name, Description: description, InputSchema: raw},
		serve: func(ctx context.Context, who identity.Caller, arguments json.RawMessage) (any, error) {
			arguments, err := checked(compiled, name, arguments)
			if err != nil {
				return nil, err
			}
			var args A
			if err := json.Unmarshal(arguments, &args); err != nil {
				return nil, errArguments
			}
			var named string
			if object != nil {
				named = object(args)
			}
			if err := s.mayRead(ctx, who, needs, named); err != nil {
				return nil, err
			}
			return read(ctx, args)
		},
	}
}

// A caller's right is asked with a SubjectAccessReview, which only an account that may create one can ask.
// +kubebuilder:rbac:groups=authorization.k8s.io,resources=subjectaccessreviews,verbs=create

// mayRead returns nil when the API server says that the caller may do what needs says to the object, "" for every
// object. An answer that can't be had is an error and never a yes.
func (s *Server) mayRead(ctx context.Context, who identity.Caller, needs right, name string) error {
	allowed, err := identity.Allowed(ctx, s.o.Authorizer, who, needs.verb, needs.group, needs.resource, "", name)
	if err != nil {
		return s.unavailable(ctx, "ask whether the caller may "+needs.verb+" "+needs.resource, err)
	}
	if !allowed {
		return gateway.Refuse("the caller may not %s %s.%s, which this tool reads", needs.verb, needs.resource, needs.group)
	}
	return nil
}

// peopleTools returns the people's tools.
func (s *Server) peopleTools() []personTool {
	return []personTool{
		personal(s, toolListOpenFindings, "List the open findings of a playbook: its cases with a result that warns, other "+
			"than a warn that only waits for missing or stale evidence, the most warnings first. Each case's name is that of "+
			"its Assessment.", listOpenFindingsArg,
			right{verbList, fleetGroup, "results"}, nil, s.listOpenFindings),
		personal(s, toolGetAssessment, "Read an Assessment: its case, its attempts and its outcome.", getAssessmentArg,
			right{verbGet, triageGroup, "assessments"}, func(a nameArgs) string { return a.Name }, s.getAssessment),
		personal(s, toolListAssessments, "List Assessments, by a label selector.", listAssessmentsArg,
			right{verbList, triageGroup, "assessments"}, nil, s.listAssessments),
		personal(s, toolListVerdicts, "List the Verdicts with their status: what each selects, and what it decides.",
			listVerdictsArg, right{verbList, triageGroup, "verdicts"}, nil, s.listVerdicts),
		personal(s, toolGetLedger, "Read a run's ledger: everything the agent was given, called and submitted, in order. "+
			"An output is cut at 4000 bytes, which the entry says.", getLedgerArg,
			right{verbList, fleetGroup, "ledgerentries"}, nil, s.getLedger),
		personal(s, toolQueryEvidence, "Read the hub's records of a type about a subject, without their details, such "+
			"as an SBOM's documents, and without the fields that the type withholds.", peopleQueryEvidenceArg,
			right{verbList, fleetGroup, "hubevidences"}, nil, s.peopleQueryEvidence),
	}
}

// addPeople gives the server the people's tools, for the caller that the token names. Without an Authorizer it gives
// none: a tool that can't ask whether the caller may read would have to take its word for it.
func (s *Server) addPeople(server *mcp.Server, info *auth.TokenInfo) {
	if s.o.Authorizer == nil {
		return
	}
	who := identity.Caller{Name: info.UserID}
	who.Groups, _ = info.Extra["groups"].([]string)
	for _, t := range s.people {
		server.AddTool(t.definition, func(ctx context.Context, call *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			answer, err := t.serve(ctx, who, call.Params.Arguments)
			count("", t.definition.Name, err)
			return s.result(ctx, answer, err), nil
		})
	}
}

// limitOf returns how many a list answers: the caller's limit, at most maxLimit, and defaultLimit without one. The
// schema refuses a limit below 1.
func limitOf(limit *int) int {
	if limit == nil {
		return defaultLimit
	}
	return min(*limit, maxLimit)
}

// nameArgs are the arguments of a tool that names one object.
type nameArgs struct {
	Name string `json:"name"`
}

// listArgs are the arguments of a tool that lists by a selector, and of one that lists a playbook's findings.
type listArgs struct {
	Playbook string `json:"playbook"`
	Selector string `json:"selector"`
	Limit    *int   `json:"limit"`
}

// openFinding is an open case, as list_open_findings shows it. The counts are of the warn results.
type openFinding struct {
	Name       string                 `json:"name"`
	Subject    triagev1alpha1.Subject `json:"subject"`
	FindingKey map[string]string      `json:"findingKey,omitempty"`
	Warn       int                    `json:"warn"`
	Clusters   int                    `json:"clusters"`
	Namespaces int                    `json:"namespaces"`
	Resources  int                    `json:"resources"`
	Since      time.Time              `json:"since"`
}

// listOpenFindings returns the playbook's open cases, grouped from its warn results, the case with the most warnings
// first. A case whose warns only wait for evidence isn't open, as an Investigation doesn't select it.
//
// shortcut: it reads every result of the playbook, in pages, and keeps those that warn, since a Result has no label of
// its outcome; give it one when a playbook's results show in the time of a call.
func (s *Server) listOpenFindings(ctx context.Context, args listArgs) (any, error) {
	groups := cases.NewGroups(args.Playbook)
	if err := fleetclient.ListResults(ctx, s.o.Hub, func(page []fleetv1alpha1.Result) {
		groups.Add(slices.DeleteFunc(page, func(r fleetv1alpha1.Result) bool { return r.Outcome != fleetv1alpha1.OutcomeWarn }))
	}, client.MatchingLabels{fleetv1alpha1.LabelPlaybook: args.Playbook}); err != nil {
		return nil, s.unavailable(ctx, "read the results of the playbook", err)
	}
	open := slices.DeleteFunc(groups.Cases(), func(c cases.Case) bool { return !c.Open() })
	cases.Order(open)
	found := struct {
		Findings []openFinding `json:"findings"`
		Total    int           `json:"total"`
	}{Findings: []openFinding{}, Total: len(open)}
	for _, c := range open[:min(len(open), limitOf(args.Limit))] {
		found.Findings = append(found.Findings, openFinding{Name: c.Name(), Subject: c.Subject, FindingKey: c.FindingKey,
			Warn: c.Results.Warn, Clusters: c.Results.Clusters, Namespaces: c.Results.Namespaces,
			Resources: c.Results.Resources, Since: c.Since})
	}
	return found, nil
}

// getAssessment returns the Assessment, read without a cache.
func (s *Server) getAssessment(ctx context.Context, args nameArgs) (any, error) {
	var assessment triagev1alpha1.Assessment
	switch err := s.o.Reader.Get(ctx, client.ObjectKey{Name: args.Name}, &assessment); {
	case apierrors.IsNotFound(err):
		return nil, gateway.Refuse("there is no Assessment named %q", args.Name)
	case err != nil:
		return nil, s.unavailable(ctx, "read the Assessment", err)
	}
	assessment.ManagedFields = nil
	return assessment, nil
}

// Assessments and Verdicts are listed through the API reader, without a cache: a person reads them as they are now.
// +kubebuilder:rbac:groups=triage.vexplain.bedag.ch,resources=assessments;verdicts,verbs=list

// listAssessments returns the Assessments that the selector selects, up to the limit, and whether there are more.
func (s *Server) listAssessments(ctx context.Context, args listArgs) (any, error) {
	selector, err := labels.Parse(args.Selector)
	if err != nil {
		return nil, gateway.Refuse("the selector is no label selector: %v", err)
	}
	limit := limitOf(args.Limit)
	var list triagev1alpha1.AssessmentList
	if err := s.o.Reader.List(ctx, &list, client.MatchingLabelsSelector{Selector: selector}, client.Limit(limit)); err != nil {
		return nil, s.unavailable(ctx, "list the Assessments", err)
	}
	found := struct {
		Assessments []triagev1alpha1.Assessment `json:"assessments"`
		Truncated   bool                        `json:"truncated"`
	}{Assessments: list.Items[:min(len(list.Items), limit)], Truncated: len(list.Items) > limit || list.Continue != ""}
	for i := range found.Assessments {
		found.Assessments[i].ManagedFields = nil
	}
	return found, nil
}

// listVerdicts returns every Verdict, with its status.
func (s *Server) listVerdicts(ctx context.Context, _ struct{}) (any, error) {
	var list triagev1alpha1.VerdictList
	if err := s.o.Reader.List(ctx, &list); err != nil {
		return nil, s.unavailable(ctx, "list the Verdicts", err)
	}
	for i := range list.Items {
		list.Items[i].ManagedFields = nil
	}
	return struct {
		Verdicts []triagev1alpha1.Verdict `json:"verdicts"`
	}{Verdicts: list.Items}, nil
}

// ledgerArgs are the arguments of get_ledger.
type ledgerArgs struct {
	Assessment string `json:"assessment"`
	Attempt    int32  `json:"attempt"`
}

// ledgerEntry is an entry of a run's ledger as get_ledger shows it: an output of more than maxLedgerOutput bytes is
// cut at the last character that fits, and Cut says so, with OutputBytes the size of the whole shown output. A record's
// output is shown as the case tools show it, without the fields that its type withholds, and Note says why an entry
// shows none.
type ledgerEntry struct {
	ID             string          `json:"id"`
	Kind           string          `json:"kind"`
	Tool           string          `json:"tool,omitempty"`
	Arguments      json.RawMessage `json:"arguments,omitempty"`
	OK             bool            `json:"ok"`
	Error          string          `json:"error,omitempty"`
	DurationMillis int64           `json:"durationMillis"`
	Record         *envelope       `json:"record,omitempty"`
	Output         string          `json:"output"`
	Note           string          `json:"note,omitempty"`
	OutputBytes    int             `json:"outputBytes"`
	Cut            bool            `json:"cut"`
	Time           time.Time       `json:"time"`
}

// getLedger returns the entries of the run, in the order of their IDs, which the ledger keeps them in.
func (s *Server) getLedger(ctx context.Context, args ledgerArgs) (any, error) {
	stored, err := s.o.Ledger.Entries(ctx, args.Assessment, args.Attempt)
	if err != nil {
		return nil, s.unavailable(ctx, "read the run's ledger", err)
	}
	found := struct {
		Entries []ledgerEntry `json:"entries"`
	}{Entries: make([]ledgerEntry, 0, len(stored))}
	for _, e := range stored {
		out, err := s.text(e)
		shown := ledgerEntry{ID: e.ID, Kind: string(e.Kind), Tool: e.Tool, Arguments: e.Arguments, OK: e.OK, Error: e.Error,
			DurationMillis: e.Duration.Milliseconds(), OutputBytes: len(out), Time: e.Time}
		if err != nil {
			shown.Note = err.Error()
		}
		if e.Record != nil {
			shown.Record = envelopeOf(*e.Record, len(e.Record.Resources))
		}
		n := len(out)
		if n > maxLedgerOutput {
			n, shown.Cut = maxLedgerOutput, true
			for n > 0 && !utf8.RuneStart(out[n]) {
				n--
			}
			if n == 0 { // no character starts within the cap: the output is no text
				n = maxLedgerOutput
			}
		}
		shown.Output = string(out[:n])
		found.Entries = append(found.Entries, shown)
	}
	return found, nil
}

// evidenceArgs are the arguments of the people's query_evidence.
type evidenceArgs struct {
	Type    string                  `json:"type"`
	Subject fleetv1alpha1.ObjectRef `json:"subject"`
}

// peopleRecord is a record of the hub as a person reads it: every resource, and its data without its details and
// without the fields that its type withholds, since a person's client may be an assistant on a model of its own.
// kubectl shows the whole record, with the caller's own rights.
type peopleRecord struct {
	envelope
	Data json.RawMessage `json:"data"`
}

// peopleQueryEvidence returns the hub's records of the type about the subject, through the reader that the case tools
// read through.
func (s *Server) peopleQueryEvidence(ctx context.Context, args evidenceArgs) (any, error) {
	served, ok, err := s.o.Evidence.Type(args.Type)
	switch {
	case err != nil:
		return nil, s.unavailable(ctx, "read the catalog's word on the type "+args.Type, err)
	case !ok:
		return nil, gateway.Refuse("nothing serves the type %q", args.Type)
	}
	records, err := s.o.Evidence.Records(ctx, args.Type, args.Subject)
	if err != nil {
		return nil, s.unavailable(ctx, "read the records of the type "+args.Type, err)
	}
	found := struct {
		Records []peopleRecord `json:"records"`
	}{Records: make([]peopleRecord, 0, len(records))}
	for _, r := range records {
		data := evidence.Withhold(r.Data, served.Withheld)
		if len(data) == 0 {
			return nil, fmt.Errorf("a record of %q can't be shown: its type withholds all of it, or its data is no JSON", args.Type)
		}
		found.Records = append(found.Records, peopleRecord{envelope: *envelopeOf(r, len(r.Resources)), Data: data})
	}
	return found, nil
}
