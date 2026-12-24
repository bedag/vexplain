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
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/cases"
	"github.com/bedag/vexplain/internal/agent/evidence"
	"github.com/bedag/vexplain/internal/agent/gateway"
	"github.com/bedag/vexplain/internal/agent/identity"
	"github.com/bedag/vexplain/internal/agent/ledger"
	"github.com/bedag/vexplain/internal/fleetclient"
)

// The people's view: a caller that is no runner, a person or a person's assistant, gets these tools. Each asks the
// API server whether the caller may read what the tool reads, and only then reads it with vexplain-mcp's own account.
// None of these writes, calls an MCP server's tool or works a case: a person's agent works a case only once it took
// one with take_case, which the server offers while an AgentProfile leaves its cases to people's agents. A tool's
// right is the Kubernetes resource it reads, so that whoever may read the resource with kubectl may read it here, and
// nobody else.
//
// The people's get_evidence is not the runner's query_evidence: a caller is given one list or the other, and the two
// differ in what they take and answer.
const (
	toolFindCases       = "find_cases"
	toolGetAssessment   = "get_assessment"
	toolListAssessments = "list_assessments"
	toolListVerdicts    = "list_verdicts"
	toolGetLedger       = "get_ledger"
	toolGetEvidence     = "get_evidence"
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
	// verbCreate is what the tools that write, and working a case, ask for.
	verbCreate = "create"
)

// The groups of the resources that the people's tools read, and the resources that several of them do.
const (
	fleetGroup  = "fleet.vexplain.bedag.ch"
	triageGroup = "triage.vexplain.bedag.ch"
	assessments = "assessments"
	evidences   = "hubevidences"
	results     = "results"
)

// The schemas of the people's tools' arguments.
const (
	limitArg = `{"type": "integer", "minimum": 1, "description": "The most to return: 50 without it, and at most 200."}`

	findCasesArg = `{"type": "object", "additionalProperties": false, "properties": {
  "value": {"type": "string", "minLength": 1, "maxLength": 1024, "description": "A value of a finding, such as a CVE's ID: whole, upper and lower case as written. Without it, the list of what needs action."},
  "playbook": {"type": "string", "minLength": 1, "maxLength": 253, "description": "The name of a Playbook. Without it, every playbook: with a value, each that has a findings line."},
  "cursor": {"type": "string", "minLength": 1, "maxLength": 16384, "description": "The cursor of a group of a value, or the nextCursor of a page, as it was given, and nothing beside it: the group's cases, page by page."}}}`
	listVerdictsArg  = `{"type": "object", "additionalProperties": false, "properties": {}}`
	getAssessmentArg = `{"type": "object", "additionalProperties": false, "required": ["name"], "properties": {
  "name": {"type": "string", "minLength": 1, "maxLength": 253, "description": "The name of an Assessment."}}}`
	listAssessmentsArg = `{"type": "object", "additionalProperties": false, "properties": {
  "selector": {"type": "string", "maxLength": 1024, "description": "A label selector, such as team=a. Without it, every Assessment."},
  "awaitingVerdict": {"type": "boolean", "description": "Only the Assessments whose proposal waits for a person's Verdict."},
  "limit": ` + limitArg + `}}`
	getLedgerArg = `{"type": "object", "additionalProperties": false, "required": ["assessment", "attempt"], "properties": {
  "assessment": {"type": "string", "minLength": 1, "maxLength": 253, "description": "The name of an Assessment."},
  "attempt": {"type": "integer", "minimum": 1, "maximum": 2147483647, "description": "The run: the Assessment's attempt."},
  "from": {"type": "string", "pattern": "^ev-[1-9][0-9]*$", "description": "The ID of the first entry to return, such as ev-41: the next of an answer that left entries out."}}}`
	peopleGetEvidenceArg = `{"type": "object", "additionalProperties": false, "required": ["type", "subject"], "properties": {
  "type": {"type": "string", "minLength": 1, "maxLength": 253, "description": "A type of evidence, such as ch.bedag.vexplain.sbom.v1alpha1."},
  "subject": {"type": "object", "additionalProperties": false, "required": ["kind", "name"], "properties": {
    "cluster": {"type": "string", "minLength": 1, "maxLength": 63},
    "group": {"type": "string", "minLength": 1, "maxLength": 253, "description": "The API group; without it, the core group."},
    "kind": {"type": "string", "minLength": 1, "maxLength": 63},
    "namespace": {"type": "string", "minLength": 1, "maxLength": 63},
    "name": {"type": "string", "minLength": 1, "maxLength": 253}}},
  "search": {"type": "string", "minLength": 1, "maxLength": 256, "description": "Text to look for, upper and lower case alike, ` +
		`in the values of the record's lists. The answer then gives the entries that hold it, and how many each list has, ` +
		`in place of the data."}}}`
)

// right is what a caller must be allowed to do to the Kubernetes resource that a tool reads or writes.
type right struct{ verb, group, resource string }

// decides is the right to record a Verdict.
var decides = right{verbCreate, triageGroup, verdictsResource}

// investigatorRole names the role that writes Investigations, and reads them.
const investigatorRole = "soc-investigator (vexplain-soc-investigator as vexplain installs it)"

// role names the role that vexplain ships for the right and binds to nobody, as it is called and as the default
// install names it. The roles that a site made of its own aren't known here.
func (r right) role() string {
	switch {
	case r.verb == verbGet || r.verb == verbList:
		return "soc-reader (vexplain-hub-soc-reader as vexplain installs it)"
	case r.resource == verdictsResource:
		return "soc-decider (vexplain-soc-decider as vexplain installs it)"
	}
	return investigatorRole
}

// personTool is one tool of the people's view: what tools/list says of it, and what answers a call. serve takes the
// whole request, since a tool that writes reads the person's answer from it, and may answer a *mcp.CallToolResult of
// its own, which is answered as it is, such as a question.
type personTool struct {
	definition *mcp.Tool
	serve      func(ctx context.Context, call *mcp.CallToolRequest, who identity.Caller) (any, error)
}

// personal returns the people's tool whose arguments are those of the schema, a type A: a call's arguments are checked
// against the schema, the caller's rights to read what the tool reads are asked, with the name of the object when read
// is of one, and only then is read run. A call that isn't allowed reads nothing.
func personal[A any](s *Server, name, description, schema string, object func(A) string,
	read func(ctx context.Context, args A) (any, error), first right, more ...right) personTool {
	needs := append([]right{first}, more...)
	raw := json.RawMessage(schema)
	compiled := compile(name, raw)
	return personTool{
		definition: &mcp.Tool{Name: name, Description: description, InputSchema: raw, Annotations: reads},
		serve: func(ctx context.Context, call *mcp.CallToolRequest, who identity.Caller) (any, error) {
			arguments, err := checked(compiled, name, call.Params.Arguments)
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
			return read(context.WithValue(ctx, callerKey{}, who), args)
		},
	}
}

// callerKey keys the caller of a people's tool in the context that its read gets.
type callerKey struct{}

// mayListResults says whether the caller of the tool may list the hub's Results, as the tool's other checks ask: an
// answer that can't be had is a no.
func (s *Server) mayListResults(ctx context.Context) bool {
	who, ok := ctx.Value(callerKey{}).(identity.Caller)
	if !ok {
		return false
	}
	allowed, err := identity.Allowed(ctx, s.o.Authorizer, who, verbList, fleetGroup, results, "", "")
	return err == nil && allowed
}

// A caller's right is asked with a SubjectAccessReview, which only an account that may create one can ask.
// +kubebuilder:rbac:groups=authorization.k8s.io,resources=subjectaccessreviews,verbs=create

// mayRead returns nil when the API server says that the caller may do what each of needs says to the object, "" for
// every object. Otherwise it refuses as mayAll does.
func (s *Server) mayRead(ctx context.Context, who identity.Caller, needs []right, name string) error {
	asked := make([]access, 0, len(needs))
	for _, n := range needs {
		asked = append(asked, access{right: n, name: name})
	}
	return s.mayAll(ctx, who, "this tool reads", asked...)
}

// access is a right in a namespace, "" for a cluster-scoped resource or every namespace, to an object by name, "" for
// every object. untold keeps the namespace out of a refusal.
type access struct {
	right
	namespace, name string
	untold          bool
}

// nothingWritten goes on after why a tool that writes in a person's name needs a right.
const nothingWritten = ", so nobody was asked and nothing was written"

// mayAll returns nil when the API server says that the caller may do all of needs. A refusal names every right that
// the caller lacks, each as verb resource.group, with the type of a right on rows and the namespace where one is named,
// then why the tool needs them, and vexplain's role for each. soc-investigator grants the reading of Investigations
// too, so a right that writes them, which stands first in needs, spares the name of soc-reader for theirs. An answer
// that can't be had is an error and never a yes.
func (s *Server) mayAll(ctx context.Context, who identity.Caller, why string, needs ...access) error {
	var lacks, roles []string
	meanwhile := ""
	for _, n := range needs {
		allowed, err := identity.Allowed(ctx, s.o.Authorizer, who, n.verb, n.group, n.resource, n.namespace, n.name)
		if err != nil {
			return s.unavailable(ctx, "ask whether the caller may "+n.verb+" "+n.resource, err)
		}
		if allowed {
			continue
		}
		lack := n.verb + " " + n.resource + "." + n.group
		// A row's name is its type, which the caller didn't write and needs to know to ask for the right.
		if n.resource == evidenceRows && n.name != "" {
			lack += " of the type " + n.name
		}
		if n.namespace != "" && !n.untold {
			lack += " in " + n.namespace
		}
		lacks = append(lacks, lack)
		covered := n.resource == investigationsResource && slices.Contains(roles, investigatorRole) &&
			(n.verb == verbGet || n.verb == verbList)
		if role := n.role(); !covered && !slices.Contains(roles, role) {
			roles = append(roles, role)
		}
		if n.right == decides {
			meanwhile = " Until then, somebody who may decide has to record the Verdict. The proposals that wait for one " +
				"are in list_assessments with awaitingVerdict."
		}
	}
	if len(lacks) == 0 {
		return nil
	}
	are := "role for it is"
	if len(roles) > 1 {
		are = "roles for it are"
	}
	return gateway.Refuse("You may not %s, which %s. vexplain's %s %s: ask whoever grants roles at your site.%s",
		strings.Join(lacks, " nor "), why, are, strings.Join(roles, " and "), meanwhile)
}

// peopleTools returns the people's tools.
func (s *Server) peopleTools() []personTool {
	return append([]personTool{
		personal(s, toolFindCases, "Look a value of a finding up over the fleet, such as a CVE's ID: for each playbook with "+
			"a findings line, its cases in groups that stand alike, with what explains where they stand, the images, "+
			"workloads and cases each once, the results by outcome, the workloads that need action, what the rules say of "+
			"them in messages and properties, and up to five examples, each with its subject as get_evidence takes it. A "+
			"playbook's ruleDescriptions says what the rules that its groups name are for. A group's cursor, given alone, "+
			"answers with the group's cases page by page, each finding under its subject. Groups that don't fit an answer "+
			"are counted in groupsLeft, and those that came without their texts in detailsLeft. Without a value, it lists "+
			"what needs action instead, in every playbook: Immediate, then OutOfCycle, in groups by the first field of the "+
			"findings key, or by the subject in a playbook without one, with the rules that rated them, where their results "+
			"stand, and how many cases wait for a person's agent.", findCasesArg, nil, s.findCases,
			right{verbList, fleetGroup, results}, right{verbList, triageGroup, assessments}),
		personal(s, toolGetAssessment, "Read an Assessment: its case, its attempts and its outcome.", getAssessmentArg,
			func(a nameArgs) string { return a.Name }, s.getAssessment, right{verbGet, triageGroup, assessments}),
		personal(s, toolListAssessments, "List Assessments, by a label selector: a short row each, and the count of rows "+
			"left out to fit an answer.", listAssessmentsArg,
			nil, s.listAssessments, right{verbList, triageGroup, assessments}),
		personal(s, toolListVerdicts, "List the Verdicts with their status: what each selects, and what it decides.",
			listVerdictsArg, nil, s.listVerdicts, right{verbList, triageGroup, "verdicts"}),
		personal(s, toolGetLedger, "Read a run's ledger: everything the agent was given, called and submitted, in order. "+
			"An output is cut at 4000 bytes, which the entry says. An answer holds as many entries as fit, and says where to read "+
			"on, with from.", getLedgerArg,
			nil, s.getLedger, right{verbList, fleetGroup, "ledgerentries"}),
		personal(s, toolGetEvidence, "Read the hub's records of a type about a subject, without their details, such "+
			"as an SBOM's documents, and without the fields that the type withholds. With search, give the entries of the "+
			"record's lists that hold the text, in place of the data: a record can hold thousands of entries. "+
			"What an answer can't hold is counted: whole records in recordsLeft, and with a search entries in left. A "+
			"record too large to show whole comes as its envelope and the sizes of its lists, with a note.",
			peopleGetEvidenceArg, nil, s.getEvidence, right{verbList, fleetGroup, evidences}),
	}, slices.Concat(s.investigationTools(), s.verdictTools())...)
}

// addPeople gives the server the people's tools, each for the caller that its call's token names. Without an
// Authorizer it gives none: a tool that can't ask whether the caller may read would have to take its word for it.
func (s *Server) addPeople(server *mcp.Server, tools []personTool) {
	if s.o.Authorizer == nil {
		return
	}
	for _, t := range tools {
		server.AddTool(t.definition, func(ctx context.Context, call *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			who, ok := callerOf(call.Extra)
			if !ok {
				return s.result(ctx, nil, errNoCaller), nil
			}
			answer, err := t.serve(ctx, call, who)
			count("", t.definition.Name, err)
			if result, own := answer.(*mcp.CallToolResult); own && err == nil {
				return result, nil
			}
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

// listArgs are the arguments of a tool that lists by a selector.
type listArgs struct {
	Selector string `json:"selector"`
	Limit    *int   `json:"limit"`
	// AwaitingVerdict keeps the Assessments whose proposal waits for a person, as list_assessments reads it.
	AwaitingVerdict bool `json:"awaitingVerdict"`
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
	view, err := assessmentView(assessment)
	if err != nil {
		return nil, s.unavailable(ctx, "write the Assessment", err)
	}
	return view, nil
}

// Assessments and Verdicts are listed through the API reader, without a cache: a person reads them as they are now.
// +kubebuilder:rbac:groups=triage.vexplain.bedag.ch,resources=assessments;verdicts,verbs=list

// listAssessments returns the Assessments that the selector selects, up to the limit, as short rows that fit an
// answer, and whether there are more, and how many rows it read and left out to fit.
//
// shortcut: with awaitingVerdict it pages through every Assessment until the limit is met, since a label can't select
// by a condition; give an Assessment a label of its reason when their number shows in the time of a call.
func (s *Server) listAssessments(ctx context.Context, args listArgs) (any, error) {
	selector, err := labels.Parse(args.Selector)
	if err != nil {
		return nil, gateway.Refuse("the selector is no label selector: %v", err)
	}
	limit := limitOf(args.Limit)
	var read []triagev1alpha1.Assessment
	var more string
	for {
		var list triagev1alpha1.AssessmentList
		if err := s.o.Reader.List(ctx, &list, client.MatchingLabelsSelector{Selector: selector}, client.Limit(limit),
			client.Continue(more)); err != nil {
			return nil, s.unavailable(ctx, "list the Assessments", err)
		}
		for _, a := range list.Items {
			if !args.AwaitingVerdict || awaitsVerdict(&a) {
				read = append(read, a)
			}
		}
		if more = list.Continue; more == "" || len(read) >= limit {
			break
		}
	}
	withState := s.mayListResults(ctx) // a state is told from the results, which the caller may not read
	rows := make([]assessmentRow, 0, min(len(read), limit))
	for i := range read[:min(len(read), limit)] {
		row := rowOf(&read[i])
		if withState {
			row.State = s.stateOf(ctx, &read[i])
		}
		rows = append(rows, row)
	}
	rows, left := fit(rows, answerAround)
	return struct {
		Assessments []assessmentRow `json:"assessments"`
		Truncated   bool            `json:"truncated"`
		Left        int             `json:"left"`
	}{Assessments: rows, Truncated: len(read) > limit || more != "", Left: left}, nil
}

// stateOf returns which state of its case holds for a, or "" when the case's results can't be read or it has none: a
// case without results would read as settled, which is a guess.
//
// shortcut: one list of the case's results per row, at most 200 small ones per call; cache by case when that shows.
func (s *Server) stateOf(ctx context.Context, a *triagev1alpha1.Assessment) cases.State {
	spec := a.Spec
	groups := cases.NewGroups(spec.PlaybookRef.Name)
	match := client.MatchingLabels(fleetv1alpha1.FindingLabels(spec.FindingKey))
	match[fleetv1alpha1.LabelPlaybook] = spec.PlaybookRef.Name
	match[fleetv1alpha1.LabelSubject] = cases.Ref(spec.Subject).LabelValue()
	if err := fleetclient.ListResults(ctx, s.o.Hub, groups.Add, match); err != nil {
		return ""
	}
	name := triagev1alpha1.CaseName(spec.PlaybookRef.Name, spec.Subject, spec.FindingKey)
	for _, c := range groups.Cases() {
		if c.Name() == name {
			return cases.StateOf(c, a)
		}
	}
	return ""
}

// listVerdicts returns the Verdicts with their status, as many as fit an answer, and how many it left out.
func (s *Server) listVerdicts(ctx context.Context, _ struct{}) (any, error) {
	var list triagev1alpha1.VerdictList
	if err := s.o.Reader.List(ctx, &list); err != nil {
		return nil, s.unavailable(ctx, "list the Verdicts", err)
	}
	rows := make([]verdictRow, 0, len(list.Items))
	for _, v := range list.Items {
		row := verdictRow{Name: v.Name, Author: authorOf(&v), Selector: v.Spec.AssessmentSelector,
			Outcome: v.Spec.Outcome,
			Message: quote(v.Spec.Message), Status: v.Status}
		if len(v.Spec.Properties) > 0 {
			p := quote(v.Spec.Properties)
			row.Properties = &p
		}
		rows = append(rows, row)
	}
	rows, left := fit(rows, answerAround)
	return struct {
		Verdicts []verdictRow `json:"verdicts"`
		Left     int          `json:"left"`
	}{Verdicts: rows, Left: left}, nil
}

// ledgerArgs are the arguments of get_ledger.
type ledgerArgs struct {
	Assessment string `json:"assessment"`
	Attempt    int32  `json:"attempt"`
	From       string `json:"from"`
}

// ledgerEntry is an entry of a run's ledger as get_ledger shows it: an output of more than maxLedgerOutput bytes is
// cut at the last character that fits, and Cut says so, with OutputBytes the size of the whole shown output. A record's
// output is shown as the case tools show it, without the fields that its type withholds, and Note says why an entry
// shows none.
type ledgerEntry struct {
	ID             string    `json:"id"`
	Kind           string    `json:"kind"`
	Tool           string    `json:"tool,omitempty"`
	Arguments      *quoted   `json:"arguments,omitempty"`
	ArgumentsCut   bool      `json:"argumentsCut,omitempty"`
	OK             bool      `json:"ok"`
	Error          *quoted   `json:"error,omitempty"`
	ErrorCut       bool      `json:"errorCut,omitempty"`
	DurationMillis int64     `json:"durationMillis"`
	Record         *envelope `json:"record,omitempty"`
	Output         quoted    `json:"output"`
	Note           string    `json:"note,omitempty"`
	OutputBytes    int       `json:"outputBytes"`
	Cut            bool      `json:"cut"`
	Time           time.Time `json:"time"`
}

// getLedger returns the entries of the run, in the order of their IDs, which the ledger keeps them in, from the entry
// that from names, and as many as fit an answer. What an answer leaves out is counted in left, and next names the
// first of it.
func (s *Server) getLedger(ctx context.Context, args ledgerArgs) (any, error) {
	stored, err := s.o.Ledger.Entries(ctx, args.Assessment, args.Attempt)
	if err != nil {
		return nil, s.unavailable(ctx, "read the run's ledger", err)
	}
	if args.From != "" {
		i := slices.IndexFunc(stored, func(e ledger.Entry) bool { return e.ID == args.From })
		if i < 0 {
			return nil, gateway.Refuse("the run's ledger has no entry %s", args.From)
		}
		stored = stored[i:]
	}
	shownEntries := make([]ledgerEntry, 0, len(stored))
	for _, e := range stored {
		out, err := s.text(e)
		shown := ledgerEntry{ID: e.ID, Kind: string(e.Kind), Tool: e.Tool, OK: e.OK,
			DurationMillis: e.Duration.Milliseconds(), OutputBytes: len(out), Time: e.Time}
		if len(e.Arguments) > 0 { // up to 64 KiB of JSON: shown as text, cut like an output
			text, isCut := cut(e.Arguments, maxLedgerOutput)
			a := quote(text)
			shown.Arguments, shown.ArgumentsCut = &a, isCut
		}
		if e.Error != "" {
			text, isCut := cut([]byte(e.Error), maxLedgerOutput)
			x := quote(text)
			shown.Error, shown.ErrorCut = &x, isCut
		}
		if err != nil {
			shown.Note = err.Error()
		}
		if e.Record != nil {
			shown.Record = envelopeOf(*e.Record, maxShownResources)
		}
		text, isCut := cut(out, maxLedgerOutput)
		shown.Output, shown.Cut = quote(text), isCut
		shownEntries = append(shownEntries, shown)
	}
	kept, left := fit(shownEntries, answerAround)
	if len(kept) == 0 && len(shownEntries) > 0 {
		// An entry whose escaped text is more than an answer holds is shown without it, so that a caller reads past it.
		e := shownEntries[0]
		e.Arguments, e.Error, e.Record, e.Output, e.Cut = nil, nil, nil, quoted{Quoted: ""}, true
		e.Note = "the entry is too large to show here"
		kept, left = []ledgerEntry{e}, len(shownEntries)-1
	}
	found := struct {
		Entries []ledgerEntry `json:"entries"`
		Left    int           `json:"left"`
		Next    string        `json:"next,omitempty"`
	}{Entries: kept, Left: left}
	if left > 0 {
		found.Next = shownEntries[len(kept)].ID
	}
	return found, nil
}

// evidenceArgs are the arguments of the people's get_evidence.
type evidenceArgs struct {
	Type    string                  `json:"type"`
	Subject fleetv1alpha1.ObjectRef `json:"subject"`
	Search  string                  `json:"search,omitempty"`
}

// withheldNote tells a reader of get_evidence where to find what a type keeps from it.
const withheldNote = "The fleet view shows them to those who may read them."

// peopleRecord is a record of the hub as a person reads it: every resource, and its data without its details and
// without the fields that its type withholds, since a person's client may be an assistant on a model of its own.
// kubectl shows the whole record, with the caller's own rights. For a search, Matches and Of stand in place of Data.
type peopleRecord struct {
	envelope
	Data    *quoted             `json:"data,omitempty"`
	Matches map[string][]quoted `json:"matches,omitempty"`
	Of      map[string]int      `json:"of,omitempty"`
	Note    string              `json:"note,omitempty"`
}

// tooLarge is the note of a record that doesn't fit an answer whole: its envelope and the sizes of its lists stand in
// for its data.
const tooLarge = "too large to show whole: search it"

// holdsText says whether a value of entry, not a key, holds the lower-case text.
func holdsText(entry any, lower string) bool {
	found := false
	leaves("", entry, func(_, value string) {
		found = found || strings.Contains(strings.ToLower(value), lower)
	})
	return found
}

// searched returns the entries of each list at the top of data that hold the text, and how many entries each list has.
// A match is quoted: a collector wrote it.
func searched(data json.RawMessage, text string) (map[string][]quoted, map[string]int) {
	matches, of := map[string][]quoted{}, map[string]int{}
	top, _ := decoded(data).(map[string]any)
	lower := strings.ToLower(text)
	for key, value := range top {
		list, ok := value.([]any)
		if !ok {
			continue
		}
		of[key] = len(list)
		for _, entry := range list {
			if holdsText(entry, lower) {
				matches[key] = append(matches[key], quote(entry))
			}
		}
	}
	return matches, of
}

// getEvidence returns the hub's records of the type about the subject, through the reader that the case tools read
// through. With a search it gives, of the records that hold a match, the matching entries of their lists, in place of
// their data. What doesn't fit an answer is counted: recordsLeft holds the records, whole, that it leaves out, and
// left, with a search, the entries. A record whose data alone doesn't fit is shown without it: its envelope, the
// sizes of its lists and a note say so.
func (s *Server) getEvidence(ctx context.Context, args evidenceArgs) (any, error) {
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
		Records      []peopleRecord `json:"records"`
		Left         int            `json:"left"`
		RecordsLeft  int            `json:"recordsLeft,omitempty"`
		WithoutMatch int            `json:"withoutMatch,omitempty"`
		Withheld     []string       `json:"withheld,omitempty"`
		Note         string         `json:"note,omitempty"`
	}{Records: make([]peopleRecord, 0, len(records)), Withheld: served.Withheld}
	if len(served.Withheld) > 0 {
		found.Note = withheldNote
	}
	around, _ := json.Marshal(found)
	around = append(around, make([]byte, answerAround)...)
	var whole []wholeRecord     // without a search: the records, in order
	var withMatches [][]matched // for a search: the matches of each record that has any, in order
	for _, r := range records {
		// A search reads what is shown: a match in a withheld value would tell that the value holds the text.
		data := evidence.Withhold(r.Data, served.Withheld)
		if len(data) == 0 {
			return nil, fmt.Errorf("a record of %q can't be shown: its type withholds all of it, or its data is no JSON",
				args.Type)
		}
		shown := peopleRecord{envelope: *envelopeOf(r, maxShownResources)}
		if args.Search == "" {
			shown.Data = ptr.To(quote(data))
			whole = append(whole, wholeRecord{shown, data})
			continue
		}
		var matches map[string][]quoted
		matches, shown.Of = searched(data, args.Search)
		if len(matches) == 0 {
			found.WithoutMatch++ // its envelope would only take room from the matches
			continue
		}
		var entries []matched
		for _, key := range slices.Sorted(maps.Keys(matches)) {
			for _, m := range matches[key] {
				entries = append(entries, matched{len(found.Records), key, m})
			}
		}
		found.Records = append(found.Records, shown)
		withMatches = append(withMatches, entries)
	}
	if args.Search == "" {
		used := len(around)
		for _, w := range whole {
			raw, _ := json.Marshal(w.record)
			if used+len(raw)+1 > maxAnswerChars {
				// Not shown whole, a record still shows that it exists and how long its lists are: an empty answer would
				// read as "nothing there".
				w.record.Data, w.record.Note = nil, tooLarge
				_, w.record.Of = searched(w.data, "")
				raw, _ = json.Marshal(w.record)
			}
			if used+len(raw)+1 > maxAnswerChars {
				found.RecordsLeft++
				continue
			}
			used += len(raw) + 1
			found.Records = append(found.Records, w.record)
		}
		return found, nil
	}
	// Whole records, an envelope with its matches, in order, until an envelope or a match doesn't fit: what is after
	// it is counted, the records in recordsLeft and the entries in left.
	used, full := len(around), false
	shown := make([]peopleRecord, 0, len(withMatches))
	for i, entries := range withMatches {
		r := found.Records[i]
		raw, _ := json.Marshal(r)
		if full || used+len(raw)+1 > maxAnswerChars {
			full = true
			found.RecordsLeft++
			found.Left += len(entries)
			continue
		}
		used += len(raw) + 1
		for _, m := range entries {
			raw, _ := json.Marshal(m)
			if full || used+len(raw)+1 > maxAnswerChars {
				full = true
				found.Left++
				continue
			}
			used += len(raw) + 1
			if r.Matches == nil {
				r.Matches = map[string][]quoted{}
			}
			r.Matches[m.List] = append(r.Matches[m.List], m.Entry)
		}
		shown = append(shown, r)
	}
	found.Records = shown
	return found, nil
}

// wholeRecord is a record of an answer without a search, and its data as it is shown.
type wholeRecord struct {
	record peopleRecord
	data   json.RawMessage
}

// matched is one match of a search: the entry of a record's list. Its fields are exported for the count of what it
// takes of an answer, which marshals it.
type matched struct {
	Record int    `json:"record"`
	List   string `json:"list"`
	Entry  quoted `json:"entry"`
}
