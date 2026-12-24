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
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"

	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/selection"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/cases"
	"github.com/bedag/vexplain/internal/agent/evidence"
	"github.com/bedag/vexplain/internal/agent/gateway"
	"github.com/bedag/vexplain/internal/fleetclient"
	"github.com/bedag/vexplain/internal/playbook"
)

// lookupNote is what every answer of find_cases says of the value that it looked up, a label matches it exactly, and of
// its groups.
const lookupNote = "Whole values only, upper and lower case as given. Another ID, or a package's name, finds nothing " +
	"here. A workload can stand in two groups, as when its image has the value in two packages, one settled and one open."

// What the note goes on with, as no answer of vexplain-mcp names an owner: where a person finds them.
const (
	ownersElsewhere = " No answer names who owns a workload: the fleet view does."
	ownersLinked    = " No answer names who owns a workload: ownerLink opens this installation's table of owners, for " +
		"a person. An empty table there doesn't mean that no workload is affected: the groups here say which are."
)

// states are the states of a case in the order that a group of each shows when others rank it alike, the first that
// holds first.
var states = []cases.State{cases.Decided, cases.AwaitingVerdict, cases.NoVerdict, cases.Superseded,
	cases.Investigating, cases.Open, cases.WaitingForEvidence, cases.NotJudged, cases.Settled}

const (
	// maxExamples is the most workloads that a group shows by name.
	maxExamples = 5
	// assessmentChunk is the most cases whose Assessments one list selects.
	assessmentChunk = 100
	// maxSubjectName is the longest name of a subject that an answer shows, as the fleet view's rows bound it.
	maxSubjectName = 1024
)

// findArgs are the arguments of find_cases.
type findArgs struct {
	Value    string `json:"value"`
	Playbook string `json:"playbook"`
	Cursor   string `json:"cursor"`
}

// findAnswer is find_cases' answer, whose groups are G: the value looked up, if any, what each playbook holds, and the
// note. Without a value it also counts the cases that wait for a person's agent, and with one it links to the table of
// the workloads' owners where one is set up. Rules are the Rules by name, whose descriptions the answer gives.
type findAnswer[G any] struct {
	Value            string             `json:"value,omitempty"`
	Playbooks        []playbookFound[G] `json:"playbooks"`
	WaitingForPeople *int               `json:"waitingForPeople,omitempty"`
	OwnerLink        string             `json:"ownerLink,omitempty"`
	Note             string             `json:"note"`
	rules            map[string]*configv1alpha1.Rule
}

// playbookFound is what one playbook holds: the field of its findings key that the groups are about, the type of its
// findings, the other types that its rules read, the descriptions of the rules that its groups name with their texts,
// its groups, the count of the groups that didn't fit an answer and of those whose texts didn't, whether the results it
// read were cut, and what it can't tell. Where the value was found nowhere, Field is the key's first field. A playbook
// without a findings line has neither Field nor Evidence.
type playbookFound[G any] struct {
	Playbook         string     `json:"playbook"`
	Field            string     `json:"field,omitempty"`
	Evidence         string     `json:"evidence,omitempty"`
	EvidenceTypes    []string   `json:"evidenceTypes,omitempty"`
	RuleDescriptions *quoted    `json:"ruleDescriptions,omitempty"`
	Groups           []G        `json:"groups"`
	GroupsLeft       int        `json:"groupsLeft,omitempty"`
	DetailsLeft      int        `json:"detailsLeft,omitempty"`
	Cut              bool       `json:"cut,omitempty"`
	CannotTell       cannotTell `json:"cannotTell"`
}

// foundIn returns what find_cases says of the playbook before it reads its results.
func foundIn[G any](p *configv1alpha1.Playbook, fleet fleetOf) playbookFound[G] {
	found := playbookFound[G]{Playbook: p.Name, EvidenceTypes: playbook.TypesOf(p, fleet.rules), Groups: []G{}}
	if f := p.Spec.Findings; f != nil {
		found.Field, found.Evidence = f.Key[0], f.Type
		found.EvidenceTypes = slices.DeleteFunc(found.EvidenceTypes, func(t string) bool { return t == f.Type })
	}
	return found
}

// standing is what tells a group of a value's cases apart: their state, and what explains it, a proposal, the outcome
// and the name of a Verdict, or the rule that settled them.
type standing struct {
	State    cases.State `json:"state"`
	Proposal string      `json:"proposal,omitempty"`
	Outcome  string      `json:"outcome,omitempty"`
	Verdict  string      `json:"verdict,omitempty"`
	Rule     string      `json:"rule,omitempty"`
}

// caseGroup is cases that stand alike: their state and what explains it, with a Verdict's message, their images,
// workloads and cases each counted once, their results by outcome, the workloads that need action by urgency, a few
// workloads by name, how many images and workloads no example names, and the cursor of the group's cases.
type caseGroup struct {
	standing
	Message     *quoted        `json:"message,omitempty"`
	Subjects    int            `json:"subjects"`
	Resources   int            `json:"resources"`
	Cases       int            `json:"cases"`
	Results     map[string]int `json:"results"`
	NeedsAction map[string]int `json:"needsAction,omitempty"`
	*details
	Examples      []example `json:"examples"`
	SubjectsLeft  int       `json:"subjectsLeft,omitempty"`
	ResourcesLeft int       `json:"resourcesLeft,omitempty"`
	Cursor        string    `json:"cursor"`
}

// example is a workload of a group, and its subject as get_evidence takes it, with what people call the subject when a
// record names it.
type example struct {
	Resource string                  `json:"resource"`
	Subject  fleetv1alpha1.ObjectRef `json:"subject"`
	Name     *quoted                 `json:"name,omitempty"`
}

// explained is what the cases of a group share: how they stand, and the Verdict's message, raw, "" for none.
type explained struct {
	standing
	message string
}

// aside is what find_cases keeps of a case besides its counts: the rule of its most cautious result, a few of its
// workloads, the workloads that need action, by urgency, and the texts of its results.
type aside struct {
	caution   int
	rule      string
	resources []fleetv1alpha1.ObjectRef
	needs     map[string]sets.Set[string]
	texts     texts
}

// newAside returns the side data of a case without any result yet.
func newAside() *aside {
	return &aside{caution: noCaution, needs: map[string]sets.Set[string]{}, texts: texts{}}
}

// noCaution ranks below every outcome.
const noCaution = 5

// maxOutOfCycle is the most results of OutOfCycle that the list of what needs action reads for a playbook. Immediate is
// read whole.
var maxOutOfCycle = 10000

// caution ranks an outcome: the lower, the more cautious. An outcome this version doesn't know counts as an error.
func caution(o fleetv1alpha1.Outcome) int {
	switch o {
	case fleetv1alpha1.OutcomeFail:
		return 0
	case fleetv1alpha1.OutcomeWarn:
		return 2
	case fleetv1alpha1.OutcomePass:
		return 3
	case fleetv1alpha1.OutcomeSkip:
		return 4
	}
	return 1
}

// add counts r into the case's side data.
func (a *aside) add(r fleetv1alpha1.Result) {
	rule := ptr.Deref(r.Rule, "")
	if c := caution(r.Outcome); c < a.caution || c == a.caution && rule < a.rule {
		a.caution, a.rule = c, rule
	}
	if urgency, ok := r.Labels[fleetv1alpha1.LabelNeedsAction]; ok {
		if a.needs[urgency] == nil {
			a.needs[urgency] = sets.New[string]()
		}
		a.needs[urgency].Insert(r.Resource.LabelValue())
	}
	a.texts.add(r)
	i, seen := slices.BinarySearchFunc(a.resources, r.Resource, compareResources)
	if !seen && i < maxWorkloads {
		a.resources = slices.Insert(a.resources, i, r.Resource)[:min(len(a.resources)+1, maxWorkloads)]
	}
}

// compareResources orders resources as an example names them.
func compareResources(a, b fleetv1alpha1.ObjectRef) int {
	return cmp.Compare(resourceName(a), resourceName(b))
}

// resourceName returns the resource as cluster/namespace/kind/name, without the namespace when it has none.
func resourceName(r fleetv1alpha1.ObjectRef) string {
	parts := []string{ptr.Deref(r.Cluster, "")}
	if ns := ptr.Deref(r.Namespace, ""); ns != "" {
		parts = append(parts, ns)
	}
	return strings.Join(append(parts, r.Kind, r.Name), "/")
}

// caseNameOf returns the name of the case, of the playbook of the name, that r is a result of, as cases.Case.Name gives it.
func caseNameOf(name string, r fleetv1alpha1.Result) string {
	return triagev1alpha1.CaseName(name, triagev1alpha1.Subject{Group: ptr.Deref(r.Subject.Group, ""),
		Kind: r.Subject.Kind, Cluster: r.Subject.Cluster, Namespace: r.Subject.Namespace, Name: r.Subject.Name}, r.Finding)
}

// findCases looks the value up in each playbook with a findings line, or in the one named, and answers with their
// cases in groups, as many groups as fit an answer. Without a value it lists what needs action instead, and with a
// group's cursor it answers with a page of the group's cases. What a playbook can't tell never gives way to the groups,
// and its lists are bounded, with ...Left counts.
func (s *Server) findCases(ctx context.Context, args findArgs) (any, error) {
	if args.Cursor != "" {
		if args.Value != "" || args.Playbook != "" {
			return nil, gateway.Refuse("a cursor stands alone: it holds the value and the playbook already")
		}
		return s.page(ctx, args.Cursor)
	}
	byValue, needed, err := s.lookup(ctx, args)
	switch {
	case err != nil:
		return nil, err
	case byValue != nil:
		fitAnswer(byValue, 0)
		return *byValue, nil
	}
	fitAnswer(needed, 0)
	return *needed, nil
}

// lookup returns what find_cases answers, with every group: the value's cases by playbook, or without a value what
// needs action, of which the other is nil.
func (s *Server) lookup(ctx context.Context, args findArgs) (*findAnswer[caseGroup], *findAnswer[actionGroup],
	error) {
	value := strings.TrimSpace(args.Value)
	if args.Value != "" && value == "" {
		return nil, nil, gateway.Refuse("the value is only spaces: give one, such as a CVE's ID")
	}
	var list configv1alpha1.PlaybookList
	if err := s.o.Client.List(ctx, &list); err != nil {
		return nil, nil, s.unavailable(ctx, "list the Playbooks", err)
	}
	// A playbook without a findings line has no value to look up, and is on the list of what needs action.
	playbooks := slices.DeleteFunc(list.Items, func(p configv1alpha1.Playbook) bool {
		return value != "" && p.Spec.Findings == nil || args.Playbook != "" && p.Name != args.Playbook
	})
	switch {
	case args.Playbook == "" || len(playbooks) > 0:
	case value == "":
		return nil, nil, gateway.Refuse("there is no Playbook %q", args.Playbook)
	default:
		return nil, nil, gateway.Refuse("there is no Playbook %q with a findings line", args.Playbook)
	}
	slices.SortFunc(playbooks, func(a, b configv1alpha1.Playbook) int { return cmp.Compare(a.Name, b.Name) })
	fleet, err := s.readFleet(ctx)
	if err != nil {
		return nil, nil, err
	}
	if value == "" {
		answer := &findAnswer[actionGroup]{Playbooks: make([]playbookFound[actionGroup], 0, len(playbooks)),
			Note: fmt.Sprintf(needsActionNote, maxOutOfCycle), rules: fleet.rules}
		for i := range playbooks {
			found, err := s.needingAction(ctx, &playbooks[i], fleet)
			if err != nil {
				return nil, nil, err
			}
			answer.Playbooks = append(answer.Playbooks, found)
		}
		waiting, err := s.waitingForPeople(ctx)
		if err != nil {
			return nil, nil, err
		}
		answer.WaitingForPeople = &waiting
		return nil, answer, nil
	}
	answer := &findAnswer[caseGroup]{Value: value, Playbooks: make([]playbookFound[caseGroup], 0, len(playbooks)),
		Note: lookupNote + ownersElsewhere, rules: fleet.rules}
	// A path reads "." and ".." as steps, escaped or not, so these would move the link: they get none.
	if s.o.OwnerLink != "" && value != "." && value != ".." {
		// Escaped so for a path and for a query alike.
		answer.OwnerLink = strings.ReplaceAll(s.o.OwnerLink, "{value}", strings.ReplaceAll(url.QueryEscape(value), "+", "%20"))
		answer.Note = lookupNote + ownersLinked
	}
	names := map[string]*quoted{} // by subject, for the call
	for i := range playbooks {
		found, err := s.lookUp(ctx, &playbooks[i], value, names, fleet)
		if err != nil {
			return nil, nil, err
		}
		answer.Playbooks = append(answer.Playbooks, found)
	}
	return answer, nil, nil
}

// fitAnswer keeps each playbook's groups, in order, as many as fit beside everything else, which counts as if no group
// fit. The playbooks take turns, so that one with a long list doesn't push the others out. The groups go in without
// their texts first, since the list matters more, and then the texts of the first ones, as many as fit, each with the
// descriptions of the rules that it names. Those left without are counted. around is what stands around the answer,
// where it is a part of another one.
func fitAnswer[G interface{ detail() *details }](answer *findAnswer[G], around int) {
	bare := func() findAnswer[G] {
		b := *answer
		b.Playbooks = slices.Clone(answer.Playbooks)
		for i := range b.Playbooks {
			p := &b.Playbooks[i]
			p.Groups, p.GroupsLeft, p.DetailsLeft = []G{}, len(p.Groups), len(p.Groups)
			p.RuleDescriptions = &quoted{Quoted: map[string]string{}}
		}
		return b
	}
	raw, _ := json.Marshal(bare())
	// What a playbook can't tell never gives way to its groups, but it has to fit itself: its lists shrink, each into
	// its count of what is left, until the answer without groups does.
	// shortcut: the lists shrink to their counts, and a playbook's other fields stay, so more than about 60 playbooks can
	// pass maxAnswerChars; cap the playbooks themselves by then.
	for n := maxAway; len(raw) > maxAnswerChars-answerAround-around; n /= 2 {
		for i := range answer.Playbooks {
			answer.Playbooks[i].CannotTell.shrink(min(n, maxUnjudged), n)
		}
		raw, _ = json.Marshal(bare())
		if n == 0 {
			break
		}
	}
	used := len(raw) + answerAround + around
	// fits takes the room of the JSON of more, with a comma each, if the answer has it.
	fits := func(more ...any) bool {
		size := 0
		for _, v := range more {
			raw, _ := json.Marshal(v)
			size += len(raw) + 1
		}
		if used+size > maxAnswerChars {
			return false
		}
		used += size
		return true
	}
	full, lengths := make([][]details, len(answer.Playbooks)), make([]int, len(answer.Playbooks))
	for i, p := range answer.Playbooks {
		lengths[i] = len(p.Groups)
		for _, g := range p.Groups {
			full[i] = append(full[i], *g.detail())
			*g.detail() = details{}
		}
	}
	kept := turns(lengths, func(p, g int) bool { return fits(answer.Playbooks[p].Groups[g]) })
	described := make([]map[string]string, len(answer.Playbooks))
	detailed := turns(slices.Clone(kept), func(p, g int) bool {
		more := map[string]string{}
		for _, name := range full[p][g].rules {
			if rule := answer.rules[name]; rule != nil && rule.Spec.Description != nil && described[p][name] == "" {
				more[name] = *rule.Spec.Description
			}
		}
		if !fits(full[p][g], more) {
			return false
		}
		*answer.Playbooks[p].Groups[g].detail() = full[p][g]
		if described[p] == nil {
			described[p] = map[string]string{}
		}
		maps.Copy(described[p], more)
		return true
	})
	for i := range answer.Playbooks {
		p := &answer.Playbooks[i]
		p.GroupsLeft, p.DetailsLeft = len(p.Groups)-kept[i], kept[i]-detailed[i]
		p.Groups = p.Groups[:kept[i]]
		if len(described[i]) > 0 {
			p.RuleDescriptions = ptr.To(quote(described[i]))
		}
	}
}

// turns lets the playbooks take turns, a group each, while take says that the group of the playbook fits, and says how
// many each got: a playbook's turns end with its groups, or with the first that doesn't fit, so that what it got is a
// run from its start. It uses up lengths, how many groups each has.
func turns(lengths []int, take func(p, group int) bool) []int {
	got := make([]int, len(lengths))
	for more := true; more; {
		more = false
		for p := range lengths {
			if got[p] < lengths[p] && take(p, got[p]) {
				got[p]++
				more = true
			} else {
				lengths[p] = got[p]
			}
		}
	}
	return got
}

// needsActionNote is what the list of what needs action says of itself, given the cap on OutOfCycle.
const needsActionNote = "Each group is the findings of one value at one urgency, Immediate before " +
	"OutOfCycle; in a playbook without a field, one subject. resultsByState counts results and not cases: " +
	"settled is a rule's fail, and decided what a decision of the triage plane gave. Where the triage rule " +
	"doesn't say that a proposal waits for a Verdict, its warn counts as open, and list_assessments with " +
	"awaitingVerdict finds it. waitingForPeople counts the cases that wait for a person's agent to take them, " +
	"not the proposals that wait for a Verdict. assumed means the urgency is a guess, since evidence that an " +
	"earlier rule wanted was missing. A playbook's cut means only its first %d results of OutOfCycle were read." +
	" A playbook's groupsLeft counts the groups that didn't fit this answer, the smaller ones, so a non-zero " +
	"groupsLeft means the list is not whole. Only results with an urgency are here: a finding or subject whose " +
	"rule failed, or that waits for evidence, can have none, and then no count of this answer holds it. An " +
	"empty list is no all-clear. The state of a group's cases comes with find_cases given the value."

// actionGroup is the workloads that need action at one urgency, for one value of the first field of the findings key, or
// for one subject in a playbook without a findings line: the value, quoted, or the subject, the rules that rated them,
// whether any urgency is assumed, their workloads and cases each counted once, and their results by where they stand.
type actionGroup struct {
	Value          *quoted                  `json:"value,omitempty"`
	Subject        *fleetv1alpha1.ObjectRef `json:"subject,omitempty"`
	Urgency        string                   `json:"urgency"`
	Rules          []string                 `json:"rules"`
	Assumed        bool                     `json:"assumed,omitempty"`
	Resources      int                      `json:"resources"`
	Cases          int                      `json:"cases"`
	ResultsByState map[string]int           `json:"resultsByState"`
	*details
	about string // the value, or the label of the subject, to sort by
}

// needing is what is known of one group while the results are read.
type needing struct {
	subject             fleetv1alpha1.ObjectRef // of its first result
	assumed             bool
	resources, caseKeys sets.Set[string]
	byState             map[string]int
	texts               texts
}

// propertyState is the property by which a playbook's triage rule says where the case of a result stands, as the
// sample's hands it on.
const propertyState = "triage.state"

// stands returns where a result that needs action stands, in the words of the cases' states. Triage is the playbook's
// triage rule, "" for none.
func stands(r fleetv1alpha1.Result, triage string) string {
	_, waits := r.Properties[fleetv1alpha1.PropertyMissingEvidence]
	switch decided := triage != "" && ptr.Deref(r.Rule, "") == triage; {
	case r.Outcome != fleetv1alpha1.OutcomeFail && r.Outcome != fleetv1alpha1.OutcomeWarn:
		return "notJudged" // also where it is the triage rule that failed
	case r.Outcome == fleetv1alpha1.OutcomeWarn && waits:
		return "waitingForEvidence"
	case decided:
		return "decided"
	case r.Outcome == fleetv1alpha1.OutcomeFail:
		return "settled"
	case r.Properties[propertyState] == string(cases.AwaitingVerdict):
		return "awaitingVerdict"
	}
	return "open"
}

// needingAction returns the groups of what needs action in the playbook, Immediate first. It reads every result of
// Immediate and the first maxOutOfCycle of OutOfCycle.
func (s *Server) needingAction(ctx context.Context, p *configv1alpha1.Playbook, fleet fleetOf) (
	playbookFound[actionGroup], error) {
	found := foundIn[actionGroup](p, fleet)
	ranked, err := s.ranksOf(ctx, p.Name)
	if err != nil {
		return playbookFound[actionGroup]{}, err
	}
	triage := ranked.triageRule()
	// A result without the field in its finding groups under the empty value.
	type groupKey struct{ urgency, about string }
	known := map[groupKey]*needing{}
	for _, urgency := range []configv1alpha1.RuleUrgency{configv1alpha1.RuleUrgencyImmediate,
		configv1alpha1.RuleUrgencyOutOfCycle} {
		most := 0
		if urgency == configv1alpha1.RuleUrgencyOutOfCycle {
			most = maxOutOfCycle
		}
		cut, err := fleetclient.ListResultsUpTo(ctx, s.o.Hub, func(page []fleetv1alpha1.Result) {
			for _, r := range page {
				k := groupKey{string(urgency), r.Finding[found.Field]}
				if found.Field == "" {
					k.about = r.Subject.LabelValue()
				}
				if known[k] == nil {
					known[k] = &needing{subject: r.Subject, resources: sets.New[string](), caseKeys: sets.New[string](),
						byState: map[string]int{}, texts: texts{}}
				}
				n := known[k]
				n.texts.add(r)
				n.byState[stands(r, triage)]++
				n.assumed = n.assumed || r.Properties[fleetv1alpha1.PropertyUrgencyMissingEvidence] != ""
				n.resources.Insert(r.Resource.LabelValue())
				n.caseKeys.Insert(caseNameOf(p.Name, r))
			}
		}, most, client.MatchingLabels{fleetv1alpha1.LabelPlaybook: p.Name,
			fleetv1alpha1.LabelNeedsAction: string(urgency)})
		if err != nil {
			return playbookFound[actionGroup]{}, s.unavailable(ctx, "read what needs action in the playbook "+p.Name, err)
		}
		found.Cut = found.Cut || cut
	}
	for k, n := range known {
		d := n.texts.groupDetails("")
		g := actionGroup{Urgency: k.urgency, Rules: d.rules, Assumed: n.assumed, Resources: n.resources.Len(),
			Cases: n.caseKeys.Len(), ResultsByState: n.byState, details: d, about: k.about}
		if found.Field == "" {
			g.Subject = &n.subject
		} else {
			g.Value = ptr.To(quote(k.about))
		}
		found.Groups = append(found.Groups, g)
	}
	slices.SortFunc(found.Groups, func(a, b actionGroup) int {
		// Immediate sorts before OutOfCycle by name, and the larger group before the smaller.
		return cmp.Or(cmp.Compare(a.Urgency, b.Urgency), cmp.Compare(b.Resources, a.Resources), cmp.Compare(a.about, b.about))
	})
	return found, s.tellOf(ctx, p, fleet, &found.CannotTell)
}

// lookUp returns what the playbook holds of the value: the results labelled with it in a field of the playbook's
// findings key, each once, grouped into cases, and the cases in groups by where they stand.
func (s *Server) lookUp(ctx context.Context, p *configv1alpha1.Playbook, value string,
	names map[string]*quoted, fleet fleetOf) (playbookFound[caseGroup], error) {
	found := foundIn[caseGroup](p, fleet)
	groups, sides, in, unsearchable, err := s.casesOf(ctx, p, value)
	if err != nil {
		return playbookFound[caseGroup]{}, err
	}
	if found.CannotTell.Unsearchable = unsearchable; len(in) > 0 {
		found.Field = in[0]
	}
	if err := s.tellOf(ctx, p, fleet, &found.CannotTell); err != nil {
		return playbookFound[caseGroup]{}, err
	}
	all := groups.Cases()
	byName, err := s.assessmentsOf(ctx, all)
	if err != nil {
		return playbookFound[caseGroup]{}, err
	}
	byExplanation := map[explained][]cases.Case{}
	for _, c := range all {
		e := explain(c, byName[c.Name()], sides[c.Name()])
		byExplanation[e] = append(byExplanation[e], c)
	}
	// In an order of their own first, so that groups that rank alike keep it.
	for _, e := range slices.SortedFunc(maps.Keys(byExplanation), func(a, b explained) int {
		return cmp.Or(cmp.Compare(a.State, b.State), cmp.Compare(a.Proposal, b.Proposal),
			cmp.Compare(a.Outcome, b.Outcome), cmp.Compare(a.Verdict, b.Verdict), cmp.Compare(a.Rule, b.Rule),
			cmp.Compare(a.message, b.message))
	}) {
		group := s.groupOf(ctx, groups, e, byExplanation[e], sides, names)
		group.Cursor = cursor{Version: cursorVersion, Value: value, Playbook: p.Name, Group: e.standing}.String()
		found.Groups = append(found.Groups, group)
	}
	urgent := func(g caseGroup) int {
		switch {
		case g.NeedsAction[string(configv1alpha1.RuleUrgencyImmediate)] > 0:
			return 0
		case len(g.NeedsAction) > 0:
			return 1
		}
		return 2
	}
	total := func(g caseGroup) int {
		n := 0
		for _, v := range g.Results {
			n += v
		}
		return n
	}
	slices.SortStableFunc(found.Groups, func(a, b caseGroup) int {
		return cmp.Or(cmp.Compare(urgent(a), urgent(b)), cmp.Compare(total(b), total(a)),
			cmp.Compare(slices.Index(states, a.State), slices.Index(states, b.State)))
	})
	return found, nil
}

// casesOf groups into cases the playbook's results whose finding holds the value in a field of the findings key, each
// result once, with the side data of each case by its name. It returns the fields that the value was found in, in the
// key's order, and those whose labels can't be searched.
func (s *Server) casesOf(ctx context.Context, p *configv1alpha1.Playbook, value string) (groups *cases.Groups,
	sides map[string]*aside, in, unsearchable []string, err error) {
	groups, sides = cases.NewGroups(p.Name), map[string]*aside{}
	seen := sets.New[string]()
	for _, f := range p.Spec.Findings.Key {
		label := fleetv1alpha1.FindingLabelPrefix + f
		if len(validation.IsQualifiedName(label)) > 0 {
			unsearchable = append(unsearchable, f)
			continue
		}
		if err := fleetclient.ListResults(ctx, s.o.Hub, func(page []fleetv1alpha1.Result) {
			// A label holds a digest of a value that is no label value, which another value could share.
			page = slices.DeleteFunc(page, func(r fleetv1alpha1.Result) bool {
				return r.Finding[f] != value || seen.Has(r.Name)
			})
			for _, r := range page {
				seen.Insert(r.Name)
				name := caseNameOf(p.Name, r)
				if sides[name] == nil {
					sides[name] = newAside()
				}
				sides[name].add(r)
			}
			if len(page) > 0 && !slices.Contains(in, f) {
				in = append(in, f)
			}
			groups.Add(page)
		}, client.MatchingLabels{fleetv1alpha1.LabelPlaybook: p.Name,
			label: fleetv1alpha1.LabelValue(value)}); err != nil {
			return nil, nil, nil, nil, s.unavailable(ctx, "read the results of the playbook "+p.Name, err)
		}
	}
	return groups, sides, in, unsearchable, nil
}

// assessmentsOf returns the Assessments of the cases by name, read without a cache by the label of their case, a chunk
// of cases at a time.
func (s *Server) assessmentsOf(ctx context.Context, all []cases.Case) (map[string]*triagev1alpha1.Assessment, error) {
	out := make(map[string]*triagev1alpha1.Assessment, len(all))
	for chunk := range slices.Chunk(all, assessmentChunk) {
		digests := make([]string, len(chunk))
		for i, c := range chunk {
			digests[i] = triagev1alpha1.CaseDigest(c.Playbook, c.Subject, c.FindingKey)
		}
		in, err := labels.NewRequirement(triagev1alpha1.LabelCase, selection.In, digests)
		if err != nil {
			return nil, s.unavailable(ctx, "select the Assessments of the cases", err)
		}
		var list triagev1alpha1.AssessmentList
		if err := s.o.Reader.List(ctx, &list,
			client.MatchingLabelsSelector{Selector: labels.NewSelector().Add(*in)}); err != nil {
			return nil, s.unavailable(ctx, "list the Assessments of the cases", err)
		}
		for i := range list.Items {
			out[list.Items[i].Name] = &list.Items[i]
		}
	}
	return out, nil
}

// explain returns the state of the case, whose Assessment is a, and what explains it: the proposal that waits, the
// fail or the Verdict that decides, or the rule of the most cautious result that settles it.
func explain(c cases.Case, a *triagev1alpha1.Assessment, side *aside) explained {
	e := explained{standing: standing{State: cases.StateOf(c, a)}}
	switch e.State {
	case cases.Decided:
		if reasonOf(a.Status.Conditions, triagev1alpha1.ConditionInForce) == triagev1alpha1.ReasonProposedFail {
			e.Proposal = string(triagev1alpha1.OutcomeFail)
		} else if v := a.Status.Verdict; v != nil {
			e.Outcome, e.Verdict, e.message = string(v.Outcome), v.Name, v.Message
		}
	case cases.AwaitingVerdict:
		if a.Status.Proposal != nil {
			e.Proposal = string(a.Status.Proposal.Outcome)
		}
	case cases.Settled:
		if side != nil {
			e.Rule = side.rule
		}
	}
	return e
}

// groupOf returns the group of the cases, which share e.
func (s *Server) groupOf(ctx context.Context, g *cases.Groups, e explained, cs []cases.Case, sides map[string]*aside,
	names map[string]*quoted) caseGroup {
	group := caseGroup{standing: e.standing, Cases: len(cs), Results: map[string]int{}, Examples: []example{}}
	if e.message != "" {
		group.Message = ptr.To(quote(e.message))
	}
	_, _, group.Resources = g.Reach(cs)
	needs, all := map[string]sets.Set[string]{}, texts{}
	subjects, named := []fleetv1alpha1.ObjectRef{}, map[string][]string{} // a few workloads by the label of their subject
	for _, c := range cs {
		ref := cases.Ref(c.Subject)
		subject := ref.LabelValue()
		if _, known := named[subject]; !known {
			subjects, named[subject] = append(subjects, ref), nil
		}
		for outcome, n := range map[fleetv1alpha1.Outcome]int{fleetv1alpha1.OutcomePass: c.Results.Pass,
			fleetv1alpha1.OutcomeFail: c.Results.Fail, fleetv1alpha1.OutcomeWarn: c.Results.Warn,
			fleetv1alpha1.OutcomeSkip: c.Results.Skip, fleetv1alpha1.OutcomeError: c.Results.Error} {
			if n > 0 {
				group.Results[string(outcome)] += n
			}
		}
		side := sides[c.Name()]
		all.join(side.texts)
		for urgency, resources := range side.needs {
			if needs[urgency] == nil {
				needs[urgency] = sets.New[string]()
			}
			needs[urgency] = needs[urgency].Union(resources)
		}
		for _, r := range side.resources {
			named[subject] = append(named[subject], resourceName(r))
		}
	}
	// One workload of each subject in turn, then a second of each. Two cases of a subject can name one workload.
	shownSubjects, shownResources := sets.New[string](), sets.New[string]()
	for turn := range maxExamples {
		for _, ref := range subjects {
			subject := ref.LabelValue()
			if turn == 0 {
				slices.Sort(named[subject])
				named[subject] = slices.Compact(named[subject])
			}
			if turn >= len(named[subject]) || len(group.Examples) == maxExamples {
				continue
			}
			resource := named[subject][turn]
			shownSubjects.Insert(subject)
			shownResources.Insert(resource)
			group.Examples = append(group.Examples, example{Resource: resource, Subject: ref,
				Name: s.subjectName(ctx, ref, names)})
		}
	}
	group.Subjects, group.details = len(subjects), all.groupDetails(e.Rule)
	group.SubjectsLeft = group.Subjects - shownSubjects.Len()
	group.ResourcesLeft = group.Resources - shownResources.Len()
	if len(needs) > 0 {
		group.NeedsAction = make(map[string]int, len(needs))
		for urgency, resources := range needs {
			group.NeedsAction[urgency] = resources.Len()
		}
	}
	return group
}

// subjectName returns what people call the subject, quoted, as the records of the types that name its kind say it: the
// first, by bytes, of the text that their marked field holds, as the fleet view's rows name it. It is nil where no
// record names it, and where the records can't be read: the subject's digest still names it.
func (s *Server) subjectName(ctx context.Context, ref fleetv1alpha1.ObjectRef, names map[string]*quoted) *quoted {
	key := ref.LabelValue()
	if name, ok := names[key]; ok {
		return name
	}
	names[key] = nil
	namers, err := s.o.Evidence.Namers(schema.GroupKind{Group: ptr.Deref(ref.Group, ""), Kind: ref.Kind})
	if err != nil {
		return nil
	}
	var best string
	for _, evidenceType := range slices.Sorted(maps.Keys(namers)) {
		served, ok, err := s.o.Evidence.Type(evidenceType)
		if err != nil || !ok {
			continue
		}
		records, err := s.o.Evidence.Records(ctx, evidenceType, ref)
		if err != nil {
			continue
		}
		for _, r := range records {
			for _, v := range valuesAt(evidence.Withhold(r.Data, served.Withheld), namers[evidenceType]) {
				if v != "" && utf8.RuneCountInString(v) <= maxSubjectName && (best == "" || v < best) {
					best = v
				}
			}
		}
	}
	if best != "" {
		q := quote(best)
		names[key] = &q
	}
	return names[key]
}

// valuesAt returns the text at the path in data: one value, or each of a list of them.
func valuesAt(data json.RawMessage, path []string) []string {
	v := decoded(data)
	for _, seg := range path {
		m, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = m[seg]
	}
	switch v := v.(type) {
	case string:
		return []string{v}
	case []any:
		var out []string
		for _, item := range v {
			if text, ok := item.(string); ok {
				out = append(out, text)
			}
		}
		return out
	}
	return nil
}

// waitingForPeople counts the waiting cases whose playbook leaves them to people's agents.
//
// shortcut: it lists every Assessment at each call; keep the count in memory when their number shows in the time of
// a call.
func (s *Server) waitingForPeople(ctx context.Context) (int, error) {
	var profiles configv1alpha1.AgentProfileList
	if err := s.o.Client.List(ctx, &profiles); err != nil {
		return 0, s.unavailable(ctx, "list the AgentProfiles", err)
	}
	people := map[string]bool{}
	for _, p := range profiles.Items {
		people[p.Name] = p.Spec.Runner.Type == configv1alpha1.RunnerInteractive
	}
	var playbooks configv1alpha1.PlaybookList
	if err := s.o.Client.List(ctx, &playbooks); err != nil {
		return 0, s.unavailable(ctx, "list the Playbooks", err)
	}
	toPeople := map[string]bool{}
	for _, pb := range playbooks.Items {
		toPeople[pb.Name] = pb.Spec.Triage != nil && people[pb.Spec.Triage.AgentProfileRef.Name]
	}
	if !slices.Contains(slices.Collect(maps.Values(toPeople)), true) {
		return 0, nil
	}
	var list triagev1alpha1.AssessmentList
	if err := s.o.Reader.List(ctx, &list); err != nil {
		return 0, s.unavailable(ctx, "list the Assessments", err)
	}
	n := 0
	for i := range list.Items {
		if waiting(&list.Items[i]) && toPeople[list.Items[i].Spec.PlaybookRef.Name] {
			n++
		}
	}
	return n, nil
}
