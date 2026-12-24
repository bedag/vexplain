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
	"maps"
	"slices"
	"strconv"
	"time"
	"unicode/utf8"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/catalog"
	"github.com/bedag/vexplain/internal/fleetclient"
	"github.com/bedag/vexplain/internal/playbook"
)

const (
	// maxUnjudged is the most reasons that cannotTell shows of the subjects that a playbook couldn't judge.
	maxUnjudged = 20
	// maxAway is the most collectors and clusters that cannotTell names as away.
	maxAway = 50
	// maxMessageRunes is the longest text that cannotTell shows of a playbook's match and of its readiness.
	maxMessageRunes = 200
	// collectorsUnknown is what cannotTell says when the catalog can't say which collectors are away.
	collectorsUnknown = "can't tell which collectors are away"
	// notChecked is what cannotTell says of a playbook that the operator hasn't judged yet.
	notChecked = "not yet checked"
)

// means says what each reason of a subject's own result leaves open, for a reader who doesn't know the engine.
var means = map[string]string{
	fleetv1alpha1.ReasonCoverageBelowMinimum: "The findings of these subjects are judged; what can't be said is that a " +
		"subject holds no others.",
	fleetv1alpha1.ReasonCoverageUnknown: "The findings of these subjects are judged; their source doesn't say how much of " +
		"a subject it covers, so what can't be said is that a subject holds no others.",
	fleetv1alpha1.ReasonSourceStale: "The findings of these subjects are judged; one of their sources has stopped " +
		"reporting, so what it alone would find is as old as its last record.",
	fleetv1alpha1.ReasonLabelsUnknown: "These subjects passed, and the pass doesn't count for now: only stale records say " +
		"where they run. The next fresh record settles it.",
	fleetv1alpha1.ReasonFindingsStale: "Every record of these subjects' findings is stale: the findings are the last known, " +
		"and newer ones are missing.",
	fleetv1alpha1.ReasonFindingsMissing: "No findings source has reported on these subjects: nothing is known of them, " +
		"good or bad.",
	fleetv1alpha1.ReasonFindingsMalformed: "A record of these subjects' findings doesn't have the form that the playbook " +
		"reads, so findings can be missing.",
	fleetv1alpha1.ReasonPlaybookNotReady: "The playbook can't run, so none of these subjects is judged; notReady says why.",
}

// propertyCoverage is the property by which a subject's own result says how much of the subject its findings source
// covers.
const propertyCoverage = "coveragePercent"

// Collectors says which collectors are away, as the hub's catalog does.
type Collectors interface {
	// Absences returns the collectors that declare one of the types and whose heartbeat is stale. Its error says that
	// the catalog can't tell yet.
	Absences(types []string) ([]catalog.Absence, error)
	// TypesAbout returns the types that some collector declares about the kind.
	TypesAbout(kind schema.GroupKind) []string
	// Clusters returns the clusters that some collector's heartbeat comes from. Its error says that the catalog can't
	// tell yet.
	Clusters() ([]string, error)
}

// cannotTell is what a playbook's answer can't speak for. It never gives way to the groups, and its lists are
// bounded, each with a ...Left count of what it leaves out.
type cannotTell struct {
	// Unsearchable are the fields of the findings key whose name makes no label, so that no value of theirs is found.
	Unsearchable []string `json:"unsearchable,omitempty"`
	// Subjects are the subjects that the playbook couldn't judge, or only in part, by the reason that their results give.
	Subjects []unjudged `json:"subjects,omitempty"`
	// SubjectsLeft counts the reasons that Subjects leaves out.
	SubjectsLeft int `json:"subjectsLeft,omitempty"`
	// CollectorsAway are the collectors that the playbook depends on and that are away, and the clusters that no
	// collector has reported from. It is absent when none is, and CollectorsAwayError says why when it can't be told.
	CollectorsAway []away `json:"collectorsAway,omitempty"`
	// CollectorsAwayLeft counts the collectors and clusters that CollectorsAway leaves out, so that a cut list never
	// reads as all that is away.
	CollectorsAwayLeft  int    `json:"collectorsAwayLeft,omitempty"`
	CollectorsAwayError string `json:"collectorsAwayError,omitempty"`
	// LooksOnlyAt is where the playbook looks: the clusters and the namespaces that its match picks.
	LooksOnlyAt *looksOnlyAt `json:"looksOnlyAt,omitempty"`
	// NotReady is why the playbook isn't Ready, and has no findings until it is.
	NotReady string `json:"notReady,omitempty"`
}

// unjudged is the subjects that could not be judged, or only in part, for one reason: how many, what the reason leaves
// open, for a coverage below the minimum the range of theirs and the playbook's minimum, and the most common messages,
// whole. A result from before the engine gave reasons stands under its message alone.
type unjudged struct {
	Reason             string        `json:"reason,omitempty"`
	Means              string        `json:"means,omitempty"`
	Subjects           int           `json:"subjects"`
	CoveragePercent    *span         `json:"coveragePercent,omitempty"`
	MinCoveragePercent *int32        `json:"minCoveragePercent,omitempty"`
	Messages           []messageSaid `json:"messages"`
	MessagesLeft       int           `json:"messagesLeft,omitempty"`
}

// span is the lowest and the highest of some numbers.
type span struct {
	Min int `json:"min"`
	Max int `json:"max"`
}

// messageSaid is a message, and how many subjects' results say it.
type messageSaid struct {
	Message  quoted `json:"message"`
	Subjects int    `json:"subjects"`
}

// away is a collector that is away, with its cluster and since when, or a cluster that no collector has reported from.
type away struct {
	Collector string     `json:"collector,omitempty"`
	Cluster   string     `json:"cluster,omitempty"`
	Since     *time.Time `json:"since,omitempty"`
}

// looksOnlyAt are the selectors of a playbook's match, each as text.
type looksOnlyAt struct {
	Clusters   string `json:"clusters,omitempty"`
	Namespaces string `json:"namespaces,omitempty"`
}

// fleetOf is what cannotTell reads of the fleet besides the playbook: the Rules by name, and the clusters that the hub
// serves.
type fleetOf struct {
	rules  map[string]*configv1alpha1.Rule
	spokes []string
}

// readFleet lists the Rules and the Spokes.
func (s *Server) readFleet(ctx context.Context) (fleetOf, error) {
	var rules configv1alpha1.RuleList
	if err := s.o.Client.List(ctx, &rules); err != nil {
		return fleetOf{}, s.unavailable(ctx, "list the Rules", err)
	}
	var spokes configv1alpha1.SpokeList
	if err := s.o.Client.List(ctx, &spokes); err != nil {
		return fleetOf{}, s.unavailable(ctx, "list the Spokes", err)
	}
	f := fleetOf{rules: make(map[string]*configv1alpha1.Rule, len(rules.Items))}
	for i := range rules.Items {
		f.rules[rules.Items[i].Name] = &rules.Items[i]
	}
	for _, sp := range spokes.Items {
		f.spokes = append(f.spokes, sp.Name)
	}
	slices.Sort(f.spokes)
	return f, nil
}

// tellOf fills in what the playbook can't speak for, beyond its unsearchable fields.
func (s *Server) tellOf(ctx context.Context, p *configv1alpha1.Playbook, fleet fleetOf, tell *cannotTell) error {
	tell.LooksOnlyAt = looksAt(p.Spec.Match)
	if l := tell.LooksOnlyAt; l != nil {
		l.Clusters, l.Namespaces = shortened(l.Clusters), shortened(l.Namespaces)
	}
	if c := meta.FindStatusCondition(p.Status.Conditions, configv1alpha1.ConditionReady); c == nil {
		tell.NotReady = notChecked
	} else if c.Status != metav1.ConditionTrue {
		tell.NotReady = shortened(c.Message)
	}
	tell.CollectorsAway, tell.CollectorsAwayError = s.awayFor(p, fleet)
	// Without a findings line, every result is without a finding, and is what the playbook judges.
	if p.Spec.Findings != nil {
		if err := s.unjudgedBy(ctx, p, tell); err != nil {
			return err
		}
	}
	tell.shrink(maxUnjudged, maxAway)
	return nil
}

// shrink cuts the lists to at most subjects and collectors entries, and counts what it cuts.
func (t *cannotTell) shrink(subjects, collectors int) {
	if len(t.Subjects) > subjects {
		t.SubjectsLeft += len(t.Subjects) - subjects
		t.Subjects = t.Subjects[:subjects]
	}
	if len(t.CollectorsAway) > collectors {
		t.CollectorsAwayLeft += len(t.CollectorsAway) - collectors
		t.CollectorsAway = t.CollectorsAway[:collectors]
	}
}

// looksAt returns the selectors of the match as text, nil when it picks everything: an empty selector picks every
// cluster or namespace, as an absent one.
func looksAt(m *configv1alpha1.PlaybookMatch) *looksOnlyAt {
	if m == nil {
		return nil
	}
	text := func(sel *metav1.LabelSelector) string {
		if sel == nil || len(sel.MatchLabels)+len(sel.MatchExpressions) == 0 {
			return ""
		}
		return metav1.FormatLabelSelector(sel)
	}
	l := looksOnlyAt{Clusters: text(m.Clusters), Namespaces: text(m.Namespaces)}
	if l == (looksOnlyAt{}) {
		return nil
	}
	return &l
}

// awayFor returns the collectors that the playbook depends on and that are away, and the clusters of the Spokes that no
// collector has reported from. Without a catalog, or when it can't tell, it returns the reason and no list: an empty
// list would read as all present.
func (s *Server) awayFor(p *configv1alpha1.Playbook, fleet fleetOf) ([]away, string) {
	if s.o.Collectors == nil {
		return nil, collectorsUnknown
	}
	// Clusters first: it fails until the catalog is synced, so that TypesAbout below never answers from part of it.
	clusters, err := s.o.Collectors.Clusters()
	if err != nil {
		return nil, collectorsUnknown
	}
	types := playbook.TypesOf(p, fleet.rules)
	types = append(types, s.o.Collectors.TypesAbout(schema.GroupKind{Group: ptr.Deref(p.Spec.Subject.Group, ""),
		Kind: p.Spec.Subject.Kind})...)
	slices.Sort(types)
	absences, err := s.o.Collectors.Absences(slices.Compact(types))
	if err != nil {
		return nil, collectorsUnknown
	}
	var out []away
	for _, a := range absences {
		out = append(out, away{Collector: a.Collector, Cluster: a.Cluster, Since: ptr.To(a.Since.UTC())})
	}
	for _, spoke := range fleet.spokes {
		if !slices.Contains(clusters, spoke) {
			out = append(out, away{Cluster: spoke})
		}
	}
	return out, ""
}

// unjudgedBy adds to tell the subjects of the playbook's results without a finding that don't pass, by the reason that
// the engine gave, the reason of the most subjects first.
func (s *Server) unjudgedBy(ctx context.Context, p *configv1alpha1.Playbook, tell *cannotTell) error {
	type cause struct{ reason, message string } // the message where there is no reason
	type group struct {
		subjects sets.Set[string]
		messages map[string]sets.Set[string] // the subjects that each is said of
		coverage *span
	}
	groups := map[cause]*group{}
	if err := fleetclient.ListResults(ctx, s.o.Hub, func(page []fleetv1alpha1.Result) {
		for _, r := range page {
			if r.Outcome == fleetv1alpha1.OutcomePass {
				continue
			}
			message, subject := ptr.Deref(r.Message, ""), r.Subject.LabelValue()
			c := cause{reason: r.Properties[fleetv1alpha1.PropertyReason]}
			// Only the engine's own words go to a model unquoted: a rule's property of the same name counts as none.
			if means[c.reason] == "" {
				c = cause{message: message}
			}
			g := groups[c]
			if g == nil {
				g = &group{subjects: sets.New[string](), messages: map[string]sets.Set[string]{}}
				groups[c] = g
			}
			g.subjects.Insert(subject)
			if g.messages[message] == nil {
				g.messages[message] = sets.New[string]()
			}
			g.messages[message].Insert(subject)
			covers, err := strconv.Atoi(r.Properties[propertyCoverage])
			if c.reason != fleetv1alpha1.ReasonCoverageBelowMinimum || err != nil {
				continue
			}
			if g.coverage == nil {
				g.coverage = &span{covers, covers}
			}
			g.coverage.Min, g.coverage.Max = min(g.coverage.Min, covers), max(g.coverage.Max, covers)
		}
	}, client.MatchingLabels{fleetv1alpha1.LabelPlaybook: p.Name,
		fleetv1alpha1.LabelFinding: fleetv1alpha1.FindingNone}); err != nil {
		return s.unavailable(ctx, "read the results of the playbook "+p.Name+" without a finding", err)
	}
	for _, c := range slices.SortedFunc(maps.Keys(groups), func(a, b cause) int {
		return cmp.Or(cmp.Compare(groups[b].subjects.Len(), groups[a].subjects.Len()), cmp.Compare(a.reason, b.reason),
			cmp.Compare(a.message, b.message))
	}) {
		g := groups[c]
		u := unjudged{Reason: c.reason, Means: means[c.reason], Subjects: g.subjects.Len(), CoveragePercent: g.coverage}
		if c.reason == fleetv1alpha1.ReasonCoverageBelowMinimum {
			u.MinCoveragePercent = ptr.To(ptr.Deref(p.Spec.Findings.MinCoveragePercent, 100))
		}
		for _, message := range slices.SortedFunc(maps.Keys(g.messages), func(a, b string) int {
			return cmp.Or(cmp.Compare(g.messages[b].Len(), g.messages[a].Len()), cmp.Compare(a, b))
		}) {
			if len(u.Messages) == maxMessages {
				u.MessagesLeft = len(g.messages) - maxMessages
				break
			}
			u.Messages = append(u.Messages, messageSaid{quote(message), g.messages[message].Len()})
		}
		tell.Subjects = append(tell.Subjects, u)
	}
	return nil
}

// shortened returns text cut to maxMessageRunes, with an ellipsis where it was cut.
func shortened(text string) string {
	if utf8.RuneCountInString(text) <= maxMessageRunes {
		return text
	}
	return string([]rune(text)[:maxMessageRunes]) + "…"
}
