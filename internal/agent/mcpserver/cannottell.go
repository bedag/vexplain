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
	"regexp"
	"slices"
	"strings"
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
	// maxUnjudged is the most kinds of message that cannotTell shows of the subjects that a playbook couldn't judge.
	maxUnjudged = 20
	// maxAway is the most collectors and clusters that cannotTell names as away.
	maxAway = 50
	// maxMessageRunes is the longest message of a result that cannotTell shows.
	maxMessageRunes = 200
	// collectorsUnknown is what cannotTell says when the catalog can't say which collectors are away.
	collectorsUnknown = "can't tell which collectors are away"
	// notChecked is what cannotTell says of a playbook that the operator hasn't judged yet.
	notChecked = "not yet checked"
)

// digits are the runs of digits that a message holds, which differ between results of one cause.
var digits = regexp.MustCompile(`[0-9]+`)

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
	// Subjects are the subjects that the playbook couldn't judge, or only in part, by what the results say.
	Subjects []unjudged `json:"subjects,omitempty"`
	// SubjectsLeft counts the kinds of message that Subjects leaves out.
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

// unjudged is the subjects that a message of a result says could not be judged.
type unjudged struct {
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
		if err := s.unjudgedBy(ctx, p.Name, tell); err != nil {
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

// unjudgedBy adds to tell the subjects of the playbook's results without a finding that no rule passed, counted by
// their message with its digits masked, so that "3 of 12 images" and "4 of 12 images" are one cause.
func (s *Server) unjudgedBy(ctx context.Context, playbookName string, tell *cannotTell) error {
	type group struct {
		first    string
		subjects sets.Set[string]
	}
	groups := map[string]*group{}
	if err := fleetclient.ListResults(ctx, s.o.Hub, func(page []fleetv1alpha1.Result) {
		for _, r := range page {
			if r.Outcome == fleetv1alpha1.OutcomePass {
				continue
			}
			message := ptr.Deref(r.Message, "")
			key := digits.ReplaceAllString(message, "#")
			g := groups[key]
			if g == nil {
				g = &group{first: message, subjects: sets.New[string]()}
				groups[key] = g
			}
			g.first = min(g.first, message)
			g.subjects.Insert(r.Subject.LabelValue())
		}
	}, client.MatchingLabels{fleetv1alpha1.LabelPlaybook: playbookName,
		fleetv1alpha1.LabelFinding: fleetv1alpha1.FindingNone}); err != nil {
		return s.unavailable(ctx, "read the results of the playbook "+playbookName+" without a finding", err)
	}
	for _, g := range groups {
		tell.Subjects = append(tell.Subjects, unjudged{Message: quote(shortened(g.first)), Subjects: g.subjects.Len()})
	}
	slices.SortFunc(tell.Subjects, func(a, b unjudged) int {
		return cmp.Or(cmp.Compare(b.Subjects, a.Subjects),
			strings.Compare(a.Message.Quoted.(string), b.Message.Quoted.(string)))
	})
	return nil
}

// shortened returns text cut to maxMessageRunes, with an ellipsis where it was cut.
func shortened(text string) string {
	if utf8.RuneCountInString(text) <= maxMessageRunes {
		return text
	}
	return string([]rune(text)[:maxMessageRunes]) + "…"
}
