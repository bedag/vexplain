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
	"encoding/base64"
	"encoding/json"
	"slices"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	k8sjson "k8s.io/apimachinery/pkg/util/json"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/cases"
	"github.com/bedag/vexplain/internal/agent/gateway"
	"github.com/bedag/vexplain/internal/agent/identity"
	"github.com/bedag/vexplain/internal/fleetclient"
	"github.com/bedag/vexplain/internal/playbook"
)

// pageNote is what every page of a group says of itself.
const pageNote = "The cases of one group, under their subjects, in an order of their own. A case that has changed since " +
	"has left the group, and one that came in before this page shows only in a new lookup. A finding is its entry in the " +
	"fleet view, without details, or its key alone where the fleet view has none. A case marked tooLarge has an entry " +
	"that no page holds: its finding is its key alone, with long values cut where the key is too long as well. A case " +
	"marked stale has an entry from a record that is stale: the entry, and a coverage taken from it, is the last known " +
	"and not the current one."

const (
	// maxWorkloads is the most workloads that a page names for a subject.
	maxWorkloads = 20
	// cursorVersion is the version of the cursors that this vexplain-mcp gives and takes.
	cursorVersion = 1
	// maxCutValue is the most bytes of a value of a key that passes an answer by itself: eight of them always fit.
	maxCutValue  = 128
	evidenceRows = "evidencerows"
)

// cursor is where a page of a group starts: the value and the playbook of the lookup, what tells the group apart, and
// the last case that the page before it shows, if there is one. It gives no right: a page asks for the caller's as a
// lookup does.
type cursor struct {
	Version  int                      `json:"v"`
	Value    string                   `json:"value"`
	Playbook string                   `json:"playbook"`
	Group    standing                 `json:"group"`
	Subject  *fleetv1alpha1.ObjectRef `json:"subject,omitempty"`
	Case     string                   `json:"case,omitempty"`
}

// String returns the cursor as a client gets it, to hand back unread.
func (c cursor) String() string {
	raw, _ := json.Marshal(c)
	return base64.RawURLEncoding.EncodeToString(raw)
}

// after returns the cursor of the page after the case of that name on the subject.
func (c cursor) after(subject fleetv1alpha1.ObjectRef, name string) cursor {
	c.Subject, c.Case = &subject, name
	return c
}

// readCursor returns the cursor that a client handed back.
func readCursor(text string) (cursor, error) {
	var c cursor
	raw, err := base64.RawURLEncoding.DecodeString(text)
	if err != nil || json.Unmarshal(raw, &c) != nil || c.Version != cursorVersion {
		return cursor{}, gateway.Refuse("the cursor is none that this version of vexplain-mcp gave: start the lookup again")
	}
	return c, nil
}

// casesPage is a page of a group's cases, and the cursor of the next while more are left. Value, Playbook and Group
// are the cursor's words, which anybody can have written: a page says them only where a case of the group bears them out,
// and Value, which a collector can have written into a key, quoted even then.
type casesPage struct {
	Value      *quoted       `json:"value,omitempty"`
	Playbook   string        `json:"playbook,omitempty"`
	Group      standing      `json:"group,omitzero"`
	Subjects   []pageSubject `json:"subjects"`
	NextCursor string        `json:"nextCursor,omitempty"`
	Note       string        `json:"note"`
}

// pageSubject is a subject of a page: what people call it, how much of it the record of its finding covers, the
// workloads of its cases in the group, and those of its cases that the page shows.
type pageSubject struct {
	Subject         fleetv1alpha1.ObjectRef `json:"subject"`
	Name            *quoted                 `json:"name,omitempty"`
	CoveragePercent *int32                  `json:"coveragePercent,omitempty"`
	Resources       []string                `json:"resources"`
	ResourcesLeft   int                     `json:"resourcesLeft,omitempty"`
	Cases           []pageCase              `json:"cases"`
}

// pageCase is one case of a page: its Assessment, if it has one, and its finding, which is its key alone where TooLarge
// says that its entry passes an answer. Stale says that the row of its finding is a stale record's.
type pageCase struct {
	Assessment string `json:"assessment,omitempty"`
	Finding    quoted `json:"finding"`
	TooLarge   bool   `json:"tooLarge,omitempty"`
	Stale      bool   `json:"stale,omitempty"`
}

// page returns the cases of the cursor's group that come after it, as many as fit an answer. It keeps nothing between
// pages: each reads the value's results, Assessments and rows again, so any replica answers any page.
func (s *Server) page(ctx context.Context, text string) (any, error) {
	at, err := readCursor(text)
	if err != nil {
		return nil, err
	}
	var p configv1alpha1.Playbook
	switch err := s.o.Client.Get(ctx, client.ObjectKey{Name: at.Playbook}, &p); {
	case apierrors.IsNotFound(err), err == nil && p.Spec.Findings == nil:
		return nil, gateway.Refuse("the cursor's Playbook isn't there with a findings line: start the lookup again")
	case err != nil:
		return nil, s.unavailable(ctx, "read the cursor's Playbook", err)
	}
	// What the hub asks of every reader of rows, asked for the caller, since vexplain-mcp reads them with its own account.
	who, _ := ctx.Value(callerKey{}).(identity.Caller)
	for _, need := range []struct {
		verb, name string
	}{{verbList, ""}, {verbGet, p.Spec.Findings.Type}} {
		if err := s.mayRead(ctx, who, []right{{need.verb, fleetGroup, evidenceRows}}, need.name); err != nil {
			return nil, err
		}
	}
	groups, sides, found, _, err := s.casesOf(ctx, &p, at.Value)
	if err != nil {
		return nil, err
	}
	all := groups.Cases()
	assessments, err := s.assessmentsOf(ctx, all)
	if err != nil {
		return nil, err
	}
	all = slices.DeleteFunc(all, func(c cases.Case) bool {
		return explain(c, assessments[c.Name()], sides[c.Name()]).standing != at.Group
	})
	if len(all) == 0 {
		return casesPage{Subjects: []pageSubject{}, Note: pageNote}, nil
	}
	// Cases gives them by name, which a stable sort keeps within a subject.
	slices.SortStableFunc(all, func(a, b cases.Case) int { return compareSubjects(cases.Ref(a.Subject), cases.Ref(b.Subject)) })
	ofSubject := map[string][]cases.Case{}
	for _, c := range all {
		subject := cases.Ref(c.Subject)
		ofSubject[subject.LabelValue()] = append(ofSubject[subject.LabelValue()], c)
	}
	rows, err := s.rowsOf(ctx, &p, at.Value, found)
	if err != nil {
		return nil, err
	}

	page := casesPage{Value: ptr.To(quote(at.Value)), Playbook: at.Playbook, Group: at.Group, Subjects: []pageSubject{}, Note: pageNote}
	used := sizeOf(page) + answerAround
	last := ""
	for _, c := range all {
		subject, name := cases.Ref(c.Subject), c.Name()
		if at.Subject != nil && cmp.Or(compareSubjects(subject, *at.Subject), cmp.Compare(name, at.Case)) <= 0 {
			continue
		}
		shown := pageCase{Finding: quote(c.FindingKey)}
		row, hasRow := rows[name]
		if hasRow {
			shown.Finding, shown.Stale = quote(row.entry), isStale(row.EvidenceRow)
		}
		if a := assessments[name]; a != nil {
			shown.Assessment = a.Name
		}
		size, head := sizeOf(shown), (*pageSubject)(nil)
		if n := len(page.Subjects); n == 0 || page.Subjects[n-1].Subject.LabelValue() != subject.LabelValue() {
			head = headOf(subject, row.EvidenceRow, groups, ofSubject[subject.LabelValue()], sides)
			size += sizeOf(head)
		}
		next := at.after(subject, name).String()
		if used+size+len(next) > maxAnswerChars {
			if last != "" {
				page.NextCursor = last
				return page, nil
			}
			shown.TooLarge, shown.Finding = true, quote(c.FindingKey) // its entry alone passes an answer
			if used+sizeOf(shown)+sizeOf(head)+len(next) > maxAnswerChars {
				shown.Finding = quote(cutValues(c.FindingKey))
			}
			size = sizeOf(shown) + sizeOf(head)
		}
		if head != nil {
			page.Subjects = append(page.Subjects, *head)
		}
		of := &page.Subjects[len(page.Subjects)-1]
		of.Cases = append(of.Cases, shown)
		used, last = used+size, next
	}
	return page, nil
}

// cutValues returns the key with each value cut to maxCutValue bytes, and a value that was cut ending in "…", since a
// lookup takes whole values.
func cutValues(key map[string]string) map[string]string {
	out := make(map[string]string, len(key))
	for field, value := range key {
		const more = "…"
		short, cutShort := cut([]byte(value), maxCutValue)
		if cutShort {
			short, _ = cut([]byte(value), maxCutValue-len(more))
			short += more
		}
		out[field] = short
	}
	return out
}

// sizeOf returns how long v is as JSON, with the comma after it.
func sizeOf(v any) int {
	raw, _ := json.Marshal(v)
	return len(raw) + 1
}

// headOf returns a subject of a page without its cases yet. Of are all its cases in the group, whichever page shows
// them, and row is the row of its first case on the page.
func headOf(subject fleetv1alpha1.ObjectRef, row fleetv1alpha1.EvidenceRow, groups *cases.Groups, of []cases.Case,
	sides map[string]*aside) *pageSubject {
	head := &pageSubject{Subject: subject, CoveragePercent: row.CoveragePercent, Resources: []string{}, Cases: []pageCase{}}
	if row.SubjectName != nil {
		head.Name = ptr.To(quote(*row.SubjectName))
	}
	for _, c := range of {
		for _, r := range sides[c.Name()].resources {
			head.Resources = append(head.Resources, resourceName(r))
		}
	}
	slices.Sort(head.Resources)
	head.Resources = slices.Compact(head.Resources)
	head.Resources = head.Resources[:min(len(head.Resources), maxWorkloads)]
	_, _, reached := groups.Reach(of)
	head.ResourcesLeft = reached - len(head.Resources)
	return head
}

// compareSubjects orders subjects by cluster, group, kind, namespace and name.
func compareSubjects(a, b fleetv1alpha1.ObjectRef) int {
	return cmp.Or(cmp.Compare(ptr.Deref(a.Cluster, ""), ptr.Deref(b.Cluster, "")),
		cmp.Compare(ptr.Deref(a.Group, ""), ptr.Deref(b.Group, "")), cmp.Compare(a.Kind, b.Kind),
		cmp.Compare(ptr.Deref(a.Namespace, ""), ptr.Deref(b.Namespace, "")), cmp.Compare(a.Name, b.Name))
}

// findingRow is a row of the fleet view that holds a finding, with the finding's own fields.
type findingRow struct {
	fleetv1alpha1.EvidenceRow
	entry any
}

// The hub asks a reader of rows for list on them and for get on the row of the type. vexplain-mcp doesn't get
// evidencerows/withheld, so the hub leaves out of its rows what a type withholds from models.
// +kubebuilder:rbac:groups=fleet.vexplain.bedag.ch,resources=evidencerows,verbs=get;list

// rowsOf returns the rows of the playbook's findings that hold the value in one of the fields of the key, by the name of
// their case. Where several records hold one finding, it is the row of the freshest.
func (s *Server) rowsOf(ctx context.Context, p *configv1alpha1.Playbook, value string, in []string) (
	map[string]findingRow, error) {
	rows, f := map[string]findingRow{}, p.Spec.Findings
	// shortcut: all rows of the value are held at once, about 3.5 KiB each; fold them page by page, keeping the group's
	// cases alone, once a value has tens of thousands of rows.
	for _, field := range in {
		var list fleetv1alpha1.EvidenceRowList
		selector := fields.AndSelectors(fields.OneTermEqualSelector("type", f.Type),
			fields.OneTermEqualSelector("each", f.Each), fields.OneTermEqualSelector("data."+f.Each+"."+field, value))
		switch err := fleetclient.List(ctx, s.o.Hub, &list, client.MatchingFieldsSelector{Selector: selector}); {
		case apierrors.IsBadRequest(err): // a type whose schema doesn't name the list or the field, or that has none
			logf.FromContext(ctx).Info("The hub has no rows for the findings of a playbook", "playbook", p.Name,
				"why", err.Error())
			continue
		case err != nil:
			return nil, s.unavailable(ctx, "read the rows of the findings of the playbook "+p.Name, err)
		}
		for _, row := range list.Items {
			var data map[string]any
			if row.Subject == nil || row.Data == nil || k8sjson.Unmarshal(row.Data.Raw, &data) != nil {
				continue
			}
			key, lacking := playbook.KeyOf(data[f.Each], f.Key)
			if lacking != "" {
				continue
			}
			name := caseNameOf(p.Name, fleetv1alpha1.Result{Subject: *row.Subject, Finding: key})
			if known, ok := rows[name]; !ok || fresher(row, known.EvidenceRow) {
				rows[name] = findingRow{row, data[f.Each]}
			}
		}
	}
	return rows, nil
}

// isStale says whether r is a row of a record that is stale.
func isStale(r fleetv1alpha1.EvidenceRow) bool {
	return ptr.Deref(r.State, "") == fleetv1alpha1.EvidenceStale
}

// fresher says whether a's record goes before b's: one that isn't stale before one that is, and then the newer.
func fresher(a, b fleetv1alpha1.EvidenceRow) bool {
	if isStale(a) != isStale(b) {
		return isStale(b)
	}
	return ptr.Deref(b.Time, metav1.Time{}).Time.Before(ptr.Deref(a.Time, metav1.Time{}).Time)
}
