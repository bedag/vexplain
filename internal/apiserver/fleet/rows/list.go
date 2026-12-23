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

package rows

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/playbook"
)

const (
	// maxRows is the most rows of an answer without a limit, and of a page.
	maxRows = 10000
	// maxAnswerBytes is the most text that the rows of one answer hold. As many whole answers at once as the install
	// lets in, 16, have to fit in the hub's memory limit beside evidence and results, and 16 of these are 256 MiB.
	maxAnswerBytes = 16 << 20
	// maxResources is how many of a row's resources it shows.
	maxResources = 10
)

// bounds are the most rows and bytes of text that an answer holds.
type bounds struct{ rows, bytes int }

// position is where a page ended: a record by its name, or a missing subject by its key. With each, a page that ends
// inside a record also holds the record's version and the number of the entry to go on with; where the record has
// another version by then, it is read again from its first entry.
type position struct {
	Record  string `json:"r,omitempty"`
	Missing string `json:"m,omitempty"`
	Version uint64 `json:"v,omitempty"`
	Row     int    `json:"n,omitempty"`
}

// pastTheEnd is the number of an entry that no record has: a record that a page read to its end goes on from it.
const pastTheEnd = math.MaxInt32

// readPosition reads a continue token; "" is the start.
func readPosition(token string) (p position, err error) {
	if token == "" {
		return p, nil
	}
	b, err := base64.RawURLEncoding.DecodeString(token)
	if err == nil {
		err = json.Unmarshal(b, &p)
	}
	if err != nil {
		return p, apierrors.NewBadRequest("the continue token is not one of this list")
	}
	return p, nil
}

func (p position) String() string {
	b, _ := json.Marshal(p) // a struct of strings and a number cannot fail to marshal
	return base64.RawURLEncoding.EncodeToString(b)
}

// gapKey orders subjects by cluster, group, kind, namespace and name, as reach does.
func gapKey(r playbook.Ref) string {
	return strings.Join([]string{r.Cluster, r.Group, r.Kind, r.Namespace, r.Name}, "\x00")
}

// objectRef is r as the API names it: what is empty is left out.
func objectRef(r playbook.Ref) fleetv1alpha1.ObjectRef {
	o := fleetv1alpha1.ObjectRef{Kind: r.Kind, Name: r.Name}
	for p, v := range map[**string]string{&o.Cluster: r.Cluster, &o.Group: r.Group, &o.Namespace: r.Namespace} {
		if v != "" {
			*p = ptr.To(v)
		}
	}
	return o
}

// answer lists a type's records that c chooses, and then its missing subjects, in one snapshot: a page of at most limit
// rows after the continue token, whole where there is no limit. A list that doesn't fit b without a limit is an error.
func answer(ctx context.Context, tx *sql.Tx, c choice, d *declarations, now time.Time, limit int64, token string,
	b bounds) (*fleetv1alpha1.EvidenceRowList, error) {
	pos, err := readPosition(token)
	if err != nil {
		return nil, err
	}
	size := b.rows
	if limit > 0 {
		size = int(min(limit, int64(b.rows)))
	}
	c.page.after, c.page.none, c.page.afterGap = pos.Record, pos.Missing != "", pos.Missing
	if limit > 0 {
		// shortcut: without a limit every record that the choice reaches is held, some 250 bytes each, and the rows'
		// bounds decide; hold fewer if a type ever has millions of records.
		c.page.keep = size + 1
	}
	r, err := reached(ctx, tx, c, d, now)
	if err != nil {
		return nil, err
	}
	stmt, err := tx.PrepareContext(ctx, runsSQL)
	if err != nil {
		return nil, err
	}
	defer func() { _ = stmt.Close() }()
	tr, err := newTableReader(ctx, tx, c)
	if err != nil {
		return nil, err
	}
	if tr != nil {
		defer func() { _ = tr.query.Close() }()
	}
	var base *sql.Stmt
	if c.each != "" {
		if base, err = tx.PrepareContext(ctx, baseSQL); err != nil {
			return nil, err
		}
		defer func() { _ = base.Close() }()
	}
	p := &asking{ctx: ctx, c: c, tr: tr, base: base, pos: pos, size: size, bytes: b.bytes,
		list: &fleetv1alpha1.EvidenceRowList{Items: []fleetv1alpha1.EvidenceRow{}, Summary: &r.summary}}
	p.runs = func(record, subject int64) ([]fleetv1alpha1.ObjectRef, int32, error) {
		return runsOf(ctx, stmt, c, record, subject)
	}
	for _, s := range r.records {
		if err := p.record(s); err != nil {
			return nil, err
		}
		if p.more {
			break
		}
	}
	if !p.more && c.each == "" && (c.state == nil || c.state(fleetv1alpha1.EvidenceMissing)) {
		for _, g := range r.missing {
			if err := p.gap(g); err != nil {
				return nil, err
			}
			if p.more {
				break
			}
		}
	}
	if !p.more && r.capped && c.each != "" && len(r.records) > 0 {
		// The records that the page read had no entry for the rows that it lacks, and more records follow.
		k := r.records[len(r.records)-1]
		p.more, p.last = true, position{Record: k.name, Version: k.version, Row: pastTheEnd}
	}
	if p.more && limit <= 0 {
		return nil, apierrors.NewBadRequest(fmt.Sprintf("the answer is more than %d rows or %d bytes of text: choose "+
			"less, such as with resource.namespace, or ask for pages with limit", b.rows, b.bytes))
	}
	if p.more {
		p.list.Continue = p.last.String()
	}
	return p.list, nil
}

// asking is a page that answer fills: the rows of a list, a record or a missing subject after another.
type asking struct {
	ctx   context.Context
	c     choice
	tr    *tableReader // nil: the type has no table
	base  *sql.Stmt    // the resources that run a subject; only with each
	runs  runs
	pos   position // where the page after it began
	size  int      // the most rows
	bytes int      // the most bytes of text in the rows
	list  *fleetv1alpha1.EvidenceRowList
	used  int
	last  position // where the last row listed was
	more  bool     // more rows follow: the page is full
}

// full says whether the page is, as the row that would come next could not be listed.
func (p *asking) full() bool {
	p.more = p.more || len(p.list.Items) == p.size
	return p.more
}

// push lists row, which is at, unless the bytes of the answer are used up, and then says that the page is full.
func (p *asking) push(row fleetv1alpha1.EvidenceRow, at position) error {
	n, err := json.Marshal(row)
	if err != nil {
		return err
	}
	if len(p.list.Items) > 0 && p.used+len(n) > p.bytes {
		p.more = true
		return nil
	}
	p.list.Items, p.used, p.last = append(p.list.Items, row), p.used+len(n), at
	return nil
}

// record lists the row of a record, or the rows of its entries, while the page has room.
func (p *asking) record(s standing) error {
	if p.c.each != "" {
		return s.entries(p)
	}
	if p.full() {
		return nil
	}
	row, err := s.row(p.runs)
	if err != nil {
		return err
	}
	if p.tr != nil { // its data and the lengths of its lists, where its rows are in the table
		if err := p.tr.entries(p.ctx, s.id, 0, func(e elem) (bool, error) {
			var err error
			row.Data, row.Counts, err = p.tr.dataOf(e)
			return true, err
		}); err != nil {
			return err
		}
	}
	return p.push(row, position{Record: s.name})
}

// gap lists the row of a subject without a record, while the page has room.
func (p *asking) gap(g gap) error {
	if p.full() {
		return nil
	}
	row, err := g.row(p.c.evidenceType)(p.runs)
	if err != nil {
		return err
	}
	return p.push(row, position{Missing: gapKey(g.Ref)})
}

// entries lists the rows of the entries of the record s, from where the page's position says: each that the choice's
// resources reach, until the page is full. A row is made only while it fits.
func (s standing) entries(p *asking) error {
	if p.tr == nil {
		return nil
	}
	from := 0
	if s.name == p.pos.Record && s.version == p.pos.Version {
		from = max(p.pos.Row, 0)
	}
	// The resources that the record has are read before its entries, since one query at a time reads.
	base, err := baseOf(p.ctx, p.base, s.id, s.subjectID)
	if err != nil {
		return err
	}
	c := p.c
	return p.tr.entries(p.ctx, s.id, from, func(e elem) (bool, error) {
		refs, count := c.shown(p.tr.runs(e, base))
		if (c.resource.cluster != nil || c.resource.namespace != nil || c.resource.kind != nil ||
			c.resource.name != nil) && count == 0 {
			return false, nil
		}
		if p.full() {
			return true, nil
		}
		row := s.head(refs, count)
		row.Name, row.Each = fmt.Sprintf("%s-%d", s.name, e.number), ptr.To(c.each)
		var err error
		if row.Data, row.Counts, err = p.tr.dataOf(e); err != nil {
			return false, err
		}
		if err := p.push(row, position{Record: s.name, Version: s.version, Row: e.number + 1}); err != nil {
			return false, err
		}
		return p.more, nil
	})
}

// baseOf returns the resources that run the subject of a record, whatever the choice says: the record's own, the
// subject where that is a cluster's object, and, for a record that names none, those that other records name.
func baseOf(ctx context.Context, stmt *sql.Stmt, record, subject int64) ([]playbook.Ref, error) {
	rows, err := stmt.QueryContext(ctx, record, subject)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []playbook.Ref
	for rows.Next() {
		var r playbook.Ref
		if err := rows.Scan(&r.Cluster, &r.Group, &r.Kind, &r.Namespace, &r.Name); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// runs returns the resources of a record and of its subject that the choice reaches, the first of them, and how many.
type runs func(record, subject int64) ([]fleetv1alpha1.ObjectRef, int32, error)

// row is the row of a record, with the resources that run its subject.
func (s standing) row(runs runs) (fleetv1alpha1.EvidenceRow, error) {
	refs, count, err := runs(s.id, s.subjectID)
	if err != nil {
		return fleetv1alpha1.EvidenceRow{}, err
	}
	return s.head(refs, count), nil
}

// head is the row of a record without its data, with the resources that run its subject and how many there are.
func (s standing) head(refs []fleetv1alpha1.ObjectRef, count int32) fleetv1alpha1.EvidenceRow {
	row := fleetv1alpha1.EvidenceRow{ObjectMeta: metav1.ObjectMeta{Name: s.name}, Type: s.evidenceType,
		Subject: ptr.To(objectRef(s.subject)), Source: ptr.To(s.source), State: ptr.To(s.state),
		Time: ptr.To(metav1.NewTime(s.made.UTC())), CoveragePercent: s.coverage, ResourceCount: &count, Resources: refs}
	if s.cluster != "" {
		row.Cluster = ptr.To(s.cluster)
	}
	return row
}

// row is the row of a subject without a record of evidenceType: named after the subject, with its resources and the
// state alone.
func (g gap) row(evidenceType string) func(runs) (fleetv1alpha1.EvidenceRow, error) {
	return func(runs runs) (fleetv1alpha1.EvidenceRow, error) {
		refs, count, err := runs(0, g.id)
		if err != nil {
			return fleetv1alpha1.EvidenceRow{}, err
		}
		subject := objectRef(g.Ref)
		return fleetv1alpha1.EvidenceRow{ObjectMeta: metav1.ObjectMeta{Name: "missing-" + subject.LabelValue()},
			Type: evidenceType, Subject: &subject, State: ptr.To(fleetv1alpha1.EvidenceMissing), ResourceCount: &count,
			Resources: refs}, nil
	}
}

// runningAt is where ?1, a record, and ?2, its subject, run, as every object w that is one of them: the record's own
// resources, the subject where that is a cluster's object, and, for a record that names none, those that other records
// name for the subject.
const runningAt = `(w.id IN (SELECT object FROM resources WHERE record = ?1)
		OR w.id = ?2 AND w.cluster <> ''
		OR NOT EXISTS (SELECT 1 FROM resources WHERE record = ?1) AND w.id IN (
			SELECT x.object FROM resources x JOIN records q ON q.id = x.record WHERE q.subject = ?2))`

// baseSQL finds everything that runs a subject, whatever the choice's resources say.
const baseSQL = `SELECT w.cluster, w.api_group, w.kind, w.namespace, w.name FROM objects w WHERE ` + runningAt

// runsSQL finds the resources that run a subject, as the choice's resources reach them: ?1 is the record's number, 0
// for none, and ?2 the subject's. They are the record's own, the subject where that is a cluster's object, and, for a
// record that names none, those that other records name for the subject.
const runsSQL = `SELECT w.cluster, w.api_group, w.kind, w.namespace, w.name, count(*) OVER () FROM objects w
	WHERE ` + resourceChosen + ` AND ` + runningAt + `
	ORDER BY w.cluster, w.api_group, w.kind, w.namespace, w.name LIMIT ?7`

func runsOf(ctx context.Context, stmt *sql.Stmt, c choice, record, subject int64) ([]fleetv1alpha1.ObjectRef, int32,
	error) {
	rows, err := stmt.QueryContext(ctx, record, subject, opt(c.resource.cluster), opt(c.resource.namespace),
		opt(c.resource.kind), opt(c.resource.name), maxResources)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()
	var (
		refs  []fleetv1alpha1.ObjectRef
		total int32
	)
	for rows.Next() {
		var r playbook.Ref
		if err := rows.Scan(&r.Cluster, &r.Group, &r.Kind, &r.Namespace, &r.Name, &total); err != nil {
			return nil, 0, err
		}
		refs = append(refs, objectRef(r))
	}
	return refs, total, rows.Err()
}
