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

// position is where a page ended: a record, at the version that was read, or a missing subject by its key.
type position struct {
	Record  string `json:"r,omitempty"`
	Version uint64 `json:"v,omitempty"`
	Missing string `json:"m,omitempty"`
}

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
	c.page.after, c.page.none, c.page.keep = pos.Record, pos.Missing != "", size+1
	r, err := reached(ctx, tx, c, d, now)
	if err != nil {
		return nil, err
	}
	stmt, err := tx.PrepareContext(ctx, runsSQL)
	if err != nil {
		return nil, err
	}
	defer func() { _ = stmt.Close() }()
	list := &fleetv1alpha1.EvidenceRowList{Items: []fleetv1alpha1.EvidenceRow{}, Summary: &r.summary}
	var (
		used int
		last position
		more bool
	)
	// add lists the row that build makes unless the page is full, and says whether the page is.
	add := func(build func(runs) (fleetv1alpha1.EvidenceRow, error), at position) (bool, error) {
		if len(list.Items) == size {
			more = true
			return true, nil
		}
		row, err := build(func(record, subject int64) ([]fleetv1alpha1.ObjectRef, int32, error) {
			return runsOf(ctx, stmt, c, record, subject)
		})
		if err != nil {
			return false, err
		}
		n, _ := json.Marshal(row) // a row of strings and numbers cannot fail to marshal
		if len(list.Items) > 0 && used+len(n) > b.bytes {
			more = true
			return true, nil
		}
		list.Items, used, last = append(list.Items, row), used+len(n), at
		return false, nil
	}
	for _, s := range r.records {
		if full, err := add(s.row, position{Record: s.name, Version: s.version}); err != nil {
			return nil, err
		} else if full {
			break
		}
	}
	if !more && (c.state == nil || c.state(fleetv1alpha1.EvidenceMissing)) {
		for _, g := range r.missing {
			if gapKey(g.Ref) <= pos.Missing {
				continue
			}
			if full, err := add(g.row(c.evidenceType), position{Missing: gapKey(g.Ref)}); err != nil {
				return nil, err
			} else if full {
				break
			}
		}
	}
	if more && limit == 0 {
		return nil, apierrors.NewBadRequest(fmt.Sprintf("the answer is more than %d rows or %d bytes of text: choose "+
			"less, such as with resource.namespace, or ask for pages with limit", b.rows, b.bytes))
	}
	if more {
		list.Continue = last.String()
	}
	return list, nil
}

// runs returns the resources of a record and of its subject that the choice reaches, the first of them, and how many.
type runs func(record, subject int64) ([]fleetv1alpha1.ObjectRef, int32, error)

// row is the row of a record, with the resources that run its subject.
func (s standing) row(runs runs) (fleetv1alpha1.EvidenceRow, error) {
	refs, count, err := runs(s.id, s.subjectID)
	if err != nil {
		return fleetv1alpha1.EvidenceRow{}, err
	}
	row := fleetv1alpha1.EvidenceRow{ObjectMeta: metav1.ObjectMeta{Name: s.name}, Type: s.evidenceType,
		Subject: ptr.To(objectRef(s.subject)), Source: ptr.To(s.source), State: ptr.To(s.state),
		Time: ptr.To(metav1.NewTime(s.made.UTC())), CoveragePercent: s.coverage, ResourceCount: &count, Resources: refs}
	if s.cluster != "" {
		row.Cluster = ptr.To(s.cluster)
	}
	return row, nil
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

// runsSQL finds the resources that run a subject, as the choice's resources reach them: ?1 is the record's number, 0
// for none, and ?2 the subject's. They are the record's own, the subject where that is a cluster's object, and, for a
// record that names none, those that other records name for the subject.
const runsSQL = `SELECT w.cluster, w.api_group, w.kind, w.namespace, w.name, count(*) OVER () FROM objects w
	WHERE ` + resourceChosen + ` AND (
		w.id IN (SELECT object FROM resources WHERE record = ?1)
		OR w.id = ?2 AND w.cluster <> ''
		OR NOT EXISTS (SELECT 1 FROM resources WHERE record = ?1) AND w.id IN (
			SELECT x.object FROM resources x JOIN records q ON q.id = x.record WHERE q.subject = ?2))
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
