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
	"encoding/json"
	"slices"
	"time"

	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/utils/ptr"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
)

// choice is what a list asks for.
type choice struct {
	evidenceType string
}

// reach is what a choice reaches of its type.
type reach struct {
	// summary counts the subjects, each once by its worst record; missing is absent where nothing can be missing.
	summary fleetv1alpha1.EvidenceRowSummary
}

// worse orders the states of records, the worst last.
var worse = map[fleetv1alpha1.EvidenceState]int{
	fleetv1alpha1.EvidenceCurrent: 1, fleetv1alpha1.EvidencePartial: 2, fleetv1alpha1.EvidenceStale: 3,
}

// reached returns what c reaches in the snapshot tx at now, of a type that d declares.
func reached(ctx context.Context, tx *sql.Tx, c choice, d *declarations, now time.Time) (reach, error) {
	declared, _ := d.of(c.evidenceType)
	states := map[int64]fleetv1alpha1.EvidenceState{} // by subject
	rows, err := tx.QueryContext(ctx, `SELECT subject, source, cluster, made, coverage FROM records WHERE type = ?`,
		c.evidenceType)
	if err != nil {
		return reach{}, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var (
			subject  int64
			made     int64
			coverage sql.NullInt32
		)
		r := record{evidenceType: c.evidenceType}
		if err := rows.Scan(&subject, &r.source, &r.cluster, &made, &coverage); err != nil {
			return reach{}, err
		}
		r.made = time.Unix(0, made)
		if coverage.Valid {
			r.coverage = &coverage.Int32
		}
		if s := d.state(r, now); worse[s] > worse[states[subject]] {
			states[subject] = s
		}
	}
	if err := rows.Err(); err != nil {
		return reach{}, err
	}
	var current, partial, stale int32
	for _, s := range states {
		switch s {
		case fleetv1alpha1.EvidenceCurrent:
			current++
		case fleetv1alpha1.EvidencePartial:
			partial++
		default:
			stale++
		}
	}
	summary := fleetv1alpha1.EvidenceRowSummary{Current: &current, Partial: &partial, Stale: &stale}
	if !declared.onRequest {
		missing, err := missing(ctx, tx, declared, d, states)
		if err != nil {
			return reach{}, err
		}
		summary.Missing = ptr.To(missing)
	}
	return reach{summary: summary}, nil
}

// missing counts the subjects of t's kinds that a stream's record is about or names among its resources, and that
// have no record of t, which are those of has.
func missing(ctx context.Context, tx *sql.Tx, t declared, d *declarations,
	has map[int64]fleetv1alpha1.EvidenceState) (int32, error) {
	var streams []string
	for _, other := range d.types() {
		if o, _ := d.of(other); o.streamed {
			streams = append(streams, other)
		}
	}
	if len(streams) == 0 || len(t.subjects) == 0 {
		return 0, nil
	}
	types, err := json.Marshal(streams)
	if err != nil {
		return 0, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT id, api_group, kind FROM objects WHERE id IN (
		SELECT subject FROM records WHERE type IN (SELECT value FROM json_each(?1))
		UNION SELECT s.object FROM resources s JOIN records r ON r.id = s.record
		WHERE r.type IN (SELECT value FROM json_each(?1)))`, string(types))
	if err != nil {
		return 0, err
	}
	defer func() { _ = rows.Close() }()
	var n int32
	for rows.Next() {
		var (
			id int64
			gk schema.GroupKind
		)
		if err := rows.Scan(&id, &gk.Group, &gk.Kind); err != nil {
			return 0, err
		}
		if _, ok := has[id]; !ok && slices.Contains(t.subjects, gk) {
			n++
		}
	}
	return n, rows.Err()
}
