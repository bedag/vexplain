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

package cases

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"

	"k8s.io/utils/ptr"

	"github.com/bedag/vexplain/internal/agent/evidence"
	"github.com/bedag/vexplain/internal/evidenceschema"
)

// ErrIncomplete is the error of InputHash while a record that the case includes is missing or stale.
var ErrIncomplete = errors.New("a record that the case includes is missing or stale")

// hashed is what the hash covers of one record: not its time, its resources or its name, so that the same record
// observed again hashes alike.
type hashed struct {
	Type            string `json:"type"`
	Source          string `json:"source"`
	Cluster         string `json:"cluster"`
	CoveragePercent *int32 `json:"coveragePercent"`
	Data            string `json:"data"` // the hex SHA-256 of the data
}

// InputHash returns "sha256:" and the hex digest of the JSON of the finding's key and, of each record sorted by type,
// source and cluster: its type, source, cluster, coverage and the SHA-256 of its data. A renamed type counts under its
// former name, so that a decision made before the rename stands. include holds the records of each type that the case
// includes; a type without a record, or with a stale one, gives ErrIncomplete.
func InputHash(findingKey map[string]string, include map[string][]evidence.Record) (string, error) {
	var records []hashed
	for _, evidenceType := range slices.Sorted(maps.Keys(include)) {
		if len(include[evidenceType]) == 0 {
			return "", fmt.Errorf("%w: no record of %s", ErrIncomplete, evidenceType)
		}
		for _, r := range include[evidenceType] {
			if r.StaleSince != nil {
				return "", fmt.Errorf("%w: the record %s of %s is stale", ErrIncomplete, r.Name, evidenceType)
			}
			sum := sha256.Sum256(r.Data)
			records = append(records, hashed{
				Type: evidenceschema.FormerType(evidenceType), Source: r.Source, Cluster: ptr.Deref(r.Cluster, ""),
				CoveragePercent: r.CoveragePercent, Data: hex.EncodeToString(sum[:]),
			})
		}
	}
	slices.SortFunc(records, func(a, b hashed) int {
		// The data breaks a tie, so that records alike in the rest hash alike in any order.
		return cmp.Or(cmp.Compare(a.Type, b.Type), cmp.Compare(a.Source, b.Source), cmp.Compare(a.Cluster, b.Cluster),
			cmp.Compare(a.Data, b.Data))
	})
	b, err := json.Marshal(struct {
		FindingKey map[string]string `json:"findingKey,omitempty"`
		Records    []hashed          `json:"records"`
	}{findingKey, records})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}
