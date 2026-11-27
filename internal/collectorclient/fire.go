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

package collectorclient

import (
	"context"
	"time"

	collectorv1alpha1 "github.com/bedag/vexplain/sdk/api/collector/v1alpha1"
)

// fireTimeout bounds a Fire, as the collector API's contract says: a collector starts the work of a schedule, and
// answers within 10 seconds.
const fireTimeout = 10 * time.Second

// Fire runs one of the collector's schedules now, as req says, and returns when the collector answers. The call ends
// after 10 seconds at the latest, or sooner when ctx ends. The error of a failed call keeps the status that the
// collector answered with, as with every call of the pool.
func (p *Pool) Fire(ctx context.Context, collector string, req *collectorv1alpha1.FireRequest) error {
	conn, err := p.conn(collector)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, fireTimeout)
	defer cancel()
	if _, err := collectorv1alpha1.NewEvidenceClient(conn).Fire(ctx, req); err != nil {
		return callError("Fire", collector, err)
	}
	return nil
}
