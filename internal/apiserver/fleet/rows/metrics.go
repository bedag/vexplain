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
	"sync"
	"sync/atomic"

	"k8s.io/component-base/metrics"
	"k8s.io/component-base/metrics/legacyregistry"
)

var (
	missingDesc = metrics.NewDesc("vexplain_rows_missing_records",
		"Records of the hub's evidence whose rows wait to be made.", nil, nil, metrics.ALPHA, "")
	upToDateDesc = metrics.NewDesc("vexplain_up_to_date_timestamp_seconds",
		"When the part of the picture was last up to date.", []string{"part"}, nil, metrics.ALPHA, "")

	// running is the follower that runs last, whose numbers a scrape reads: tests start several servers in one process.
	running    atomic.Pointer[follower]
	registered sync.Once
)

// numbers tells Prometheus how far the rows are behind.
type numbers struct{ metrics.BaseStableCollector }

// tell has the numbers tell f's, and joins the API server's registry the first time.
func tell(f *follower) {
	registered.Do(func() { legacyregistry.CustomMustRegister(&numbers{}) })
	running.Store(f)
}

// DescribeWithStability sends the descriptors of the series.
func (*numbers) DescribeWithStability(ch chan<- *metrics.Desc) {
	ch <- missingDesc
	ch <- upToDateDesc
}

// CollectWithStability sends the running follower's numbers; none while no follower runs.
func (*numbers) CollectWithStability(ch chan<- metrics.Metric) {
	f := running.Load()
	if f == nil {
		return
	}
	records, heldAll := f.behind()
	ch <- metrics.NewLazyConstMetric(missingDesc, metrics.GaugeValue, float64(records))
	ch <- metrics.NewLazyConstMetric(upToDateDesc, metrics.GaugeValue, float64(heldAll.Unix()), "rows")
}
