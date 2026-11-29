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

package reports

import (
	"cmp"
	"sync"
	"time"

	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/workqueue"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/bedag/vexplain/internal/controller/hub/clusters"
)

// The defaults of Options.
const (
	defaultQuiet   = 5 * time.Second
	defaultMaxWait = time.Minute
	defaultDrift   = time.Minute
	defaultAPIPoll = 10 * time.Second
)

// Options are what a Builder reads and writes through, and how often it compares.
type Options struct {
	Results  client.WithWatch // the hub's results: listed whole, and watched
	Clusters clusters.Clusters
	Quiet    time.Duration // how long a cluster's results stay unchanged before a comparison; 0: 5 seconds
	MaxWait  time.Duration // the longest a change waits for its comparison; 0: one minute
	Drift    time.Duration // how often each cluster's reports are listed by their metadata; 0: one minute
	APIPoll  time.Duration // how often Start probes for the hub API server before it starts; 0: 10 seconds
}

// span is a cluster's changes not yet compared: the first and the last.
type span struct{ first, last time.Time }

// Builder keeps the reports of each cluster equal to what the hub's results say.
type Builder struct {
	opts  Options
	queue workqueue.TypedRateLimitingInterface[string] // the names of the clusters to compare

	mu sync.Mutex
	// seen holds, by cluster, each report that the cluster's last successful comparison left, by key, at its version.
	seen map[string]map[client.ObjectKey]string
	// orphans holds, by cluster, the marked orphans: the reports that the cluster's last successful comparison found
	// without results, and that each failed comparison since that read the cluster's reports found so again.
	orphans map[string]map[client.ObjectKey]bool
	// changes holds, by cluster, the changes of its results since its last comparison started.
	changes map[string]span
	// informer watches the hub's results, from Start on.
	informer cache.SharedIndexInformer
}

// New returns a Builder of opts, with its rate-limited queue of cluster names.
func New(opts Options) *Builder {
	opts.Quiet = cmp.Or(opts.Quiet, defaultQuiet)
	opts.MaxWait = cmp.Or(opts.MaxWait, defaultMaxWait)
	opts.Drift = cmp.Or(opts.Drift, defaultDrift)
	opts.APIPoll = cmp.Or(opts.APIPoll, defaultAPIPoll)
	return &Builder{
		opts:    opts,
		queue:   workqueue.NewTypedRateLimitingQueue(workqueue.DefaultTypedControllerRateLimiter[string]()),
		seen:    map[string]map[client.ObjectKey]string{},
		orphans: map[string]map[client.ObjectKey]bool{},
		changes: map[string]span{},
	}
}
