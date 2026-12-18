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
	Results client.WithWatch // the hub's results; the builder lists and watches only those labelled with Cluster
	Cluster string           // the cluster's name, its Spoke's
	Client  client.Client    // the cluster's cluster-group client, whose RESTMapper answers from its discovery
	Quiet   time.Duration    // how long the cluster's results stay unchanged before a comparison; 0: 5 seconds
	MaxWait time.Duration    // the longest a change waits for its comparison; 0: one minute
	Drift   time.Duration    // how often the cluster's reports are listed by their metadata; 0: one minute
	APIPoll time.Duration    // how often Start probes for the hub API server before it starts; 0: 10 seconds
}

// span is the changes of the cluster's results not yet compared: the first and the last.
type span struct{ first, last time.Time }

// Builder keeps the reports of one cluster equal to what the hub's results say.
type Builder struct {
	opts  Options
	queue workqueue.TypedRateLimitingInterface[string] // the cluster's name, while its reports are to be compared

	mu sync.Mutex
	// seen holds each report that the last successful comparison left, by key, at its version; nil before one.
	seen map[client.ObjectKey]string
	// orphans holds the marked orphans: the reports that the last look found without results, and that each failed
	// comparison since that read the cluster's reports found so again.
	orphans map[client.ObjectKey]bool
	// changes holds the changes of the cluster's results since its last comparison started; nil when there are none.
	changes *span
	// comparing says that a comparison runs, from when it takes the changes over.
	comparing bool
	// upToDate is when the cluster's reports last said what the hub's results say; zero before a comparison told it.
	upToDate time.Time
	// informer watches the hub's results, from Start on.
	informer cache.SharedIndexInformer
}

// New returns a Builder of opts, with its rate-limited queue, named reports-<cluster> so that the work-queue metrics
// tell the clusters apart.
func New(opts Options) *Builder {
	opts.Quiet = cmp.Or(opts.Quiet, defaultQuiet)
	opts.MaxWait = cmp.Or(opts.MaxWait, defaultMaxWait)
	opts.Drift = cmp.Or(opts.Drift, defaultDrift)
	opts.APIPoll = cmp.Or(opts.APIPoll, defaultAPIPoll)
	return &Builder{
		opts: opts,
		queue: workqueue.NewTypedRateLimitingQueueWithConfig(workqueue.DefaultTypedControllerRateLimiter[string](),
			workqueue.TypedRateLimitingQueueConfig[string]{Name: "reports-" + opts.Cluster}),
	}
}

// UpToDate returns when the cluster's reports last said what the hub's results say, but what the cluster refuses for
// good: the start of the last comparison that wrote everything else, or of the last look for drift that found nothing
// while no change waited and no comparison ran. It is zero before the first comparison.
func (b *Builder) UpToDate() time.Time {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.upToDate
}

// caughtUp takes at as the time at which the cluster's reports were last up to date, unless it has a later one already,
// as from a comparison that started after a look for drift but ended before it. Called with mu held.
func (b *Builder) caughtUp(at time.Time) {
	if at.After(b.upToDate) {
		b.upToDate = at
	}
}
