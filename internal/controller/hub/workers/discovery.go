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

package workers

import (
	"context"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/discovery"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	configcontroller "github.com/bedag/vexplain/internal/controller/config"
	"github.com/bedag/vexplain/internal/controller/hub/clusters"
)

// discoveryRefresh is how often a set reads its cluster's discovery anew.
const discoveryRefresh = 5 * time.Minute

// discoveryReader is the worker of a set that keeps the registry's snapshot of its cluster's discovery, so that a
// question of a kind never calls a cluster, and one out of reach still answers.
type discoveryReader struct {
	cluster   string
	discovery discovery.DiscoveryInterface
	registry  *clusters.Registry
}

// Start reads the cluster's discovery whole at once, and every discoveryRefresh until ctx ends.
func (d discoveryReader) Start(ctx context.Context) error {
	wait.UntilWithContext(ctx, d.read, discoveryRefresh)
	return nil
}

// read hands the registry a snapshot of the cluster's discovery. One that fails leaves the last snapshot, which says
// more of the cluster's kinds than none.
//
// shortcut: a read that fails waits for the next refresh, so a cluster whose first read fails has no snapshot for five
// minutes; try again sooner if a live run shows it.
func (d discoveryReader) read(ctx context.Context) {
	m, err := configcontroller.Within(ctx, func(ctx context.Context) (meta.RESTMapper, error) {
		return clusters.Snapshot(ctx, d.discovery)
	})
	if err != nil {
		if ctx.Err() == nil {
			logf.FromContext(ctx).Info("Could not read the cluster's discovery; keeping the last", "err", err)
		}
		return
	}
	d.registry.SetMapper(d.cluster, m)
}
