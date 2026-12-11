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

package hub

import (
	"context"

	"k8s.io/apimachinery/pkg/labels"
	"sigs.k8s.io/controller-runtime/pkg/client"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	"github.com/bedag/vexplain/internal/controller/hub/clusters"
	"github.com/bedag/vexplain/internal/playbook"
)

// spokes knows the labels of the clusters that the hub's Spokes record, the hub's own among them, read through reader,
// the manager's cache, and those of their namespaces that the registry last read.
type spokes struct {
	reader client.Reader
	*clusters.Registry
}

func newSpokes(reader client.Reader, registry *clusters.Registry) playbook.Places {
	return spokes{reader: reader, Registry: registry}
}

// ClusterLabels returns the labels of the Spoke named cluster; false for a cluster without a Spoke, and for a Spoke that
// can't be read, so that the cluster's resources wait.
func (s spokes) ClusterLabels(cluster string) (labels.Set, bool) {
	var spoke configv1alpha1.Spoke
	if err := s.reader.Get(context.Background(), client.ObjectKey{Name: cluster}, &spoke); err != nil {
		return nil, false
	}
	set := make(labels.Set, len(spoke.Spec.Labels))
	for k, v := range spoke.Spec.Labels {
		set[k] = string(v)
	}
	return set, true
}
