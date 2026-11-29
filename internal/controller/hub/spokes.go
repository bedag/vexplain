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
	"github.com/bedag/vexplain/internal/playbook"
	"github.com/bedag/vexplain/internal/settings"
)

// spokes knows the labels of the clusters that the hub's Spokes record, and of the Namespaces of the hub's own cluster,
// read through reader, the manager's cache.
type spokes struct{ reader client.Reader }

func newSpokes(reader client.Reader) playbook.Places { return spokes{reader: reader} }

// ClusterLabels returns the labels of the Spoke named cluster; false without one, or when it can't be read, so that the
// cluster's resources wait.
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

// NamespaceLabels returns the labels of the Namespace named namespace when cluster is the hub's own, under the name that
// its OperatorConfig gives it; false for another cluster, whose Namespaces the hub doesn't watch yet, for a Namespace
// that the reader lacks, and for a read that fails, so that the namespace's resources wait.
func (s spokes) NamespaceLabels(cluster, namespace string) (labels.Set, bool) {
	ctx := context.Background()
	own, err := settings.Load(ctx, s.reader)
	if err != nil || cluster != own.ClusterName {
		return nil, false
	}
	m := namespaceMetadata()
	if err := s.reader.Get(ctx, client.ObjectKey{Name: namespace}, m); err != nil {
		return nil, false
	}
	return m.Labels, true
}
