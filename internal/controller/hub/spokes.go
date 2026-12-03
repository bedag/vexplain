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

// spokes knows the labels of the clusters that the hub's Spokes record, of the hub's own cluster, which has none, and of
// its Namespaces, read through reader, the manager's cache.
type spokes struct{ reader client.Reader }

func newSpokes(reader client.Reader) playbook.Places { return spokes{reader: reader} }

// ClusterLabels returns no labels for the hub's own cluster, under the name that its OperatorConfig gives it, which has
// no Spoke, and the labels of the Spoke named cluster for any other; false for another cluster without a Spoke, for a
// Spoke that can't be read, and for every cluster while the OperatorConfig can't be read, so that the resources wait.
func (s spokes) ClusterLabels(cluster string) (labels.Set, bool) {
	ctx := context.Background()
	own, err := settings.Load(ctx, s.reader)
	if err != nil {
		return nil, false
	}
	if cluster == own.ClusterName {
		// shortcut: the hub's own cluster has no labels, so a selector that requires one never covers it; give it labels
		// once it is a cluster entry of its own.
		return labels.Set{}, true
	}
	var spoke configv1alpha1.Spoke
	if err := s.reader.Get(ctx, client.ObjectKey{Name: cluster}, &spoke); err != nil {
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
