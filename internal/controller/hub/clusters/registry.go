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

package clusters

import (
	"maps"
	"sync"

	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/labels"
)

// Registry holds what the hub last read of each cluster: its namespaces' labels and a snapshot of its discovery. A
// cluster's entry stays while its Spoke isn't Ready, so that its resources keep being judged, and goes with the Spoke.
// It lives in memory alone: after a restart it knows no cluster until the cluster's set reads it. Safe for concurrent
// use.
type Registry struct {
	mu         sync.RWMutex
	mappers    map[string]meta.RESTMapper       // by cluster
	namespaces map[string]map[string]labels.Set // by cluster, then namespace
	changed    chan struct{}                    // a signal waits here once a cluster's snapshot came or went
}

// NewRegistry returns a registry that knows no cluster.
func NewRegistry() *Registry {
	return &Registry{mappers: map[string]meta.RESTMapper{}, namespaces: map[string]map[string]labels.Set{},
		changed: make(chan struct{}, 1)}
}

// Changed receives once a cluster's first snapshot came, or a cluster's snapshot went, since the last receive, as the
// kinds that Kinds knows can change then; any number of changes until the receive make one signal. One reader takes it.
func (r *Registry) Changed() <-chan struct{} { return r.changed }

// SetMapper holds m as the cluster's discovery: a snapshot, never a live mapper, so that a mapping calls no cluster.
func (r *Registry) SetMapper(cluster string, m meta.RESTMapper) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, held := r.mappers[cluster]; !held {
		r.signal()
	}
	r.mappers[cluster] = m
}

// signal leaves a signal on changed unless one waits there already.
func (r *Registry) signal() {
	select {
	case r.changed <- struct{}{}:
	default:
	}
}

// SetNamespaces holds all as the cluster's whole set of namespaces, with their labels, in place of what it held: a
// namespace that all lacks is gone.
func (r *Registry) SetNamespaces(cluster string, all map[string]map[string]string) {
	held := make(map[string]labels.Set, len(all))
	for namespace, set := range all {
		held[namespace] = maps.Clone(set)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.namespaces[cluster] = held
}

// SetNamespace holds the labels of the cluster's namespace.
func (r *Registry) SetNamespace(cluster, namespace string, set map[string]string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.namespaces[cluster] == nil {
		r.namespaces[cluster] = map[string]labels.Set{}
	}
	r.namespaces[cluster][namespace] = maps.Clone(set)
}

// DeleteNamespace drops the cluster's namespace.
func (r *Registry) DeleteNamespace(cluster, namespace string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.namespaces[cluster], namespace)
}

// Forget drops everything that the registry holds of the cluster.
func (r *Registry) Forget(cluster string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, held := r.mappers[cluster]; held {
		r.signal()
	}
	delete(r.mappers, cluster)
	delete(r.namespaces, cluster)
}

// NamespaceLabels returns the labels of the cluster's namespace; false while the registry doesn't hold it, as before
// the cluster's set has read its namespaces, so that the namespace's resources wait. The caller only reads the labels.
func (r *Registry) NamespaceLabels(cluster, namespace string) (labels.Set, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	set, ok := r.namespaces[cluster][namespace]
	return set, ok
}

// Mappers returns the snapshot of each cluster's discovery, by cluster.
func (r *Registry) Mappers() map[string]meta.RESTMapper {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return maps.Clone(r.mappers)
}
