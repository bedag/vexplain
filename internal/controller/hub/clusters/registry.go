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
	"slices"
	"strings"
	"sync"

	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/labels"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
)

// Registry holds what the hub last read of each cluster: its namespaces' labels and a snapshot of its discovery. A
// cluster's entry stays while its Spoke isn't Ready, so that its resources keep being judged, and goes with the Spoke.
// It lives in memory alone: after a restart it knows no cluster until the cluster's set reads it. Safe for concurrent
// use.
type Registry struct {
	mu         sync.RWMutex
	mappers    map[string]meta.RESTMapper       // by cluster
	namespaces map[string]map[string]labels.Set // by cluster, then namespace
	// changed holds a signal once a cluster's first snapshot came, or it went.
	changed    chan struct{}
	collectors map[string]map[heldCollector]*configv1alpha1.Collector // by cluster
	refused    map[collectorKey]*refusals
}

// heldCollector names a Collector by the role of the writer that noted it, which a change of role leaves behind.
type heldCollector struct {
	role configv1alpha1.CollectorRole
	name string
}

type collectorKey struct{ cluster, name string }

// refusals is what a collector's refused records add up to: total only grows, and seen is the sum that the Collector's
// status showed last, from which the next status adds what is new.
type refusals struct{ total, seen int64 }

// NewRegistry returns a registry that knows no cluster.
func NewRegistry() *Registry {
	return &Registry{mappers: map[string]meta.RESTMapper{}, namespaces: map[string]map[string]labels.Set{},
		changed: make(chan struct{}, 1), collectors: map[string]map[heldCollector]*configv1alpha1.Collector{},
		refused: map[collectorKey]*refusals{}}
}

// Changed receives once a cluster's first snapshot came, or a cluster was forgotten, as its Spoke went, since the last
// receive: the kinds that Kinds knows can change then. Any number of changes until the receive make one signal. One
// reader takes it.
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
	r.signal()
	delete(r.mappers, cluster)
	delete(r.namespaces, cluster)
	delete(r.collectors, cluster)
	for k := range r.refused {
		if k.cluster == cluster {
			delete(r.refused, k)
		}
	}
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

// Collector is what the hub last read of a cluster's Collector, beside its heartbeat.
type Collector struct {
	Cluster, Name string
	Ready         bool  // and its status speaks about its latest change
	Refused       int64 // its records that its own cluster's manager refused or the hub didn't copy; it only grows
}

// SetCollector holds c as the Collector name of role in cluster; nil: it went, or has another role now.
func (r *Registry) SetCollector(cluster string, role configv1alpha1.CollectorRole, name string,
	c *configv1alpha1.Collector) {
	r.mu.Lock()
	defer r.mu.Unlock()
	key := heldCollector{role, name}
	if c == nil {
		delete(r.collectors[cluster], key)
		return
	}
	if r.collectors[cluster] == nil {
		r.collectors[cluster] = map[heldCollector]*configv1alpha1.Collector{}
	}
	r.collectors[cluster][key] = c.DeepCopy()
	var sum int64
	for _, t := range c.Status.Refusals {
		sum += t.Count
	}
	n := r.refusalsOf(cluster, name)
	// A restart of the cluster's own manager takes its count back to 0: what shows then is all new.
	if sum >= n.seen {
		n.total += sum - n.seen
	} else {
		n.total += sum
	}
	n.seen = sum
}

// Refuse counts a record of the collector source that the hub refused to copy from cluster.
func (r *Registry) Refuse(cluster, source string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.refusalsOf(cluster, source).total++
}

func (r *Registry) refusalsOf(cluster, name string) *refusals {
	k := collectorKey{cluster, name}
	if r.refused[k] == nil {
		r.refused[k] = &refusals{}
	}
	return r.refused[k]
}

// Stopped says that the workers of the cluster's Spoke stop: nobody reads its Collectors of the role Spoke any more.
// The refused records that were counted stay, since a counter never falls.
func (r *Registry) Stopped(cluster string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for k := range r.collectors[cluster] {
		if k.role == configv1alpha1.CollectorRoleSpoke {
			delete(r.collectors[cluster], k)
		}
	}
}

// Collectors returns the Collectors that the registry holds, in the order of cluster and name.
func (r *Registry) Collectors() []Collector {
	r.mu.RLock()
	defer r.mu.RUnlock()
	// One Collector can be held under both roles, when it was deleted and made again with the other: it shows once, and
	// is ready if either is, since a series twice fails the whole scrape.
	merged := map[collectorKey]Collector{}
	for cluster, held := range r.collectors {
		for k, c := range held {
			ready := meta.IsStatusConditionTrue(c.Status.Conditions, configv1alpha1.ConditionReady) &&
				c.Status.ObservedGeneration != nil && *c.Status.ObservedGeneration == c.Generation
			var refused int64
			if n := r.refused[collectorKey{cluster, k.name}]; n != nil {
				refused = n.total
			}
			key := collectorKey{cluster, k.name}
			ready = ready || merged[key].Ready
			merged[key] = Collector{Cluster: cluster, Name: k.name, Ready: ready, Refused: refused}
		}
	}
	out := slices.Collect(maps.Values(merged))
	slices.SortFunc(out, func(a, b Collector) int {
		if a.Cluster != b.Cluster {
			return strings.Compare(a.Cluster, b.Cluster)
		}
		return strings.Compare(a.Name, b.Name)
	})
	return out
}
