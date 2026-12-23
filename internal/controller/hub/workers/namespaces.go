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
	"fmt"
	"maps"
	"sync"
	"sync/atomic"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	toolscache "k8s.io/client-go/tools/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/bedag/vexplain/internal/controller/hub/clusters"
	"github.com/bedag/vexplain/internal/fleetclient"
)

// namespaces is the worker of a set that keeps the registry's namespaces of its cluster, watched by their metadata
// alone, which holds their labels, and tells changed of each change of their labels.
type namespaces struct {
	cluster  string
	kube     client.WithWatch
	registry *clusters.Registry
	changed  func(cluster string)

	mu     sync.Mutex
	loaded bool // the registry holds the watch's first list: until then an event is left to the list, which holds it

	heard atomic.Int64 // when the cluster last answered the watch, in Unix nanoseconds; an atomic, since the registry asks
}

// UpToDate returns when the cluster last answered the watch of its Namespaces, and zero before its first list.
func (n *namespaces) UpToDate() time.Time {
	if at := n.heard.Load(); at != 0 {
		return time.Unix(0, at)
	}
	return time.Time{}
}

// Start watches the cluster's Namespaces until ctx ends. Once the watch holds them all it hands the registry their whole
// list, so that those deleted while the cluster was out of reach go, and tells changed once; then each Namespace that
// appears, goes or changes its labels, and tells changed of each.
func (n *namespaces) Start(ctx context.Context) error {
	informer := toolscache.NewSharedIndexInformer(fleetclient.Heard(n.listWatch(),
		func() { n.heard.Store(time.Now().UnixNano()) }), namespaceMetadata(), 0, toolscache.Indexers{})
	registration, err := informer.AddEventHandler(toolscache.ResourceEventHandlerFuncs{
		AddFunc: n.set,
		UpdateFunc: func(old, obj any) {
			if !maps.Equal(old.(metav1.Object).GetLabels(), obj.(metav1.Object).GetLabels()) {
				n.set(obj)
			}
		},
		DeleteFunc: n.delete,
	})
	if err != nil {
		return fmt.Errorf("watch the cluster's Namespaces: %w", err)
	}
	var running sync.WaitGroup
	defer running.Wait()
	running.Go(func() { informer.RunWithContext(ctx) })
	if !toolscache.WaitForCacheSync(ctx.Done(), registration.HasSynced) {
		return nil
	}
	n.load(informer.GetStore())
	<-ctx.Done()
	return nil
}

// load hands the registry the whole list of the Namespaces that store holds, and tells changed. It lists them under the
// lock that the events take, so that an event is either in the list or comes after it.
func (n *namespaces) load(store toolscache.Store) {
	n.mu.Lock()
	defer n.mu.Unlock()
	all := map[string]map[string]string{}
	for _, obj := range store.List() {
		m := obj.(metav1.Object)
		all[m.GetName()] = m.GetLabels()
	}
	n.registry.SetNamespaces(n.cluster, all)
	n.loaded = true
	n.changed(n.cluster)
}

// set holds the labels of the Namespace obj, and tells changed.
func (n *namespaces) set(obj any) {
	m := obj.(metav1.Object)
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.loaded {
		n.registry.SetNamespace(n.cluster, m.GetName(), m.GetLabels())
		n.changed(n.cluster)
	}
}

// delete drops the Namespace obj, or the one of a tombstone whose deletion the watch missed, and tells changed.
func (n *namespaces) delete(obj any) {
	name, _ := toolscache.DeletionHandlingMetaNamespaceKeyFunc(obj) // a Namespace is cluster-scoped: its key is its name
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.loaded {
		n.registry.DeleteNamespace(n.cluster, name)
		n.changed(n.cluster)
	}
}

// listWatch lists and watches the cluster's Namespaces by their metadata, in pages. A page carries its limit and
// continue token as its own, since a client's list options would otherwise replace them with none.
func (n *namespaces) listWatch() toolscache.ListerWatcher {
	return fleetclient.InPages(&toolscache.ListWatch{
		ListWithContextFunc: func(ctx context.Context, options metav1.ListOptions) (runtime.Object, error) {
			list := namespaceList()
			err := n.kube.List(ctx, list, &client.ListOptions{Raw: &options, Limit: options.Limit,
				Continue: options.Continue})
			return list, err
		},
		WatchFuncWithContext: func(ctx context.Context, options metav1.ListOptions) (watch.Interface, error) {
			return n.kube.Watch(ctx, namespaceList(), &client.ListOptions{Raw: &options})
		},
	})
}

func namespaceMetadata() *metav1.PartialObjectMetadata {
	m := &metav1.PartialObjectMetadata{}
	m.SetGroupVersionKind(corev1.SchemeGroupVersion.WithKind("Namespace"))
	return m
}

func namespaceList() *metav1.PartialObjectMetadataList {
	l := &metav1.PartialObjectMetadataList{}
	l.SetGroupVersionKind(corev1.SchemeGroupVersion.WithKind("NamespaceList"))
	return l
}
