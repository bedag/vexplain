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
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/restmapper"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"

	clusterv1alpha1 "github.com/bedag/vexplain/api/cluster/v1alpha1"
	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/playbook"
)

// NewClient returns an uncached client of the API at config, with mapper as its RESTMapper, whose scheme holds the
// kinds of the fleet and cluster groups at v1alpha1 alone: the report builder reads and writes the Results and the
// reports through it, the copier watches the spoke's evidence and the CollectorHeartbeats through it, and vexplain-mcp
// reads the hub's evidence, the heartbeats and the ledger. The API servers' own scheme also holds the internal version,
// from which a typed client can't tell an object's version.
func NewClient(config *rest.Config, mapper meta.RESTMapper) (client.WithWatch, error) {
	scheme := runtime.NewScheme()
	if err := fleetv1alpha1.AddToScheme(scheme); err != nil {
		return nil, err
	}
	if err := clusterv1alpha1.AddToScheme(scheme); err != nil {
		return nil, err
	}
	return client.NewWithWatch(config, client.Options{Scheme: scheme, Mapper: mapper})
}

// Kinds returns the playbook.Kinds of the hub's clusters: the Spokes that spokes, the manager's cache, holds, and the
// snapshots of their discovery that r holds. A kind is a Kubernetes kind when one of them serves it, not necessarily
// the hub's own, since a playbook's reports go into the clusters that serve their kinds. It answers from the snapshots,
// so it calls no cluster, and a cluster out of reach still counts.
func Kinds(r *Registry, spokes client.Reader) playbook.Kinds {
	return kinds{registry: r, spokes: spokes}
}

// The Playbook controller lists the Spokes from the manager's cache.
// +kubebuilder:rbac:groups=config.vexplain.bedag.ch,resources=spokes,verbs=get;list;watch

// kinds is the playbook.Kinds of a Registry and the Spokes.
type kinds struct {
	registry *Registry
	spokes   client.Reader
}

// Kubernetes says whether a cluster of the hub serves gk: true when one cluster's snapshot maps gk, false when every
// Spoke's snapshot answers a NoMatch, and an error that wraps playbook.ErrNoCluster when there is no Spoke, since a hub
// with no cluster to ask can't say that a kind exists. It returns an error too when none maps gk and one cluster can't
// say: a failed discovery, or else one that wraps playbook.ErrUnread and names, in order, the Spokes whose discovery the
// registry hasn't read since the hub started, as right after a restart. Only a NoMatch of a mapper's own says that a
// cluster doesn't serve gk; a failed discovery can unwrap to a NoMatch, as for an aggregated API that is restarting,
// and is a failure like any other.
func (k kinds) Kubernetes(gk schema.GroupKind) (bool, error) {
	// playbook.Kinds takes no context; the manager's cache needs no deadline.
	var spokes configv1alpha1.SpokeList
	if err := k.spokes.List(context.Background(), &spokes); err != nil {
		return false, fmt.Errorf("list the Spokes, to ask their clusters whether they serve the kind %s: %w", gk, err)
	}
	if len(spokes.Items) == 0 {
		return false, fmt.Errorf("no cluster serves the kind %s: %w", gk, playbook.ErrNoCluster)
	}
	mappers := k.registry.Mappers()
	var failures []error
	for name, m := range mappers {
		switch _, err := m.RESTMapping(gk); {
		case err == nil:
			return true, nil
		case errors.As(err, new(*apiutil.ErrResourceDiscoveryFailed)) || !meta.IsNoMatchError(err):
			failures = append(failures, fmt.Errorf("discover the kind %s in the cluster %s: %w", gk, name, err))
		}
	}
	var unread []string
	for _, spoke := range spokes.Items {
		if _, read := mappers[spoke.Name]; !read {
			unread = append(unread, spoke.Name)
		}
	}
	// A failed discovery is a cluster's own text, which goes into no status: it comes first.
	if len(failures) > 0 || len(unread) == 0 {
		return false, errors.Join(failures...)
	}
	slices.Sort(unread)
	return false, fmt.Errorf("%w: %s, which may serve the kind %s", playbook.ErrUnread, strings.Join(unread, ", "), gk)
}

// Snapshot reads the whole discovery of a cluster through d, and returns it as a RESTMapper that calls no cluster. A
// group whose resources the discovery failed to read, as an aggregated API that doesn't answer, says nothing: a kind of
// it that the snapshot doesn't map fails with an ErrResourceDiscoveryFailed, never a NoMatch, so that it isn't taken
// for missing. A discovery that fails whole is the error.
func Snapshot(ctx context.Context, d discovery.DiscoveryInterface) (meta.RESTMapper, error) {
	// The error alone names the group versions that failed: aggregated discovery leaves them out of their groups, and
	// restmapper.GetAPIGroupResources drops the error.
	groups, resources, err := discovery.ToDiscoveryInterfaceWithContext(d).ServerGroupsAndResourcesWithContext(ctx)
	var failed *discovery.ErrGroupDiscoveryFailed
	if err != nil && (!errors.As(err, &failed) || groups == nil) {
		return nil, err
	}
	byVersion := make(map[string][]metav1.APIResource, len(resources))
	for _, list := range resources {
		byVersion[list.GroupVersion] = list.APIResources
	}
	read := make([]*restmapper.APIGroupResources, 0, len(groups))
	for _, g := range groups {
		group := &restmapper.APIGroupResources{Group: *g, VersionedResources: map[string][]metav1.APIResource{}}
		for _, v := range g.Versions {
			if list, ok := byVersion[v.GroupVersion]; ok {
				group.VersionedResources[v.Version] = list
			}
		}
		read = append(read, group)
	}
	m := restmapper.NewDiscoveryRESTMapper(read)
	if failed == nil || len(failed.Groups) == 0 {
		return m, nil
	}
	return partial{RESTMapper: m, failed: apiutil.ErrResourceDiscoveryFailed(failed.Groups)}, nil
}

// partial is the snapshot of a discovery that failed for the group versions of failed. Only RESTMapping, which Kinds
// asks, says nothing of a failed group; the other methods answer as the snapshot does.
type partial struct {
	meta.RESTMapper
	failed apiutil.ErrResourceDiscoveryFailed
}

// RESTMapping maps gk as the snapshot does, and fails with failed where the snapshot doesn't map a kind of a group
// whose discovery failed.
func (p partial) RESTMapping(gk schema.GroupKind, versions ...string) (*meta.RESTMapping, error) {
	m, err := p.RESTMapper.RESTMapping(gk, versions...)
	if meta.IsNoMatchError(err) {
		for gv := range p.failed {
			if gv.Group == gk.Group {
				return nil, &p.failed
			}
		}
	}
	return m, err
}
