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

// Kinds returns the playbook.Kinds of the clusters that r holds: a kind is a Kubernetes kind when one of them serves
// it, not necessarily the hub's own, since a playbook's reports go into the clusters that serve their kinds. It answers
// from the snapshots of their discovery, so it calls no cluster, and a cluster out of reach still counts.
func Kinds(r *Registry) playbook.Kinds { return kinds{r} }

// kinds is the playbook.Kinds of a Registry.
type kinds struct{ registry *Registry }

// Kubernetes says whether a cluster of those that the registry holds at the call serves gk: true when one cluster's
// snapshot maps gk, false when every one answers a NoMatch, and an error when none maps gk and one failed, or when the
// registry holds no cluster, since a hub with no cluster to ask can't say that a kind doesn't exist. Only a NoMatch of
// a mapper's own says that a cluster doesn't serve gk; a failed discovery can unwrap to a NoMatch, as for an aggregated
// API that is restarting, and is a failure like any other. The error of a registry without a cluster wraps
// playbook.ErrNoCluster.
func (k kinds) Kubernetes(gk schema.GroupKind) (bool, error) {
	mappers := k.registry.Mappers()
	if len(mappers) == 0 {
		return false, fmt.Errorf("no cluster serves the kind %s: %w", gk, playbook.ErrNoCluster)
	}
	var failures []error
	for name, m := range mappers {
		switch _, err := m.RESTMapping(gk); {
		case err == nil:
			return true, nil
		case errors.As(err, new(*apiutil.ErrResourceDiscoveryFailed)) || !meta.IsNoMatchError(err):
			failures = append(failures, fmt.Errorf("discover the kind %s in the cluster %s: %w", gk, name, err))
		}
	}
	return false, errors.Join(failures...)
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
