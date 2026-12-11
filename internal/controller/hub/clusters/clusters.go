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
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"

	clusterv1alpha1 "github.com/bedag/vexplain/api/cluster/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/playbook"
	"github.com/bedag/vexplain/internal/settings"
)

// Local reads the OperatorConfig, which names the hub's own cluster.
// +kubebuilder:rbac:groups=config.vexplain.bedag.ch,resources=operatorconfigs,verbs=get;list;watch

// Clusters gives the hub's clusters: the report builder writes their reports, and their discovery says which kinds
// exist.
type Clusters interface {
	// Clients returns a client of each cluster's API by the cluster's name: the cluster's spoke API server serves its
	// reports, and the client's RESTMapper answers from the cluster's discovery. A cluster left out keeps its reports
	// untouched, and its results wait.
	Clients(ctx context.Context) (map[string]client.Client, error)
}

// Local is the hub's own cluster, under the name its OperatorConfig gives it.
type Local struct {
	Settings client.Reader // reads the OperatorConfig
	Client   client.Client // the cluster's API
}

// Name returns the hub's own cluster's name, as settings.Load gives it. A failed read of the OperatorConfig is the
// error, never the default name, under which the cluster's reports would have no results.
func (l Local) Name(ctx context.Context) (string, error) {
	s, err := settings.Load(ctx, l.Settings)
	if err != nil {
		return "", err
	}
	return s.ClusterName, nil
}

// Clients returns the hub's own cluster alone, under its Name.
func (l Local) Clients(ctx context.Context) (map[string]client.Client, error) {
	name, err := l.Name(ctx)
	if err != nil {
		return nil, err
	}
	return map[string]client.Client{name: l.Client}, nil
}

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

// Kinds returns the playbook.Kinds of the clusters that c gives: a kind is a Kubernetes kind when one of them serves
// it, not necessarily the hub's own, since a playbook's reports go into the clusters that serve their kinds.
func Kinds(c Clusters) playbook.Kinds { return kinds{c} }

// kinds is the playbook.Kinds of a Clusters.
type kinds struct{ clusters Clusters }

// Kubernetes says whether a cluster of those that Clients gives at the call serves gk: true when one cluster's
// RESTMapper maps gk, false when every cluster answers a NoMatch, and an error when none maps gk and one failed, when
// Clients fails, or when there is no cluster, since a hub with no cluster to ask can't say that a kind doesn't exist.
// Only a NoMatch of a mapper's own says that a cluster doesn't serve gk; a failed discovery can unwrap to a NoMatch, as
// for an aggregated API that is restarting, and is a failure like any other.
func (k kinds) Kubernetes(gk schema.GroupKind) (bool, error) {
	// playbook.Kinds takes no context; Local reads the OperatorConfig from the manager's cache, which needs no deadline.
	clients, err := k.clusters.Clients(context.Background())
	if err != nil {
		return false, err
	}
	if len(clients) == 0 {
		return false, fmt.Errorf("no cluster to ask whether the kind %s exists", gk)
	}
	var failures []error
	for name, c := range clients {
		switch _, err := c.RESTMapper().RESTMapping(gk); {
		case err == nil:
			return true, nil
		case errors.As(err, new(*apiutil.ErrResourceDiscoveryFailed)) || !meta.IsNoMatchError(err):
			failures = append(failures, fmt.Errorf("discover the kind %s in the cluster %s: %w", gk, name, err))
		}
	}
	return false, errors.Join(failures...)
}
