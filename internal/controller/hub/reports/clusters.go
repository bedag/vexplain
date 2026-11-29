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

package reports

import (
	"context"

	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"

	clusterv1alpha1 "github.com/bedag/vexplain/api/cluster/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/settings"
)

// Clusters gives the builder the clusters whose reports it writes.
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

// Clients returns the hub's own cluster alone, under the name that settings.Load gives it. A failed read of the
// OperatorConfig is the error, never the default name, under which the cluster's reports would have no results.
func (l Local) Clients(ctx context.Context) (map[string]client.Client, error) {
	s, err := settings.Load(ctx, l.Settings)
	if err != nil {
		return nil, err
	}
	return map[string]client.Client{s.ClusterName: l.Client}, nil
}

// NewClient returns an uncached client of the API at config, with mapper as its RESTMapper, whose scheme holds the
// kinds that the builder reads and writes: fleet Results and the cluster group's reports, at v1alpha1 alone. The API
// servers' own scheme also holds the internal version, from which a typed client can't tell an object's version.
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
