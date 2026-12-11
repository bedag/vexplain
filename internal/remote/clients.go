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

package remote

import (
	"fmt"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/discovery"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"

	clusterv1alpha1 "github.com/bedag/vexplain/api/cluster/v1alpha1"
	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
)

// Clients are the hub's clients of one cluster: Kube for the Kubernetes kinds (Namespaces, Collectors, the token's
// renewal) and Cluster for the cluster group. Through kube-apiserver both reach one server; going direct to the spoke
// API server later changes Cluster alone.
type Clients struct {
	Kube    client.WithWatch // scheme: client-go's kinds and config.vexplain.bedag.ch
	Cluster client.WithWatch // scheme: cluster.vexplain.bedag.ch v1alpha1 alone
	// Discovery reads the cluster's discovery, on the same connection, for the snapshot of the cluster's kinds.
	Discovery discovery.DiscoveryInterface
}

// NewClients returns the clients of the cluster that cfg reaches. They share one http.Client and one REST mapper, so
// the cluster's discovery is read once for both.
func NewClients(cfg *rest.Config) (Clients, error) {
	httpClient, err := rest.HTTPClientFor(cfg)
	if err != nil {
		return Clients{}, fmt.Errorf("build the connection to the cluster: %w", err)
	}
	mapper, err := apiutil.NewDynamicRESTMapper(cfg, httpClient)
	if err != nil {
		return Clients{}, fmt.Errorf("build the REST mapper of the cluster: %w", err)
	}
	build := func(adders ...func(*runtime.Scheme) error) (client.WithWatch, error) {
		scheme := runtime.NewScheme()
		for _, add := range adders {
			if err := add(scheme); err != nil {
				return nil, err
			}
		}
		return client.NewWithWatch(cfg, client.Options{Scheme: scheme, HTTPClient: httpClient, Mapper: mapper})
	}
	var c Clients
	if c.Kube, err = build(clientgoscheme.AddToScheme, configv1alpha1.AddToScheme); err != nil {
		return Clients{}, fmt.Errorf("build the Kubernetes client: %w", err)
	}
	if c.Cluster, err = build(clusterv1alpha1.AddToScheme); err != nil {
		return Clients{}, fmt.Errorf("build the cluster client: %w", err)
	}
	if c.Discovery, err = discovery.NewDiscoveryClientForConfigAndClient(cfg, httpClient); err != nil {
		return Clients{}, fmt.Errorf("build the discovery client: %w", err)
	}
	return c, nil
}
