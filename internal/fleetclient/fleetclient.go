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

// Package fleetclient builds the client of the hub API server, for the hub's manager and for vexplain-mcp. It lives
// apart from both, so that neither imports the other's packages for it.
package fleetclient

import (
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
)

// New returns an uncached client of the API at config, with mapper as its RESTMapper, whose scheme holds the kinds of
// the fleet group at v1alpha1 alone: the report builder and the copier read and write the Results, the reports and the
// heartbeats through it, and vexplain-mcp reads the evidence, the heartbeats and the ledger. The API server's own
// scheme also holds the internal version, from which a typed client can't tell an object's version.
func New(config *rest.Config, mapper meta.RESTMapper) (client.WithWatch, error) {
	scheme := runtime.NewScheme()
	if err := fleetv1alpha1.AddToScheme(scheme); err != nil {
		return nil, err
	}
	return client.NewWithWatch(config, client.Options{Scheme: scheme, Mapper: mapper})
}
