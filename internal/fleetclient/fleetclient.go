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

// Package fleetclient builds the client of the hub API server, and reads the hub's Results through it in pages, for the
// hub's manager and for vexplain-mcp. It lives apart from both, so that neither imports the other's packages for it.
package fleetclient

import (
	"context"
	"slices"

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

// pageSize is the most Results that one list of ListResults reads.
const pageSize = 500

// ListResults lists the hub's Results that opts select, in pages, and hands each page to f as it comes. The hub API
// server builds the reply to a list without a limit whole in its memory, so that a playbook's results on a fleet are
// read only in pages, and folded into what the caller keeps of them.
func ListResults(ctx context.Context, r client.Reader, f func([]fleetv1alpha1.Result), opts ...client.ListOption) error {
	var next string
	for {
		var page fleetv1alpha1.ResultList
		if err := r.List(ctx, &page, append(slices.Clip(opts), client.Limit(pageSize), client.Continue(next))...); err != nil {
			return err
		}
		f(page.Items)
		if next = page.Continue; next == "" {
			return nil
		}
	}
}
