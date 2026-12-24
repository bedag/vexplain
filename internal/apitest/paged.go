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

package apitest

import (
	"context"
	"fmt"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
)

// Paged returns c, whose lists of the hub API server's kinds fail unless they carry a limit, lists of metadata
// included: the hub API server answers a list without one only when it fits in one page of its own, however many
// objects the hub holds.
func Paged(c client.WithWatch) client.WithWatch {
	return interceptor.NewClient(c, interceptor.Funcs{
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			gvk, err := apiutil.GVKForObject(list, c.Scheme())
			if err == nil && gvk.Group == fleetv1alpha1.SchemeGroupVersion.Group &&
				(&client.ListOptions{}).ApplyOptions(opts).Limit <= 0 {
				return fmt.Errorf("a list of %s without a limit", gvk.Kind)
			}
			return c.List(ctx, list, opts...)
		},
	})
}
