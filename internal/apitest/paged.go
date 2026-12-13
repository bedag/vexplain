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
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
)

// Paged returns c, whose lists of Results and of HubEvidence fail unless they carry a limit: the hub API server builds
// the reply to a list without one whole in its memory, however many objects the hub holds.
func Paged(c client.WithWatch) client.WithWatch {
	return interceptor.NewClient(c, interceptor.Funcs{
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			switch list.(type) {
			case *fleetv1alpha1.ResultList, *fleetv1alpha1.HubEvidenceList:
				if (&client.ListOptions{}).ApplyOptions(opts).Limit <= 0 {
					return fmt.Errorf("a list of %T without a limit", list)
				}
			}
			return c.List(ctx, list, opts...)
		},
	})
}
