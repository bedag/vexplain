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
	"testing"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	toolscache "k8s.io/client-go/tools/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/bedag/vexplain/internal/fleetclient"
)

// Once the first list took more than one page, client-go lists again with a limit at the version it knows, and a list
// of exactly that version would never tell the worker what its watch missed.
func TestTheNamespacesAreListedAgainAtLeastAsNew(t *testing.T) {
	var asked *metav1.ListOptions
	n := &namespaces{kube: interceptor.NewClient(fake.NewClientBuilder().Build(), interceptor.Funcs{
		List: func(_ context.Context, _ client.WithWatch, _ client.ObjectList, opts ...client.ListOption) error {
			asked = new(client.ListOptions).ApplyOptions(opts).AsListOptions()
			return nil
		},
	})}

	_, err := toolscache.ToListerWatcherWithContext(n.listWatch()).ListWithContext(t.Context(),
		metav1.ListOptions{ResourceVersion: "7", Limit: fleetclient.PageSize})

	require.NoError(t, err)
	require.Equal(t, &metav1.ListOptions{ResourceVersion: "7", Limit: fleetclient.PageSize,
		ResourceVersionMatch: metav1.ResourceVersionMatchNotOlderThan}, asked)
}
