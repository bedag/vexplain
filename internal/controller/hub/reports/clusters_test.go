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
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	"github.com/bedag/vexplain/internal/settings"
)

func TestLocalIsTheOperatorConfigsCluster(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, configv1alpha1.AddToScheme(scheme))
	c := fake.NewClientBuilder().Build() // the cluster's API, which Local only hands on

	clients, err := Local{Settings: fake.NewClientBuilder().WithScheme(scheme).Build(), Client: c}.Clients(t.Context())
	require.NoError(t, err)
	require.Equal(t, map[string]client.Client{"local": c}, clients, "no OperatorConfig")

	named := fake.NewClientBuilder().WithScheme(scheme).WithObjects(&configv1alpha1.OperatorConfig{
		ObjectMeta: metav1.ObjectMeta{Name: settings.ConfigName},
		Spec:       configv1alpha1.OperatorConfigSpec{ClusterName: ptr.To(clusterA)},
	}).Build()
	clients, err = Local{Settings: named, Client: c}.Clients(t.Context())
	require.NoError(t, err)
	require.Equal(t, map[string]client.Client{clusterA: c}, clients)

	failure := errors.New("the API server is gone")
	failing := fake.NewClientBuilder().WithScheme(scheme).WithInterceptorFuncs(interceptor.Funcs{
		Get: func(context.Context, client.WithWatch, client.ObjectKey, client.Object, ...client.GetOption) error {
			return failure
		},
	}).Build()
	_, err = Local{Settings: failing, Client: c}.Clients(t.Context())
	require.ErrorIs(t, err, failure)
}
