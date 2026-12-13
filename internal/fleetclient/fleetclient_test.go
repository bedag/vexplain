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

package fleetclient

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/apiserver/server"
	"github.com/bedag/vexplain/internal/apiserver/server/servertest"
	"github.com/bedag/vexplain/internal/apiserver/store"
	"github.com/bedag/vexplain/internal/apitest"
)

// ListResults reads a playbook's results in pages, and hands each page on as it comes: one more result than a page
// holds takes two.
func TestListResultsReadsInPages(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, fleetv1alpha1.AddToScheme(scheme))
	c, err := client.NewWithWatch(servertest.Start(t, server.ModeHub, store.NewMemory(store.Options{History: 100, Buffer: 100})),
		client.Options{Scheme: scheme})
	require.NoError(t, err)
	image := fleetv1alpha1.ObjectRef{Group: ptr.To("vexplain.bedag.ch"), Kind: "Image", Name: "sha256:aa11"}
	want := make([]string, pageSize+1)
	for i := range want {
		r := fleetv1alpha1.Result{
			Playbook: "cves", Subject: image, Finding: map[string]string{"vulnerabilityID": fmt.Sprintf("CVE-2026-%05d", i)},
			Resource: fleetv1alpha1.ObjectRef{Cluster: ptr.To("cluster-a"), Group: ptr.To("apps"), Kind: "Deployment",
				Namespace: ptr.To("team-a"), Name: "shop"},
			Outcome: fleetv1alpha1.OutcomeWarn, Time: metav1.NewTime(time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC)),
		}
		r.Name, r.Labels = fleetv1alpha1.ResultName(r.Playbook, r.Subject, r.Finding, r.Resource), r.DerivedLabels()
		require.NoError(t, c.Create(t.Context(), &r))
		want[i] = r.Name
	}

	var pages []int
	var got []string
	require.NoError(t, ListResults(t.Context(), apitest.Paged(c), func(page []fleetv1alpha1.Result) {
		pages = append(pages, len(page))
		for _, r := range page {
			got = append(got, r.Name)
		}
	}, client.MatchingLabels{fleetv1alpha1.LabelPlaybook: "cves"}))
	require.Equal(t, []int{pageSize, 1}, pages)
	require.ElementsMatch(t, want, got)
}
