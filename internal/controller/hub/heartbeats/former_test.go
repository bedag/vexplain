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

package heartbeats_test

import (
	"testing"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
)

// formerPresenceType is the name that presenceType had before.
const formerPresenceType = "ch.bedag.vexplain.presence.v1alpha1"

// The Collector of a cluster behind the hub names its types by their former names, in what it declares and in the
// maximum ages of its spec. An admin can have written the name of now there already, or not yet, when the collector
// changes: the age counts all the same, or the evidence would stay current for longer than it says.
func TestTheHeartbeatOfAClusterBehindTheHub(t *testing.T) {
	age := func(evidenceType string, seconds int64) configv1alpha1.ProducedTypeOverride {
		return configv1alpha1.ProducedTypeOverride{Type: evidenceType, MaxAgeSeconds: seconds}
	}
	type ages = []configv1alpha1.ProducedTypeOverride
	seconds := ptr.To[int64]
	for name, tc := range map[string]struct {
		declared string
		declares *int64
		set      ages
		want     *int64
	}{
		"both by the former name":            {formerPresenceType, nil, ages{age(formerPresenceType, 600)}, seconds(600)},
		"the spec by the name of now":        {formerPresenceType, nil, ages{age(presenceType, 600)}, seconds(600)},
		"the declaration by the name of now": {presenceType, nil, ages{age(formerPresenceType, 600)}, seconds(600)},
		"a longer age than the declared one": {formerPresenceType, seconds(90), ages{age(presenceType, 600)}, seconds(90)},
		"both names in the spec, short first": {formerPresenceType, nil,
			ages{age(formerPresenceType, 70), age(presenceType, 600)}, seconds(70)},
		"both names in the spec, short second": {formerPresenceType, nil,
			ages{age(formerPresenceType, 600), age(presenceType, 70)}, seconds(70)},
		"no age": {formerPresenceType, nil, nil, nil},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			c := e.collector("workloads", renewed)
			c.Spec.Produces = tc.set
			c.Status.Capabilities.Produces = []configv1alpha1.ProducedType{
				{Type: tc.declared, Subjects: subjects, MaxAgeSeconds: tc.declares}}
			c.Status.Capabilities.Operations = []configv1alpha1.CollectorOperation{{
				Name: "look", Subject: subjects[0], When: configv1alpha1.OperationWhenOnRequest, TimeoutSeconds: 60,
				Produces: []string{tc.declared, otherType},
				Consumes: []configv1alpha1.ConsumedType{
					{Type: "ch.bedag.vexplain.sbom.v1alpha1", OnChange: configv1alpha1.OnChangeAsk}},
			}}
			require.NoError(t, e.collectors.Update(t.Context(), c))
			// The second time, the heartbeat that the hub holds gives the declaration, by the names of now.
			for range 2 {
				e.reconcile("workloads")
				h, err := e.heartbeat(workloadsHeartbeat)
				require.NoError(t, err)
				require.Len(t, h.Declaration.Produces, 1)
				require.Equal(t, presenceType, h.Declaration.Produces[0].Type)
				require.Equal(t, tc.want, h.Declaration.Produces[0].MaxAgeSeconds)
				require.Equal(t, []string{presenceType, otherType}, h.Declaration.Operations[0].Produces)
				require.Equal(t, "ch.bedag.vexplain.sbom.v1", h.Declaration.Operations[0].Consumes[0].Type)
			}
			var after configv1alpha1.Collector
			require.NoError(t, e.collectors.Get(t.Context(), client.ObjectKeyFromObject(c), &after))
			require.Equal(t, c.Status.Capabilities, after.Status.Capabilities, "the Collector stays as it was")
		})
	}

	// While the held declaration stands, by the name of now, a shorter age that is set by the former name counts at once.
	t.Run("an age that is set after the heartbeat", func(t *testing.T) {
		e := newEnv(t)
		c := e.collector("workloads", renewed)
		c.Spec.Produces = nil
		c.Status.Capabilities.Produces = []configv1alpha1.ProducedType{{Type: formerPresenceType, Subjects: subjects}}
		require.NoError(t, e.collectors.Update(t.Context(), c))
		e.reconcile("workloads")
		c.Spec.Produces = ages{age(formerPresenceType, 70)}
		c.Status.Streams[0].RenewTime = metav1.NewTime(renewed)
		require.NoError(t, e.collectors.Update(t.Context(), c))
		e.reconcile("workloads")
		h, err := e.heartbeat(workloadsHeartbeat)
		require.NoError(t, err)
		require.Equal(t, seconds(70), h.Declaration.Produces[0].MaxAgeSeconds)
	})
}
