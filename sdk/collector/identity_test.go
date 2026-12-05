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

package collector_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"k8s.io/apimachinery/pkg/runtime/schema"

	collectorv1alpha2 "github.com/bedag/vexplain/sdk/api/collector/v1alpha2"
	"github.com/bedag/vexplain/sdk/collector"
)

func TestGetInfoSpeaksV1alpha2AndListsTheFeeds(t *testing.T) {
	built := time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)
	feeds := []collector.Feed{
		{Name: "vulnerability-db", Version: "7", BuiltTime: built}, {Name: "advisories", Version: "x"},
	}
	s := serve(t, &fakeCollector{caps: capabilities(), feeds: feeds})

	info, err := s.identityClient().GetInfo(callContext(t), &collectorv1alpha2.GetInfoRequest{})
	require.NoError(t, err)
	require.Equal(t, collectorName, info.GetName())
	require.Equal(t, collectorVersion, info.GetVersion())
	require.Equal(t, []string{"v1alpha2"}, info.GetApiVersions())
	require.Equal(t, "v1alpha2", collector.APIVersion)
	require.Len(t, info.GetFeeds(), 2)
	require.Equal(t, "vulnerability-db", info.GetFeeds()[0].GetName())
	require.Equal(t, "7", info.GetFeeds()[0].GetVersion())
	require.True(t, info.GetFeeds()[0].GetBuiltTime().AsTime().Equal(built))
	require.Nil(t, info.GetFeeds()[1].GetBuiltTime(), "a zero time is no time")
}

func TestCapabilitiesRoundTripTheWire(t *testing.T) {
	caps := capabilities()
	caps.Kinds = append(caps.Kinds, collector.Kind{
		GroupKind: schema.GroupKind{Kind: "Image", Group: "example.com"}, Key: "digest", Scope: collector.KindScopeCluster,
	})
	caps.Produces = append(caps.Produces, collector.EvidenceType{
		Type:      "com.example.exposure.v1alpha1",
		Subjects:  []schema.GroupKind{deployment, {Group: groupApps, Kind: kindStatefulSet}},
		Resources: []schema.GroupKind{{Kind: "Service"}},
	})
	caps.Operations = append(caps.Operations, collector.Operation{
		Name: "expose", Subject: deployment, Produces: []string{"com.example.exposure.v1alpha1"},
		When: collector.WhenEverySubject,
	})

	got, err := collector.CapabilitiesOf(caps.Proto())
	require.NoError(t, err)
	require.Equal(t, caps, got)

	// The wire carries the declaration as the server holds it.
	s := serve(t, &fakeCollector{caps: caps})
	resp, err := s.identityClient().GetCapabilities(callContext(t), &collectorv1alpha2.GetCapabilitiesRequest{})
	require.NoError(t, err)
	require.True(t, proto.Equal(caps.Proto(), resp))
}

func TestCapabilitiesOfRefusesWhatCheckCapabilitiesRefuses(t *testing.T) {
	caps := capabilities()
	caps.Produces[0].Subjects = nil

	_, err := collector.CapabilitiesOf(caps.Proto())
	require.ErrorContains(t, err, "no subjects")
}

func TestServeRefusesCapabilitiesThatContradictThemselves(t *testing.T) {
	// Each case changes one thing of capabilities that Serve takes.
	tests := map[string]func(caps *collector.Capabilities){
		"a role that isn't a role":    func(caps *collector.Capabilities) { caps.Roles = append(caps.Roles, 7) },
		"a type without subjects":     func(caps *collector.Capabilities) { caps.Produces[0].Subjects = nil },
		"a maxAge of 10 seconds":      func(caps *collector.Capabilities) { caps.Produces[0].MaxAge = 10 * time.Second },
		"an operation without a name": func(caps *collector.Capabilities) { caps.Operations[0].Name = "" },
		"a schema that doesn't compile": func(caps *collector.Capabilities) {
			caps.Produces[0].Schema = []byte(`{"type": "nope"}`)
		},
	}
	for name, change := range tests {
		t.Run(name, func(t *testing.T) {
			caps := capabilities()
			change(&caps)
			requireRefused(t, &fakeCollector{caps: caps},
				collector.Options{GRPCAddress: freeAddress(t), HealthAddress: freeAddress(t), Insecure: true})
		})
	}
}

func TestGetCapabilitiesOfACollectorThatDeclaresNothing(t *testing.T) {
	s := serve(t, plainCollector{})

	got, err := s.identityClient().GetCapabilities(callContext(t), &collectorv1alpha2.GetCapabilitiesRequest{})
	require.NoError(t, err)
	require.Truef(t, proto.Equal(&collectorv1alpha2.GetCapabilitiesResponse{}, got), "got %v", got)
}
