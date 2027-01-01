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

	collectorv1beta1 "github.com/bedag/vexplain/sdk/api/collector/v1beta1"
	"github.com/bedag/vexplain/sdk/collector"
)

func TestGetInfoSpeaksV1beta1AndListsTheFeeds(t *testing.T) {
	built := time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)
	feeds := []collector.Feed{
		{Name: "vulnerability-db", Version: "7", BuiltTime: built}, {Name: "advisories", Version: "x"},
	}
	s := serve(t, &fakeCollector{caps: capabilities(), feeds: feeds})

	info, err := s.identityClient().GetInfo(callContext(t), &collectorv1beta1.GetInfoRequest{})
	require.NoError(t, err)
	require.Equal(t, collectorName, info.GetName())
	require.Equal(t, collectorVersion, info.GetVersion())
	require.Equal(t, []string{"v1beta1", "v1alpha2"}, info.GetApiVersions())
	require.Equal(t, "v1beta1", collector.APIVersion)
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
	resp, err := s.identityClient().GetCapabilities(callContext(t), &collectorv1beta1.GetCapabilitiesRequest{})
	require.NoError(t, err)
	require.True(t, proto.Equal(caps.Proto(), resp))
}

func TestCapabilitiesOfRefusesWhatCheckCapabilitiesRefuses(t *testing.T) {
	caps := capabilities()
	caps.Produces[0].Subjects = nil

	_, err := collector.CapabilitiesOf(caps.Proto())
	require.ErrorContains(t, err, "no subjects")
}

func TestGetCapabilitiesOfACollectorThatDeclaresNothing(t *testing.T) {
	s := serve(t, plainCollector{})

	got, err := s.identityClient().GetCapabilities(callContext(t), &collectorv1beta1.GetCapabilitiesRequest{})
	require.NoError(t, err)
	require.Truef(t, proto.Equal(&collectorv1beta1.GetCapabilitiesResponse{}, got), "got %v", got)
}
