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

package collectorv1alpha2_test

import (
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	collectorv1alpha2 "github.com/bedag/vexplain/sdk/api/collector/v1alpha2"
)

func find[T any](t *testing.T, name string) T {
	t.Helper()
	d, err := protoregistry.GlobalFiles.FindDescriptorByName(protoreflect.FullName(name))
	require.NoError(t, err)
	got, ok := d.(T)
	require.True(t, ok, name)
	return got
}

// The names are the contract with every collector: they are on the wire, in the gRPC method paths.
func TestServices(t *testing.T) {
	tests := []struct {
		service string
		// methods maps each method's name to whether the server streams its answer. No method of
		// the API streams from the client.
		methods map[string]bool
	}{
		{
			service: "vexplain.collector.v1alpha2.Identity",
			methods: map[string]bool{"GetInfo": false, "GetCapabilities": false, "ValidateSettings": false},
		},
		{
			service: "vexplain.collector.v1alpha2.Evidence",
			methods: map[string]bool{"Watch": true, "Invoke": true, "Fire": false},
		},
	}
	for _, tc := range tests {
		t.Run(tc.service, func(t *testing.T) {
			service := find[protoreflect.ServiceDescriptor](t, tc.service)
			require.Equal(t, len(tc.methods), service.Methods().Len())
			for name, streams := range tc.methods {
				method := service.Methods().ByName(protoreflect.Name(name))
				require.NotNil(t, method, name)
				require.False(t, method.IsStreamingClient(), name)
				require.Equal(t, streams, method.IsStreamingServer(), name)
			}
		})
	}
	require.Equal(t, "/vexplain.collector.v1alpha2.Evidence/Watch", collectorv1alpha2.Evidence_Watch_FullMethodName)
}

// The record keeps CloudEvents' attribute names, and its numbers are on the wire.
func TestTheRecordKeepsItsWireNames(t *testing.T) {
	record := find[protoreflect.MessageDescriptor](t, "vexplain.collector.v1alpha2.Record")
	want := map[protoreflect.FieldNumber]string{
		1: "type", 2: "subject", 3: "resources", 4: "time", 5: "coverage_percent",
		6: "data", 7: "data_content_encoding", 8: "source", 9: "cluster",
	}
	require.Equal(t, len(want), record.Fields().Len())
	for number, name := range want {
		field := record.Fields().ByNumber(number)
		require.NotNil(t, field, name)
		require.Equal(t, protoreflect.Name(name), field.Name())
	}
	require.True(t, record.Fields().ByName("coverage_percent").HasPresence())
}

// A stream works like a Kubernetes watch.
func TestTheStreamSpeaksKubernetesWatch(t *testing.T) {
	events := find[protoreflect.EnumDescriptor](t, "vexplain.collector.v1alpha2.EventType")
	for number, name := range map[protoreflect.EnumNumber]string{
		1: "EVENT_TYPE_ADDED", 2: "EVENT_TYPE_MODIFIED", 3: "EVENT_TYPE_DELETED", 4: "EVENT_TYPE_BOOKMARK",
	} {
		require.Equal(t, protoreflect.Name(name), events.Values().ByNumber(number).Name())
	}

	response := find[protoreflect.MessageDescriptor](t, "vexplain.collector.v1alpha2.WatchResponse")
	item := response.Oneofs().ByName("item")
	require.NotNil(t, item)
	require.Equal(t, 2, item.Fields().Len())
	require.Equal(t, protoreflect.FieldNumber(1), item.Fields().ByName("event").Number())
	require.Equal(t, protoreflect.FieldNumber(2), item.Fields().ByName("feed_change").Number())
}
