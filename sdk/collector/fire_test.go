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
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	collectorv1alpha2 "github.com/bedag/vexplain/sdk/api/collector/v1alpha2"
	"github.com/bedag/vexplain/sdk/collector"
)

func fireRequest(schedule string) *collectorv1alpha2.FireRequest {
	return &collectorv1alpha2.FireRequest{
		Schedule: schedule, Settings: []byte(validSettings),
		Context: &collectorv1alpha2.Context{Cluster: clusterA, OperatorNamespace: operatorNamespace},
	}
}

func TestFireRunsADeclaredSchedule(t *testing.T) {
	var got collector.FireRequest
	s := serve(t, &fakeCollector{caps: capabilities(), fire: func(_ context.Context, req collector.FireRequest) error {
		got = req
		return nil
	}})

	_, err := s.evidenceClient().Fire(callContext(t), fireRequest(scheduleRefresh))
	require.NoError(t, err)
	require.Equal(t, scheduleRefresh, got.Schedule)
	require.JSONEq(t, validSettings, string(got.Settings))
	require.Equal(t, clusterA, got.Context.Cluster)
	require.Equal(t, operatorNamespace, got.Context.OperatorNamespace)
}

func TestFireRefusesAnUndeclaredSchedule(t *testing.T) {
	fired := false
	s := serve(t, &fakeCollector{caps: capabilities(), fire: func(context.Context, collector.FireRequest) error {
		fired = true
		return nil
	}})

	_, err := s.evidenceClient().Fire(callContext(t), fireRequest("unknown"))
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	require.False(t, fired)
}

func TestFireChecksTheSettings(t *testing.T) {
	s := serve(t, &fakeCollector{caps: capabilities()})

	req := fireRequest(scheduleRefresh)
	req.Settings = []byte(`{"greeting": 7}`)
	_, err := s.evidenceClient().Fire(callContext(t), req)
	require.Equal(t, codes.InvalidArgument, status.Code(err))
}

func TestFireReturnsTheFirersError(t *testing.T) {
	s := serve(t, &fakeCollector{caps: capabilities(), fire: func(context.Context, collector.FireRequest) error {
		return status.Error(codes.FailedPrecondition, "not now")
	}})

	_, err := s.evidenceClient().Fire(callContext(t), fireRequest(scheduleRefresh))
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
}
