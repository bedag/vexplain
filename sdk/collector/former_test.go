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
	"google.golang.org/grpc"

	collectorv1beta1 "github.com/bedag/vexplain/sdk/api/collector/v1beta1"
	"github.com/bedag/vexplain/sdk/collector"
)

func TestACollectorAnswersUnderTheFormerNamesToo(t *testing.T) {
	s := serve(t, &fakeCollector{caps: capabilities(), watch: func(_ context.Context, _ collector.WatchRequest,
		sink collector.Sink) error {
		return sink.Synced()
	}})

	versions := []string{"v1beta1", "v1alpha2"}
	for _, version := range versions {
		services := "/vexplain.collector." + version + "."
		info := &collectorv1beta1.GetInfoResponse{}
		require.NoError(t, s.conn.Invoke(callContext(t), services+"Identity/GetInfo",
			&collectorv1beta1.GetInfoRequest{}, info), version)
		require.Equal(t, collectorName, info.GetName(), version)
		require.Equal(t, versions, info.GetApiVersions(), version)

		stream, err := s.conn.NewStream(callContext(t), &grpc.StreamDesc{ServerStreams: true}, services+"Evidence/Watch")
		require.NoError(t, err, version)
		require.NoError(t, stream.SendMsg(watchRequest(collectorv1beta1.Role_ROLE_SPOKE)), version)
		require.NoError(t, stream.CloseSend(), version)
		items, err := receiveAll(&grpc.GenericClientStream[collectorv1beta1.WatchRequest, collectorv1beta1.WatchResponse]{
			ClientStream: stream,
		})
		require.NoError(t, err, version)
		require.Len(t, items, 1, version)
		require.True(t, items[0].GetEvent().GetInitialEventsEnd(), version)
	}

	metrics := scrape(t, s.health)
	require.Contains(t, metrics, `vexplain_collector_requests_total{cluster="",code="OK",method="GetInfo"} 2`)
	// The interceptor of a stream sees the name that was called, and that of a unary call always the new one.
	require.Contains(t, metrics, `vexplain_collector_requests_total{cluster="cluster-a",code="OK",method="Watch"} 2`)
}
