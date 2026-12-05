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
	"bytes"
	"compress/gzip"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	collectorv1alpha2 "github.com/bedag/vexplain/sdk/api/collector/v1alpha2"
	"github.com/bedag/vexplain/sdk/collector"
)

// helloRecord is a record of typeHello about a Deployment, with data of the given size in bytes.
func helloRecord(size int) collector.Record {
	const frame = `{"greeting":""}`
	return collector.Record{
		Type:      typeHello,
		Subject:   collector.Ref{Group: groupApps, Kind: kindDeployment, Namespace: teamA, Name: "web"},
		Resources: []collector.Ref{{Kind: kindPod, Namespace: teamA, Name: "web-0"}},
		Time:      time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC),
		Data:      []byte(`{"greeting":"` + strings.Repeat("x", size-len(frame)) + `"}`),
	}
}

func TestProtoGzipsDataAboveTheThreshold(t *testing.T) {
	tests := map[string]struct {
		size     int
		encoding string
	}{
		"exactly 64 KiB stays plain":   {size: collector.CompressAbove, encoding: ""},
		"64 KiB and a byte is gzipped": {size: collector.CompressAbove + 1, encoding: encodingGzip},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			record := helloRecord(tc.size)
			require.Len(t, record.Data, tc.size)

			p, err := record.Proto()
			require.NoError(t, err)
			require.Equal(t, tc.encoding, p.GetDataContentEncoding())
			if tc.encoding == "" {
				require.Equal(t, []byte(record.Data), p.GetData())
			} else {
				require.Less(t, len(p.GetData()), tc.size)
			}

			got, err := collector.RecordOf(p)
			require.NoError(t, err)
			require.Equal(t, record, got)
		})
	}
}

// gzipOf is the gzip of data.
func gzipOf(t *testing.T, data io.Reader) []byte {
	t.Helper()
	var out bytes.Buffer
	zw, err := gzip.NewWriterLevel(&out, gzip.BestSpeed)
	require.NoError(t, err)
	_, err = io.Copy(zw, data)
	require.NoError(t, err)
	require.NoError(t, zw.Close())
	return out.Bytes()
}

// spaces is a reader of n spaces.
type spaces struct{ n int64 }

func (s *spaces) Read(p []byte) (int, error) {
	if s.n == 0 {
		return 0, io.EOF
	}
	n := min(int64(len(p)), s.n)
	for i := range n {
		p[i] = ' '
	}
	s.n -= n
	return int(n), nil
}

// counting counts the bytes that were read from r.
type counting struct {
	r io.Reader
	n int64
}

func (c *counting) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// hugeData is the start of an object, and spaces, up to 65 MiB.
func hugeData() io.Reader {
	return io.MultiReader(strings.NewReader(`{"a":"`), &spaces{n: 65 << 20})
}

func TestRecordOfStopsDecodingAtTheCap(t *testing.T) {
	p := &collectorv1alpha2.Record{
		Type: typeHello, Time: timestamppb.Now(), DataContentEncoding: "gzip", Data: gzipOf(t, hugeData()),
	}

	_, err := collector.RecordOf(p)
	var refusal *collector.Refusal
	require.ErrorAs(t, err, &refusal)
	require.Equal(t, collector.ReasonTooLarge, refusal.Reason)

	// The read that RecordOf makes goes no further than one byte past the cap, however much the
	// gzip holds.
	source := &counting{r: hugeData()}
	_, err = collector.ReadCapped(source)
	require.ErrorAs(t, err, &refusal)
	require.Equal(t, collector.ReasonTooLarge, refusal.Reason)
	require.Equal(t, int64(collector.MaxDataBytes)+1, source.n)
}

func TestRecordOfRefusesAnUnknownEncodingAndASource(t *testing.T) {
	p, err := helloRecord(100).Proto()
	require.NoError(t, err)

	br := proto.Clone(p).(*collectorv1alpha2.Record)
	br.DataContentEncoding = "br"
	_, err = collector.RecordOf(br)
	var refusal *collector.Refusal
	require.ErrorAs(t, err, &refusal)
	require.Equal(t, collector.ReasonMalformed, refusal.Reason)

	broken := proto.Clone(p).(*collectorv1alpha2.Record)
	broken.DataContentEncoding, broken.Data = "gzip", []byte("not gzip")
	_, err = collector.RecordOf(broken)
	require.ErrorAs(t, err, &refusal)
	require.Equal(t, collector.ReasonMalformed, refusal.Reason)

	fromVexplain := proto.Clone(p).(*collectorv1alpha2.Record)
	fromVexplain.Source, fromVexplain.Cluster = "scanner", clusterA
	_, err = collector.RecordOf(fromVexplain)
	require.ErrorAs(t, err, &refusal)
	require.Equal(t, collector.ReasonSourceSet, refusal.Reason)

	input, err := collector.InputOf(fromVexplain)
	require.NoError(t, err)
	require.Equal(t, "scanner", input.Source)
	require.Equal(t, clusterA, input.Cluster)
	require.Equal(t, helloRecord(100), input.Record)
}

func TestRecordKeepsCoverageAndAnUnsetTime(t *testing.T) {
	coverage := int32(80)
	record := helloRecord(100)
	record.CoveragePercent = &coverage
	record.Time = time.Time{}

	p, err := record.Proto()
	require.NoError(t, err)
	require.Nil(t, p.GetTime())
	got, err := collector.RecordOf(p)
	require.NoError(t, err)
	require.Equal(t, record, got)
}

func TestRecordLimitFollowsTheRole(t *testing.T) {
	require.Equal(t, 32<<20, collector.RecordLimit(collector.RoleSpoke))
	require.Equal(t, 50<<20, collector.RecordLimit(collector.RoleHub))
}
