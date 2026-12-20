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

package records_test

import (
	"bytes"
	"compress/gzip"
	"io"
	"testing"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/runtime"

	"github.com/bedag/vexplain/internal/collector/records"
	"github.com/bedag/vexplain/sdk/collector"
)

func gz(t *testing.T, data []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	_, err := zw.Write(data)
	require.NoError(t, err)
	require.NoError(t, zw.Close())
	return b.Bytes()
}

func TestDataReadsBothForms(t *testing.T) {
	got, err := records.Data(runtime.RawExtension{Raw: []byte(`{"a":1}`)}, nil, "")
	require.NoError(t, err)
	require.JSONEq(t, `{"a":1}`, string(got))

	got, err = records.Data(runtime.RawExtension{}, gz(t, []byte(`{"a":1}`)), "gzip")
	require.NoError(t, err)
	require.Equal(t, `{"a":1}`, string(got))

	_, err = records.Data(runtime.RawExtension{}, gz(t, []byte(`{"a":1}`)), "zstd")
	require.Error(t, err)

	_, err = records.Data(runtime.RawExtension{}, []byte("not gzip"), "gzip")
	require.Error(t, err)

	// zeros compress to a few KiB: the cap, not the input, is what refuses this.
	atCap := bytes.Repeat([]byte{' '}, collector.MaxDataBytes)
	got, err = records.Data(runtime.RawExtension{}, gz(t, atCap), "gzip")
	require.NoError(t, err)
	require.Len(t, got, collector.MaxDataBytes)
	_, err = records.Data(runtime.RawExtension{}, gz(t, append(atCap, ' ')), "gzip")
	require.ErrorContains(t, err, "more than")
}

func TestOpenReadsAStream(t *testing.T) {
	r, err := records.Open(runtime.RawExtension{Raw: []byte(`{"a":1}`)}, nil, "")
	require.NoError(t, err)
	got, err := io.ReadAll(r)
	require.NoError(t, err)
	require.Equal(t, `{"a":1}`, string(got))

	_, err = records.Open(runtime.RawExtension{}, []byte("not gzip"), "gzip")
	require.Error(t, err)
	_, err = records.Open(runtime.RawExtension{}, gz(t, []byte(`{"a":1}`)), "zstd")
	require.Error(t, err)

	// A gzip cut short is an error of the stream, once it is read.
	whole := gz(t, bytes.Repeat([]byte(`{"a":1}`), 1000))
	r, err = records.Open(runtime.RawExtension{}, whole[:len(whole)/2], "gzip")
	require.NoError(t, err)
	_, err = io.Copy(io.Discard, r)
	require.Error(t, err)

	atCap := bytes.Repeat([]byte{' '}, collector.MaxDataBytes)
	r, err = records.Open(runtime.RawExtension{}, gz(t, atCap), "gzip")
	require.NoError(t, err)
	n, err := io.Copy(io.Discard, r)
	require.NoError(t, err)
	require.Equal(t, int64(collector.MaxDataBytes), n)
	r, err = records.Open(runtime.RawExtension{}, gz(t, append(atCap, ' ')), "gzip")
	require.NoError(t, err)
	_, err = io.Copy(io.Discard, r)
	require.ErrorContains(t, err, "more than")
}
