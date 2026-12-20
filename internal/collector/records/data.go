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

// Package records reads what the API servers store of a record.
package records

import (
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"

	"k8s.io/apimachinery/pkg/runtime"

	"github.com/bedag/vexplain/sdk/collector"
)

// Data returns the JSON of a stored record's data: data as it is, or binaryData gunzipped, at most
// collector.MaxDataBytes. encoding is the record's dataContentEncoding, "" when absent.
func Data(data runtime.RawExtension, binaryData []byte, encoding string) ([]byte, error) {
	if len(binaryData) == 0 {
		return data.Raw, nil // no copy: callers only read it
	}
	r, err := Open(data, binaryData, encoding)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

// Open returns the JSON of a stored record's data as a stream, as Data reads it: a read fails once more than
// collector.MaxDataBytes come out of it.
func Open(data runtime.RawExtension, binaryData []byte, encoding string) (io.Reader, error) {
	if len(binaryData) == 0 {
		return bytes.NewReader(data.Raw), nil
	}
	if encoding != "gzip" {
		return nil, fmt.Errorf("the data content encoding %q is not gzip", encoding)
	}
	zr, err := gzip.NewReader(bytes.NewReader(binaryData))
	if err != nil {
		return nil, fmt.Errorf("the binary data isn't gzip: %w", err)
	}
	return &capped{r: zr}, nil
}

// capped reads a gzip stream, and fails past the most that a record holds.
type capped struct {
	r io.Reader
	n int64
}

func (c *capped) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	switch {
	case c.n > collector.MaxDataBytes:
		return n, errors.New("the binary data decodes to more than the most that a record holds")
	case err != nil && !errors.Is(err, io.EOF):
		return n, fmt.Errorf("the binary data doesn't decode: %w", err)
	}
	return n, err
}
