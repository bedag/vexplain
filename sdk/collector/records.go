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

package collector

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"
	"k8s.io/apimachinery/pkg/runtime/schema"

	collectorv1alpha2 "github.com/bedag/vexplain/sdk/api/collector/v1alpha2"
)

const (
	// CompressAbove is the size of data above which Record.Proto gzips it.
	CompressAbove = 64 << 10
	// MaxMessageSize is the most bytes that a message of the collector API holds, both ways. gRPC's
	// default allows 4 MiB. A receiver counts a message once it is decompressed, so a record whose
	// message is larger is lost, however well it compresses.
	MaxMessageSize = 50 << 20
	// MaxDataBytes is the most that a record's data decodes to: what one engine run can hold.
	MaxDataBytes = 64 << 20
)

const (
	spokeRecordLimit = 32 << 20
	hubRecordLimit   = 50 << 20
)

// RecordLimit is the most bytes that a record may take after compression: 32 MiB for a spoke, and
// 50 MiB for the hub.
func RecordLimit(r Role) int {
	if r == RoleHub {
		return hubRecordLimit
	}
	return spokeRecordLimit
}

// Ref names one subject or resource. Cluster is set on the hub, and left out by a collector in a
// cluster.
type Ref struct{ Cluster, Group, Kind, Namespace, Name string }

// GroupKind is the kind of the object that r names.
func (r Ref) GroupKind() schema.GroupKind { return schema.GroupKind{Group: r.Group, Kind: r.Kind} }

// Record is the current state of one fact: one type, about one subject, from one collector. A newer
// record of the same type, subject and source replaces it.
//
// CoveragePercent is how much of the subject the collector looked at, from 0 to 100, and nil means
// unknown: a type that lists findings sets it, since vexplain counts a findings source without it as
// 0, and a type whose facts have no partial form leaves it nil. Data is JSON, as the type's schema
// describes.
type Record struct {
	Type            string
	Subject         Ref
	Resources       []Ref
	Time            time.Time
	CoveragePercent *int32
	Data            json.RawMessage
}

// Input is an input of an operation, as vexplain holds it: a record with the Collector that
// delivered it, and the cluster that it comes from, which is "" for what the hub produces.
type Input struct {
	Record
	Source, Cluster string
}

// Proto is the record as the wire carries it. It gzips data above CompressAbove.
func (r Record) Proto() (*collectorv1alpha2.Record, error) {
	p := &collectorv1alpha2.Record{
		Type:            r.Type,
		Subject:         refProto(r.Subject),
		CoveragePercent: r.CoveragePercent,
		Data:            r.Data,
	}
	if !r.Time.IsZero() {
		p.Time = timestamppb.New(r.Time)
	}
	for _, resource := range r.Resources {
		p.Resources = append(p.Resources, refProto(resource))
	}
	if len(r.Data) > CompressAbove {
		var zipped bytes.Buffer
		zw := gzip.NewWriter(&zipped)
		if _, err := zw.Write(r.Data); err != nil {
			return nil, err
		}
		if err := zw.Close(); err != nil {
			return nil, err
		}
		p.Data, p.DataContentEncoding = zipped.Bytes(), "gzip"
	}
	return p, nil
}

// RecordOf decodes a record that a collector sent. It refuses, with a *Refusal, a set source, which
// only vexplain sets (InputOf takes it), an encoding other than "" and "gzip", and gzipped data
// that decodes past MaxDataBytes.
func RecordOf(p *collectorv1alpha2.Record) (Record, error) {
	if p.GetSource() != "" {
		return Record{}, &Refusal{Reason: ReasonSourceSet, Message: "a collector leaves the source of a record out"}
	}
	return decode(p)
}

// InputOf decodes a record that vexplain sends as an input of an operation, with its source and
// cluster.
func InputOf(p *collectorv1alpha2.Record) (Input, error) {
	record, err := decode(p)
	if err != nil {
		return Input{}, err
	}
	return Input{Record: record, Source: p.GetSource(), Cluster: p.GetCluster()}, nil
}

func decode(p *collectorv1alpha2.Record) (Record, error) {
	r := Record{
		Type:            p.GetType(),
		Subject:         refOf(p.GetSubject()),
		CoveragePercent: p.CoveragePercent,
		Data:            p.GetData(),
	}
	if p.GetTime() != nil {
		r.Time = p.GetTime().AsTime()
	}
	for _, resource := range p.GetResources() {
		r.Resources = append(r.Resources, refOf(resource))
	}
	switch p.GetDataContentEncoding() {
	case "":
	case "gzip":
		zr, err := gzip.NewReader(bytes.NewReader(p.GetData()))
		if err != nil {
			return Record{}, &Refusal{Reason: ReasonMalformed, Message: "the data isn't gzip"}
		}
		if r.Data, err = readCapped(zr); err != nil {
			return Record{}, err
		}
	default:
		return Record{}, &Refusal{Reason: ReasonMalformed, Message: "the data content encoding is neither empty nor gzip"}
	}
	return r, nil
}

// readCapped reads decoded data to its end, and no further than MaxDataBytes + 1 bytes.
func readCapped(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxDataBytes+1))
	switch {
	case err != nil:
		return nil, &Refusal{Reason: ReasonMalformed, Message: "the gzipped data doesn't decode"}
	case len(data) > MaxDataBytes:
		return nil, &Refusal{Reason: ReasonTooLarge, Message: "the data decodes to more than the most that a record holds"}
	}
	return data, nil
}

func refProto(r Ref) *collectorv1alpha2.ObjectReference {
	return &collectorv1alpha2.ObjectReference{
		Cluster: r.Cluster, Group: r.Group, Kind: r.Kind, Namespace: r.Namespace, Name: r.Name,
	}
}

func refOf(p *collectorv1alpha2.ObjectReference) Ref {
	return Ref{
		Cluster: p.GetCluster(), Group: p.GetGroup(), Kind: p.GetKind(), Namespace: p.GetNamespace(), Name: p.GetName(),
	}
}
