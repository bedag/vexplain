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

package records

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"

	clusterv1alpha1 "github.com/bedag/vexplain/api/cluster/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/sdk/collector"
)

// The annotations of a stored record.
const (
	// AnnotationDigest is the SHA-256 of a record's fields but its time, in hex.
	AnnotationDigest = "vexplain.bedag.ch/digest"
	// AnnotationInputs is on an answer: the digest of the inputs it was asked with.
	AnnotationInputs = "vexplain.bedag.ch/inputs"
	// AnnotationFeeds is on an answer: name=version of each feed it was computed with, sorted, comma-separated.
	AnnotationFeeds = "vexplain.bedag.ch/feeds"
	// AnnotationFeedsBuilt is on an answer: when the oldest of the feeds was built that it was computed with, in
	// RFC 3339. An answer lacks it when none of them says when.
	AnnotationFeedsBuilt = "vexplain.bedag.ch/feeds-built"
	// AnnotationAnswer is on each record of an answer: type=digest of each record of the answer, sorted by type,
	// comma-separated, so that an answer of which a record went, or was replaced by one of another answer, reads as
	// missing.
	AnnotationAnswer = "vexplain.bedag.ch/answer"
)

func malformed(format string, args ...any) error {
	return &collector.Refusal{Reason: collector.ReasonMalformed, Message: fmt.Sprintf(format, args...)}
}

// ClusterEvidence returns r from source as a spoke stores it: identified, its data in data up to
// collector.CompressAbove and gzipped in binaryData above, and the digest annotation.
func ClusterEvidence(r collector.Record, source string) (*clusterv1alpha1.SpokeEvidence, error) {
	if r.Subject.Cluster != "" {
		return nil, malformed("a spoke's record is about its own cluster, and the subject names %q", r.Subject.Cluster)
	}
	e := &clusterv1alpha1.SpokeEvidence{
		Type: r.Type, Source: source, Time: metav1.NewTime(r.Time), CoveragePercent: r.CoveragePercent,
		Subject: clusterRef(r.Subject),
	}
	for _, res := range r.Resources {
		if res.Cluster != "" {
			return nil, malformed("a spoke's record is about its own cluster, and a resource names %q", res.Cluster)
		}
		e.Resources = append(e.Resources, clusterRef(res))
	}
	raw, binary, err := dataOf(r.Data)
	if err != nil {
		return nil, err
	}
	e.Data = raw
	if binary != nil {
		enc := clusterv1alpha1.DataContentEncodingGzip
		e.BinaryData, e.DataContentEncoding = binary, &enc
	}
	e.Identify()
	e.Annotations = map[string]string{AnnotationDigest: Digest(r)}
	return e, nil
}

// FleetEvidence returns r as the hub stores it; cluster is "" for what the hub produces.
func FleetEvidence(r collector.Record, source, cluster string) (*fleetv1alpha1.HubEvidence, error) {
	e := &fleetv1alpha1.HubEvidence{
		Type: r.Type, Source: source, Time: metav1.NewTime(r.Time), CoveragePercent: r.CoveragePercent,
		Subject: fleetRef(r.Subject),
	}
	if cluster != "" {
		e.Cluster = &cluster
	}
	for _, res := range r.Resources {
		e.Resources = append(e.Resources, fleetRef(res))
	}
	raw, binary, err := dataOf(r.Data)
	if err != nil {
		return nil, err
	}
	e.Data = raw
	if binary != nil {
		enc := fleetv1alpha1.DataContentEncodingGzip
		e.BinaryData, e.DataContentEncoding = binary, &enc
	}
	e.Identify()
	e.Annotations = map[string]string{AnnotationDigest: Digest(r)}
	return e, nil
}

// Digest is the hex SHA-256 of a record's type, subject, resources, coverage and data as received: never its time,
// so that a record observed again unchanged writes nothing.
func Digest(r collector.Record) string {
	head, _ := json.Marshal(struct { // strings and refs of strings cannot fail to marshal
		Type      string
		Subject   collector.Ref
		Resources []collector.Ref
		Coverage  *int32
	}{r.Type, r.Subject, r.Resources, r.CoveragePercent})
	h := sha256.New()
	h.Write(head)
	h.Write(r.Data)
	return hex.EncodeToString(h.Sum(nil))
}

// dataOf returns data as the plain form, or gzipped above collector.CompressAbove.
func dataOf(data json.RawMessage) (runtime.RawExtension, []byte, error) {
	if len(data) <= collector.CompressAbove {
		return runtime.RawExtension{Raw: data}, nil, nil
	}
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	if _, err := zw.Write(data); err != nil {
		return runtime.RawExtension{}, nil, err
	}
	if err := zw.Close(); err != nil {
		return runtime.RawExtension{}, nil, err
	}
	return runtime.RawExtension{}, b.Bytes(), nil
}

func ptr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func clusterRef(r collector.Ref) clusterv1alpha1.ObjectRef {
	return clusterv1alpha1.ObjectRef{Group: ptr(r.Group), Kind: r.Kind, Namespace: ptr(r.Namespace), Name: r.Name}
}

func fleetRef(r collector.Ref) fleetv1alpha1.ObjectRef {
	return fleetv1alpha1.ObjectRef{
		Cluster: ptr(r.Cluster), Group: ptr(r.Group), Kind: r.Kind, Namespace: ptr(r.Namespace), Name: r.Name,
	}
}
