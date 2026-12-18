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

package hub

import (
	"context"
	"fmt"

	"k8s.io/apimachinery/pkg/util/json"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/collector/records"
	"github.com/bedag/vexplain/internal/engine"
	"github.com/bedag/vexplain/internal/playbook"
)

// bodies reads the hub's records through reader, with a Get each.
type bodies struct{ reader client.Reader }

// NewBodies returns what reads the hub's records through reader, the manager's API reader, with a Get each: the
// engine's runs and the collectors' operations read them so.
func NewBodies(reader client.Reader) engine.Bodies { return bodies{reader: reader} }

// Record reads the record of name, and decodes its data as Kubernetes decodes an unstructured object, its integers
// int64: a rule's typed input refuses a float64 in an integer field, which encoding/json would give.
func (b bodies) Record(ctx context.Context, name string) (playbook.Record, bool, error) {
	e, found, err := b.get(ctx, name)
	if !found {
		return playbook.Record{}, false, err
	}
	r := envelope(e)
	raw, err := records.Data(e.Data, e.BinaryData, string(ptr.Deref(e.DataContentEncoding, "")))
	if err != nil {
		return playbook.Record{}, false, fmt.Errorf("read the data of the evidence %s: %w", name, err)
	}
	if err := json.Unmarshal(raw, &r.Data); err != nil {
		return playbook.Record{}, false, fmt.Errorf("decode the data of the evidence %s: %w", name, err)
	}
	return r, true, nil
}

// Envelope reads the record of name, and leaves its data undecoded.
func (b bodies) Envelope(ctx context.Context, name string) (playbook.Record, bool, error) {
	e, found, err := b.get(ctx, name)
	if !found {
		return playbook.Record{}, false, err
	}
	return envelope(e), true, nil
}

// get returns the Evidence of name; false when the hub doesn't hold it, or with the error of a Get that failed.
func (b bodies) get(ctx context.Context, name string) (*fleetv1alpha1.HubEvidence, bool, error) {
	var e fleetv1alpha1.HubEvidence
	if err := b.reader.Get(ctx, client.ObjectKey{Name: name}, &e); err != nil {
		return nil, false, client.IgnoreNotFound(err)
	}
	return &e, true, nil
}

// envelope returns e as a record without its data, with its digest and an answer's stamps alone of its annotations:
// kubectl's last applied configuration of a record written by hand holds its whole data.
func envelope(e *fleetv1alpha1.HubEvidence) playbook.Record {
	resources := make([]playbook.Ref, len(e.Resources))
	for i, r := range e.Resources {
		resources[i] = playbook.RefOf(r)
	}
	return playbook.Record{
		Name:            e.Name,
		Source:          e.Source,
		ResourceVersion: e.ResourceVersion,
		Type:            e.Type,
		Cluster:         ptr.Deref(e.Cluster, ""),
		Time:            e.Time.Time,
		CoveragePercent: e.CoveragePercent,
		Subject:         playbook.RefOf(e.Subject),
		Resources:       resources,
		Annotations:     stamps(e.Annotations),
	}
}

// stamps returns the digest and the stamps among annotations; nil without any.
func stamps(annotations map[string]string) map[string]string {
	var kept map[string]string
	for _, key := range []string{records.AnnotationDigest, records.AnnotationInputs, records.AnnotationFeeds,
		records.AnnotationFeedsBuilt, records.AnnotationAnswer} {
		if v, ok := annotations[key]; ok {
			if kept == nil {
				kept = map[string]string{}
			}
			kept[key] = v
		}
	}
	return kept
}
