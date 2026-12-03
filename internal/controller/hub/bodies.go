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
	"github.com/bedag/vexplain/internal/engine"
	"github.com/bedag/vexplain/internal/playbook"
)

// bodies reads the hub's records through reader, with a Get each.
type bodies struct{ reader client.Reader }

func newBodies(reader client.Reader) engine.Bodies { return bodies{reader: reader} }

// Record reads the record of name, and decodes its data as Kubernetes decodes an unstructured object, its integers
// int64: a rule's typed input refuses a float64 in an integer field, which encoding/json would give.
func (b bodies) Record(ctx context.Context, name string) (playbook.Record, bool, error) {
	e, found, err := b.get(ctx, name)
	if !found {
		return playbook.Record{}, false, err
	}
	r := envelope(e)
	if err := json.Unmarshal(e.Data.Raw, &r.Data); err != nil {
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
func (b bodies) get(ctx context.Context, name string) (*fleetv1alpha1.Evidence, bool, error) {
	var e fleetv1alpha1.Evidence
	if err := b.reader.Get(ctx, client.ObjectKey{Name: name}, &e); err != nil {
		return nil, false, client.IgnoreNotFound(err)
	}
	return &e, true, nil
}

// envelope returns e as a record without its data.
func envelope(e *fleetv1alpha1.Evidence) playbook.Record {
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
	}
}
