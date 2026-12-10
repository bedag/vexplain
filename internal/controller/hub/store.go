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
	"maps"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/selection"
	"sigs.k8s.io/controller-runtime/pkg/client"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/collector/records"
	"github.com/bedag/vexplain/internal/collector/streams"
	"github.com/bedag/vexplain/sdk/collector"
)

// The hub store keeps the records of the hub's collectors, and their heartbeats, in the hub API server.
// +kubebuilder:rbac:groups=fleet.vexplain.bedag.ch,resources=hubevidences,verbs=create;update;delete

// withoutCluster selects the hub's records that name no cluster: those that the hub produces, and not the records of a
// cluster, which the hub copies from it.
var withoutCluster = func() labels.Requirement {
	r, err := labels.NewRequirement(fleetv1alpha1.LabelCluster, selection.DoesNotExist, nil)
	if err != nil {
		// The label is a constant, which is a valid label key.
		panic(fmt.Sprintf("the requirement of the label %s: %v", fleetv1alpha1.LabelCluster, err))
	}
	return *r
}()

// NewStore returns the store of the hub role: the Evidence of fleet.vexplain.bedag.ch that names no cluster, which is
// what the hub produces. c writes it, and reader lists its metadata.
func NewStore(c client.Client, reader client.Reader) streams.Store {
	return hubStore{c: c, reader: reader}
}

type hubStore struct {
	c      client.Client
	reader client.Reader
}

func (hubStore) Name(source, evidenceType string, subject collector.Ref) string {
	e, _ := records.FleetEvidence(collector.Record{Type: evidenceType, Subject: subject}, source, "") // no data: no error
	return e.Name
}

func (s hubStore) Held(ctx context.Context, source string) (map[string]string, error) {
	selector := labels.SelectorFromSet(labels.Set{fleetv1alpha1.LabelSource: source}).Add(withoutCluster)
	return streams.ListDigests(ctx, s.reader, fleetv1alpha1.SchemeGroupVersion.WithKind("HubEvidenceList"),
		client.MatchingLabelsSelector{Selector: selector})
}

func (s hubStore) Put(ctx context.Context, source string, r collector.Record, held string,
	annotations map[string]string) (string, string, error) {
	digest := records.Digest(r)
	if digest == held {
		return s.Name(source, r.Type, r.Subject), digest, nil
	}
	if err := streams.CheckSize(r, s.Limit()); err != nil {
		return "", "", err
	}
	e, err := records.FleetEvidence(r, source, "")
	if err != nil {
		return "", "", err
	}
	maps.Copy(e.Annotations, annotations)
	return e.Name, digest, streams.WriteRecord(ctx, s.c, e, held)
}

func (s hubStore) Delete(ctx context.Context, name string) error {
	return client.IgnoreNotFound(s.c.Delete(ctx, &fleetv1alpha1.HubEvidence{ObjectMeta: metav1.ObjectMeta{Name: name}}))
}

func (hubStore) Limit() int { return collector.RecordLimit(collector.RoleHub) }
