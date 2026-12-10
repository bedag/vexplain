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

package streams

import (
	"context"
	"maps"
	"slices"

	"google.golang.org/protobuf/proto"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	clusterv1alpha1 "github.com/bedag/vexplain/api/cluster/v1alpha1"
	"github.com/bedag/vexplain/internal/collector/records"
	"github.com/bedag/vexplain/sdk/collector"
)

// Store is where a role's records go: a spoke API server for RoleSpoke, the hub API server for RoleHub.
type Store interface {
	// Name returns the name of the record of evidenceType about subject from source.
	Name(source, evidenceType string, subject collector.Ref) string
	// Held returns the digest of each record of source, by name, read metadata-only, but of an answer, which carries
	// records.AnnotationInputs: the streams own what they write, and the operations that wrote an answer delete it.
	Held(ctx context.Context, source string) (map[string]string, error)
	// Put writes r from source when its digest isn't held, with Create or Update, and returns its name and digest. A
	// record above Limit, as CheckSize measures it, is a *collector.Refusal of ReasonTooLarge. annotations join the
	// digest's: an answer's stamps; nil for a stream's record.
	Put(ctx context.Context, source string, r collector.Record, held string, annotations map[string]string) (
		name, digest string, err error)
	// Delete deletes the record of the name. One that is gone is no error.
	Delete(ctx context.Context, name string) error
	// Limit is the most bytes that a record takes, as the SDK measures it: collector.RecordLimit of the store's role.
	Limit() int
}

// The spoke store keeps the records of the cluster's collectors, and their heartbeats, in its spoke API server.
// +kubebuilder:rbac:groups=cluster.vexplain.bedag.ch,resources=spokeevidences,verbs=get;list;watch;create;update;delete

// SpokeStore returns the store of the spoke role: the Evidence of cluster.vexplain.bedag.ch, which c writes and whose
// metadata reader lists.
func SpokeStore(c client.Client, reader client.Reader) Store { return spokeStore{c: c, reader: reader} }

type spokeStore struct {
	c      client.Client
	reader client.Reader
}

// Name leaves out a cluster that subject names: a spoke's records are about its own cluster, which the hub's copy adds.
func (spokeStore) Name(source, evidenceType string, subject collector.Ref) string {
	subject.Cluster = ""
	e, _ := records.ClusterEvidence(collector.Record{Type: evidenceType, Subject: subject}, source) // no data: no error
	return e.Name
}

func (s spokeStore) Held(ctx context.Context, source string) (map[string]string, error) {
	return ListDigests(ctx, s.reader, clusterv1alpha1.SchemeGroupVersion.WithKind("SpokeEvidenceList"),
		client.MatchingLabels{clusterv1alpha1.LabelSource: source})
}

func (s spokeStore) Put(ctx context.Context, source string, r collector.Record, held string,
	annotations map[string]string) (string, string, error) {
	digest := records.Digest(r)
	if digest == held {
		return s.Name(source, r.Type, r.Subject), digest, nil
	}
	if err := CheckSize(r, s.Limit()); err != nil {
		return "", "", err
	}
	e, err := records.ClusterEvidence(r, source)
	if err != nil {
		return "", "", err
	}
	maps.Copy(e.Annotations, annotations)
	return e.Name, digest, WriteRecord(ctx, s.c, e, held)
}

func (s spokeStore) Delete(ctx context.Context, name string) error {
	return client.IgnoreNotFound(s.c.Delete(ctx, &clusterv1alpha1.SpokeEvidence{ObjectMeta: metav1.ObjectMeta{Name: name}}))
}

func (spokeStore) Limit() int { return collector.RecordLimit(collector.RoleSpoke) }

// pageSize is the most records that one page of ListDigests lists.
const pageSize = 500

// ListDigests lists the Evidence of the list kind gvk that opts select, metadata-only and in pages, through reader, and
// returns the digest of each by name, "" for one that has none, but of an answer, which carries
// records.AnnotationInputs: a store's Held, which leaves the answers to the operations that wrote them.
func ListDigests(ctx context.Context, reader client.Reader, gvk schema.GroupVersionKind, opts ...client.ListOption) (
	map[string]string, error) {
	digests := map[string]string{}
	var next string
	for {
		page := &metav1.PartialObjectMetadataList{}
		page.SetGroupVersionKind(gvk)
		paged := append(slices.Clip(opts), client.Limit(pageSize), client.Continue(next))
		if err := reader.List(ctx, page, paged...); err != nil {
			return nil, err
		}
		for _, m := range page.Items {
			if _, answer := m.Annotations[records.AnnotationInputs]; !answer {
				digests[m.Name] = m.Annotations[records.AnnotationDigest]
			}
		}
		if next = page.Continue; next == "" {
			return digests, nil
		}
	}
}

// CheckSize refuses r, with a *collector.Refusal of ReasonTooLarge, when it is above limit as the SDK measures a
// record: its proto, with its data gzipped above collector.CompressAbove, as Record.Proto gzips it. An API server's
// requests take a record at the limit, whose gzipped data JSON carries in base64, a third larger.
//
// shortcut: data above collector.CompressAbove is gzipped twice, once here and once into the stored Evidence; measure
// the stored data instead when records of several MiB are written often.
func CheckSize(r collector.Record, limit int) error {
	p, err := r.Proto()
	if err != nil {
		return err
	}
	if proto.Size(p) > limit {
		return tooLarge()
	}
	return nil
}

// WriteRecord writes e, a record's Evidence, through c: with Create when held, the digest that the store holds of it,
// is "", and else with Update. A create that answers AlreadyExists updates, and an update that answers NotFound
// creates. A record that the API server finds too large anyway is refused as TooLarge, and one that it finds invalid
// as Malformed: one record never stops the others.
func WriteRecord(ctx context.Context, c client.Client, e client.Object, held string) error {
	var err error
	if held == "" {
		if err = c.Create(ctx, e); apierrors.IsAlreadyExists(err) {
			err = c.Update(ctx, e)
		}
	} else if err = c.Update(ctx, e); apierrors.IsNotFound(err) {
		err = c.Create(ctx, e)
	}
	switch {
	case apierrors.IsRequestEntityTooLargeError(err):
		return tooLarge()
	case apierrors.IsInvalid(err):
		return &collector.Refusal{Reason: collector.ReasonMalformed, Message: "the API server finds the record invalid"}
	}
	return err
}

func tooLarge() error {
	return &collector.Refusal{Reason: collector.ReasonTooLarge, Message: "the record is larger than its API server takes"}
}
