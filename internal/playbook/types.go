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

// Package playbook holds a playbook's semantics: it compiles a Playbook with its Rules into a plan, which the engine runs
// once per subject. It knows no Kubernetes client: the platform's kinds, the collectors' types, the places of the fleet
// and the records reach it through its interfaces, so that its semantics are tested without any server.
package playbook

import (
	"context"
	"errors"
	"time"

	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apiserver/pkg/cel/common"
	"k8s.io/utils/ptr"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
)

// Ref names a subject or a resource as the hub does; it is comparable, and empty strings are absent fields.
type Ref struct{ Cluster, Group, Kind, Namespace, Name string }

// RefOf returns r as a Ref.
func RefOf(r fleetv1alpha1.ObjectRef) Ref {
	return Ref{
		Cluster: ptr.Deref(r.Cluster, ""), Group: ptr.Deref(r.Group, ""), Kind: r.Kind,
		Namespace: ptr.Deref(r.Namespace, ""), Name: r.Name,
	}
}

// ObjectRef returns r as the API names it. An empty field is absent, since a Result's name and labels hash the JSON of
// its refs, and an empty string would change it.
func (r Ref) ObjectRef() fleetv1alpha1.ObjectRef {
	return fleetv1alpha1.ObjectRef{
		Cluster: absentIfEmpty(r.Cluster), Group: absentIfEmpty(r.Group), Kind: r.Kind,
		Namespace: absentIfEmpty(r.Namespace), Name: r.Name,
	}
}

// GroupKind returns the kind of r.
func (r Ref) GroupKind() schema.GroupKind { return schema.GroupKind{Group: r.Group, Kind: r.Kind} }

func absentIfEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// Type is what the collectors declare about an evidence type.
type Type struct {
	Subjects []schema.GroupKind // the kinds its records are about
	Schema   common.Schema      // nil: read untyped
	Conflict string             // set: collectors declare it differently, and no rule that reads it compiles
	// Withheld are the JSON pointers of the fields that the type keeps from models, * for every element or member and ""
	// for all of the data: a rule may decide on them, and writes none into what a model reads.
	Withheld []string
}

// Catalog is what the collectors declare.
type Catalog interface {
	Synced() bool                                     // false until it can answer for every type
	Type(evidenceType string) (Type, bool)            // false: nothing produces it
	Introduced(gk schema.GroupKind) bool              // a collector introduces the kind
	MaxAge(evidenceType, source string) time.Duration // 0: a record stays current until it is replaced
	Fresh(source, cluster string, now time.Time) bool // a fresh heartbeat of source from cluster; "": the hub's own
	Expiry(source, cluster string) (time.Time, bool)  // when that heartbeat goes stale, or went; false: none
}

// Kinds says whether a kind is a Kubernetes kind: one that the API of at least one of the hub's clusters serves.
type Kinds interface {
	// An error that wraps ErrNoCluster: the hub has no cluster to ask; ErrUnread: it can't say yet.
	Kubernetes(gk schema.GroupKind) (bool, error)
}

// ErrNoCluster says that the hub has no cluster to ask, since it has no Spoke: no Kubernetes kind is known to exist, so
// a playbook that names one isn't Ready. A cluster that the hub can't ask yet, as right after a restart, is no reason.
var ErrNoCluster = errors.New("the hub has no Spoke")

// ErrUnread says that no cluster that the hub has read serves a kind, and that it hasn't read yet what other clusters
// serve, as since its start: whether the kind exists can't be said yet.
var ErrUnread = errors.New("the hub hasn't read yet what these clusters serve")

// Places knows the labels of clusters and namespaces; false: not known yet.
type Places interface {
	ClusterLabels(cluster string) (labels.Set, bool)
	NamespaceLabels(cluster, namespace string) (labels.Set, bool)
}

// Readiness is what a plan's Playbook reports: whether it is Ready, why, and the rules that nothing feeds.
type Readiness struct {
	Ready   bool
	Reason  string   // configv1alpha1.Reason…
	Message string   // what the reason means for this playbook
	Unfed   []string // sorted rule names
}

// Record is one evidence record, as the judgement reads it.
type Record struct {
	Name, Source, ResourceVersion string
	Type                          string // the evidence type, by which the engine indexes the record
	Cluster                       string // the cluster that the record came from; "" for what the hub produces
	Time                          time.Time
	CoveragePercent               *int32
	Subject                       Ref
	Resources                     []Ref
	Data                          any               // decoded JSON; nil where only the envelope is held
	Annotations                   map[string]string // the stored record's digest and, on an answer, its stamps
}

// Evidence gives a judgement the records it asks for.
type Evidence interface {
	// About returns the records about exactly about.
	About(ctx context.Context, evidenceType string, about Ref) ([]Record, error)
	// Keyed returns the records about name, in any cluster or namespace.
	Keyed(ctx context.Context, evidenceType string, kind schema.GroupKind, name string) ([]Record, error)
}

// Input is what a judgement of one subject reads.
type Input struct {
	Subject   Ref
	Resources []Ref // ResourcesOf's
	Evidence  Evidence
	Now       time.Time
	MaxAge    func(evidenceType, source string) time.Duration
	Fresh     func(source, cluster string) bool // whether the heartbeat of the collector source from cluster is fresh at Now
	// Expiry says when the heartbeat of the collector source from cluster goes stale, or went; false without any.
	Expiry func(source, cluster string) (time.Time, bool)
	// Missing says why evidenceType has no fresh record about about; "" when it can't say, and nil says nothing.
	Missing func(evidenceType string, about Ref) string
}

// Verdict is what a judgement says about one finding of the subject on one resource.
type Verdict struct {
	Finding    map[string]string // the findings key's fields; nil for the subject's own result and the subject as its one finding
	Resource   Ref
	Outcome    fleetv1alpha1.Outcome
	Rule       string // "" when no rule decided
	Message    string
	Properties map[string]string
	urgency    urgency // what Judge writes into Properties last; zero once it has
}

// Judgement is what a plan concludes about one subject.
type Judgement struct {
	Verdicts   []Verdict // sorted by the finding's JSON, then the resource
	NextExpiry time.Time // the earliest time a record it read stops being current, or one dated ahead counts; zero: none
}
