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
	"cmp"
	_ "embed"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/runtime/schema"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	"github.com/bedag/vexplain/sdk/collector"
	"github.com/bedag/vexplain/sdk/evidence"
)

// DefaultGraceSeconds is the grace of a Collector whose spec sets none.
const DefaultGraceSeconds = 300

// DefaultTimeoutSeconds is the timeout of an operation that declares none.
const DefaultTimeoutSeconds = 600

//go:embed schema/ch.bedag.vexplain.collector.v1alpha1.json
var declarationSchema []byte

// Schema is the JSON Schema 2020-12 of Declaration.
func Schema() []byte { return declarationSchema }

// Declaration is the data of evidence.TypeCollector: a Collector's declaration, and the state of its stream.
type Declaration struct {
	Version      string              `json:"version"`
	GraceSeconds int32               `json:"graceSeconds"`
	Kinds        []DeclaredKind      `json:"kinds"`
	Types        []DeclaredType      `json:"types"`      // with the schema, and the maximum age after spec.produces
	Operations   []DeclaredOperation `json:"operations"` // with subject, produces, consumes, when, timeout
	Feeds        []DeclaredFeed      `json:"feeds"`
	Stream       Stream              `json:"stream"`
}

// Stream is the state of a Collector's stream of records.
type Stream struct {
	State     string    `json:"state"`     // None: the collector doesn't watch; Starting, Live, Down
	Since     time.Time `json:"since"`     // when it took the state
	RenewTime time.Time `json:"renewTime"` // when vexplain last renewed the record
}

// DeclaredKind is a kind that a collector introduces.
type DeclaredKind struct {
	Group string                   `json:"group,omitempty"`
	Kind  string                   `json:"kind"`
	Key   string                   `json:"key"`
	Scope configv1alpha1.KindScope `json:"scope"`
}

// DeclaredType is a type that a collector produces. An untyped one has no schema.
type DeclaredType struct {
	Type          string                     `json:"type"`
	Subjects      []configv1alpha1.GroupKind `json:"subjects"`
	Resources     []configv1alpha1.GroupKind `json:"resources,omitempty"`
	MaxAgeSeconds *int64                     `json:"maxAgeSeconds,omitempty"`
	Schema        json.RawMessage            `json:"schema,omitempty"`
}

// DeclaredOperation is work that a collector does on demand.
type DeclaredOperation struct {
	Name           string                        `json:"name"`
	Subject        configv1alpha1.GroupKind      `json:"subject"`
	Produces       []string                      `json:"produces,omitempty"`
	Consumes       []configv1alpha1.ConsumedType `json:"consumes,omitempty"`
	When           configv1alpha1.OperationWhen  `json:"when"`
	TimeoutSeconds int64                         `json:"timeoutSeconds"`
}

// DeclaredFeed is a feed of a collector's own.
type DeclaredFeed struct {
	Name      string     `json:"name"`
	Version   string     `json:"version"`
	BuiltTime *time.Time `json:"builtTime,omitempty"`
}

var (
	kindScopes = map[collector.KindScope]configv1alpha1.KindScope{
		collector.KindScopeFleet: configv1alpha1.KindScopeFleet, collector.KindScopeCluster: configv1alpha1.KindScopeCluster,
	}
	operationWhens = map[collector.When]configv1alpha1.OperationWhen{
		collector.WhenEverySubject: configv1alpha1.OperationWhenEverySubject,
		collector.WhenOnRequest:    configv1alpha1.OperationWhenOnRequest,
	}
	// An unset OnChange reads as Ask.
	onChanges = map[collector.OnChange]configv1alpha1.OnChange{
		0: configv1alpha1.OnChangeAsk, collector.OnChangeAsk: configv1alpha1.OnChangeAsk,
		collector.OnChangeIgnore: configv1alpha1.OnChangeIgnore,
	}
)

func groupKinds(gks []schema.GroupKind) []configv1alpha1.GroupKind {
	if len(gks) == 0 {
		return nil
	}
	out := make([]configv1alpha1.GroupKind, 0, len(gks))
	for _, gk := range gks {
		k := configv1alpha1.GroupKind{Kind: gk.Kind}
		if gk.Group != "" {
			k.Group = &gk.Group
		}
		out = append(out, k)
	}
	slices.SortFunc(out, func(a, b configv1alpha1.GroupKind) int {
		return cmp.Or(strings.Compare(deref(a.Group), deref(b.Group)), strings.Compare(a.Kind, b.Kind))
	})
	return out
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// DeclarationOf returns what the Collector c declares, as d says it was last read, with its stream in state s. Each
// type has the maximum age of spec.produces where that sets one, and the grace is spec.graceSeconds, else 300.
func DeclarationOf(c *configv1alpha1.Collector, d *Declared, s Stream) Declaration {
	out := Declaration{
		Version: d.Version, GraceSeconds: DefaultGraceSeconds, Stream: s,
		Kinds: []DeclaredKind{}, Types: []DeclaredType{}, Operations: []DeclaredOperation{}, Feeds: []DeclaredFeed{},
	}
	if c.Spec.GraceSeconds != nil {
		out.GraceSeconds = *c.Spec.GraceSeconds
	}
	for _, k := range d.Capabilities.Kinds {
		out.Kinds = append(out.Kinds, DeclaredKind{Group: k.Group, Kind: k.Kind, Key: k.Key, Scope: kindScopes[k.Scope]})
	}
	for _, p := range d.Capabilities.Produces {
		t := DeclaredType{
			Type: p.Type, Subjects: groupKinds(p.Subjects), Resources: groupKinds(p.Resources), Schema: p.Schema,
		}
		if seconds := int64(p.MaxAge / time.Second); seconds != 0 {
			t.MaxAgeSeconds = &seconds
		}
		for _, o := range c.Spec.Produces {
			if o.Type == p.Type {
				seconds := o.MaxAgeSeconds
				t.MaxAgeSeconds = &seconds
			}
		}
		out.Types = append(out.Types, t)
	}
	for _, op := range d.Capabilities.Operations {
		timeout := op.Timeout
		if timeout == 0 {
			timeout = DefaultTimeoutSeconds * time.Second
		}
		o := DeclaredOperation{
			Name: op.Name, Subject: groupKinds([]schema.GroupKind{op.Subject})[0], Produces: slices.Sorted(slices.Values(op.Produces)),
			When: operationWhens[op.When], TimeoutSeconds: int64(timeout / time.Second),
		}
		for _, c := range op.Consumes {
			o.Consumes = append(o.Consumes, configv1alpha1.ConsumedType{Type: c.Type, OnChange: onChanges[c.OnChange]})
		}
		slices.SortFunc(o.Consumes, func(a, b configv1alpha1.ConsumedType) int { return strings.Compare(a.Type, b.Type) })
		out.Operations = append(out.Operations, o)
	}
	for _, f := range d.Feeds {
		feed := DeclaredFeed{Name: f.Name, Version: f.Version}
		if !f.BuiltTime.IsZero() {
			t := f.BuiltTime.UTC()
			feed.BuiltTime = &t
		}
		out.Feeds = append(out.Feeds, feed)
	}
	slices.SortFunc(out.Kinds, func(a, b DeclaredKind) int {
		return cmp.Or(strings.Compare(a.Group, b.Group), strings.Compare(a.Kind, b.Kind))
	})
	slices.SortFunc(out.Types, func(a, b DeclaredType) int { return strings.Compare(a.Type, b.Type) })
	slices.SortFunc(out.Operations, func(a, b DeclaredOperation) int { return strings.Compare(a.Name, b.Name) })
	slices.SortFunc(out.Feeds, func(a, b DeclaredFeed) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// DeclarationFrom reads the data of a record of evidence.TypeCollector.
func DeclarationFrom(data []byte) (Declaration, error) {
	var d Declaration
	if err := json.Unmarshal(data, &d); err != nil {
		return Declaration{}, fmt.Errorf("the declaration doesn't read: %w", err)
	}
	return d, nil
}

// Heartbeat returns the record of evidence.TypeCollector about the Collector named name, with its time and the
// stream's RenewTime set to now.
func Heartbeat(name string, d Declaration, now time.Time) (collector.Record, error) {
	d.Stream.RenewTime = now
	data, err := json.Marshal(d)
	if err != nil {
		return collector.Record{}, err
	}
	return collector.Record{
		Type:    evidence.TypeCollector,
		Subject: collector.Ref{Group: configv1alpha1.GroupVersion.Group, Kind: "Collector", Name: name},
		Time:    now,
		Data:    data,
	}, nil
}
