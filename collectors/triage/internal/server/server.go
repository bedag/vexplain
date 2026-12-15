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

// Package server is the triage collector: what it declares, its answers and its feed. For each subject of a kind that
// a playbook with a triage section judges, it answers the triage cases about the subject, from the hub's Assessments,
// which an informer's index holds by their subject. The Assessments are its feed: its stream says which subjects each
// change of one touches, so that vexplain asks them again.
package server

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/tools/cache"

	"github.com/bedag/vexplain/collectors/triage/internal/cases"
	"github.com/bedag/vexplain/sdk/collector"
)

const (
	// name is the collector's name, which GetInfo reports.
	name = "triage"
	// recordType is the type of the collector's records: the triage cases about a subject.
	recordType = "ch.bedag.vexplain.triage.v1alpha1"
	// bySubject is the index of the Assessments by their subject.
	bySubject = "subject"
)

// The resources that the collector reads, which it declares as its permissions.
var (
	PlaybookResource = schema.GroupVersionResource{
		Group: "config.vexplain.bedag.ch", Version: "v1alpha1", Resource: "playbooks",
	}
	AssessmentResource = schema.GroupVersionResource{
		Group: "triage.vexplain.bedag.ch", Version: "v1alpha1", Resource: "assessments",
	}
)

// feedName is the collector's feed, the Assessments, named after their resource.
var feedName = AssessmentResource.Resource

// dataSchema is the JSON Schema of the records' data, cases.Data.
const dataSchema = `{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "urn:vexplain:schema:ch.bedag.vexplain.triage.v1alpha1",
  "title": "Triage cases",
  "description": "What the triage plane says about the record's subject: a case for each of its Assessments, of every playbook. A playbook's triage rule picks its own case by the playbook's name and the finding's key.",
  "type": "object",
  "additionalProperties": false,
  "required": ["cases"],
  "properties": {
    "cases": {
      "description": "The cases about the subject, sorted by playbook and then by the finding's key; empty when there are none.",
      "type": "array",
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": ["playbook", "state", "outcome", "message", "properties"],
        "properties": {
          "playbook": {"description": "The name of the case's playbook.", "type": "string"},
          "findingKey": {
            "description": "The key of the case's finding, as the playbook's findings line gives it; absent for a playbook without one.",
            "type": "object",
            "additionalProperties": {"type": "string"}
          },
          "state": {"description": "Decided, AwaitingVerdict, NoVerdict, Investigating or Superseded.", "type": "string"},
          "outcome": {"description": "What counts, once the case is decided: Pass, Fail, Warn or Skip. Empty while nothing counts.", "type": "string"},
          "message": {"description": "What the decision, the proposal or the run says, or what the case waits for.", "type": "string"},
          "properties": {
            "description": "What the report shows: the triage.* keys, which are the collector's, and the decision's own properties as they are.",
            "type": "object",
            "additionalProperties": {"type": "string"}
          }
        }
      }
    }
  }
}`

// Kinds returns the subject kinds of the playbooks that have a triage section, sorted and each once: the kinds whose
// subjects can have cases.
func Kinds(playbooks []unstructured.Unstructured) []schema.GroupKind {
	var kinds []schema.GroupKind
	for _, p := range playbooks {
		if triage, _, _ := unstructured.NestedFieldNoCopy(p.Object, "spec", "triage"); triage == nil {
			continue
		}
		group, _, _ := unstructured.NestedString(p.Object, "spec", "subject", "group")
		kind, _, _ := unstructured.NestedString(p.Object, "spec", "subject", "kind")
		kinds = append(kinds, schema.GroupKind{Group: group, Kind: kind})
	}
	slices.SortFunc(kinds, func(a, b schema.GroupKind) int {
		return cmp.Or(cmp.Compare(a.Group, b.Group), cmp.Compare(a.Kind, b.Kind))
	})
	return slices.Compact(kinds)
}

// Capabilities is what the collector declares for kinds, the subject kinds of the playbooks with a triage section: on
// the hub, the type of its records, about subjects of those kinds and current until replaced, since a change of an
// Assessment asks its subject again; and an operation for each kind, which vexplain asks about every subject of it.
// Without a kind it declares neither, since no playbook would read them. It watches whatever the kinds, for its feed,
// and reads the Playbooks and the Assessments, which are cluster-scoped.
//
// shortcut: two kinds of one name in different groups give two operations of one name, which the SDK refuses, and
// vexplain refuses an operation name past 63 characters and a type of more than 8 subject kinds; name the operations
// after the group too, or split the type, once a playbook with a triage section needs such a kind.
func Capabilities(kinds []schema.GroupKind) collector.Capabilities {
	read := []string{"get", "list", "watch"}
	c := collector.Capabilities{
		Roles:   []collector.Role{collector.RoleHub},
		Watches: true,
		Permissions: []collector.Permission{
			{APIGroups: []string{PlaybookResource.Group}, Resources: []string{PlaybookResource.Resource}, Verbs: read},
			{APIGroups: []string{AssessmentResource.Group}, Resources: []string{AssessmentResource.Resource}, Verbs: read},
		},
	}
	if len(kinds) == 0 {
		return c
	}
	c.Produces = []collector.EvidenceType{{Type: recordType, Subjects: kinds, Schema: []byte(dataSchema)}}
	for _, kind := range kinds {
		c.Operations = append(c.Operations, collector.Operation{
			Name: "cases-" + strings.ToLower(kind.Kind),
			Description: fmt.Sprintf("Lists the triage cases about a %s: what the triage plane says about each of its "+
				"findings that a playbook with a triage section judges.", kind.Kind),
			Subject:  kind,
			Produces: []string{recordType},
			When:     collector.WhenEverySubject,
		})
	}
	return c
}

// Indexers index the Assessments by their subject, by which an answer looks them up. An Assessment that doesn't decode
// is in no subject's answer, and is logged.
var Indexers = cache.Indexers{bySubject: func(obj any) ([]string, error) {
	a, err := decode(obj)
	if err != nil {
		slog.Error("An Assessment doesn't decode: no answer lists its case", "error", err)
		return nil, nil
	}
	return []string{key(a.Subject)}, nil
}}

// key is the index's key of a subject.
func key(r collector.Ref) string {
	return fmt.Sprintf("%q/%q/%q/%q/%q", r.Cluster, r.Group, r.Kind, r.Namespace, r.Name)
}

// decode reads an Assessment of the informer, which may come as the last state of a deleted one.
func decode(obj any) (cases.Assessment, error) {
	if gone, ok := obj.(cache.DeletedFinalStateUnknown); ok {
		obj = gone.Obj
	}
	u, ok := obj.(*unstructured.Unstructured)
	if !ok {
		return cases.Assessment{}, fmt.Errorf("an Assessment is a %T", obj)
	}
	data, err := u.MarshalJSON()
	if err != nil {
		return cases.Assessment{}, fmt.Errorf("encoding the Assessment %s: %w", u.GetName(), err)
	}
	return cases.Decode(data)
}

// Informer is the part of the Assessments' informer that the collector reads: its indexer, which holds Indexers, and
// whether it has listed them all once.
type Informer interface {
	GetIndexer() cache.Indexer
	HasSynced() bool
}

// Collector is the triage collector. It is also the handler of the Assessments' informer, which tells its streams
// what changed.
type Collector struct {
	version     string
	kinds       []schema.GroupKind
	assessments Informer

	// mu guards feedVersion, the version of the feed, and watches, the open streams.
	mu          sync.Mutex
	feedVersion string
	watches     map[*watch]bool
}

// watch is an open stream: the subjects that changed since it last said so, and a signal that there are some.
type watch struct {
	pending map[collector.Ref]bool // guarded by Collector.mu
	wake    chan struct{}
}

// New returns the collector at version, which declares kinds and reads the Assessments from assessments. Until its
// first stream, the version of its feed is its own start.
func New(version string, kinds []schema.GroupKind, assessments Informer) *Collector {
	return &Collector{version: version, kinds: kinds, assessments: assessments, feedVersion: now(),
		watches: map[*watch]bool{}}
}

// now is the version of the feed for a stream that starts now.
func now() string { return time.Now().UTC().Format(time.RFC3339Nano) }

// Info says that the collector is the triage collector, at its version.
func (c *Collector) Info() collector.Info { return collector.Info{Name: name, Version: c.version} }

// Capabilities are what the collector declares for its kinds.
func (c *Collector) Capabilities() collector.Capabilities { return Capabilities(c.kinds) }

// Feeds reports the feed of the Assessments, at the start of the latest stream.
func (c *Collector) Feeds() []collector.Feed {
	c.mu.Lock()
	defer c.mu.Unlock()
	return []collector.Feed{{Name: feedName, Version: c.feedVersion}}
}

// Invoke answers one record about the subject: the cases of its Assessments, an empty list when it has none. Until the
// informer has listed the Assessments once, it fails with Unavailable: the list would say that the subject has no
// cases when the collector doesn't know.
func (c *Collector) Invoke(_ context.Context, req collector.InvokeRequest) ([]collector.Record, error) {
	if !c.assessments.HasSynced() {
		return nil, status.Error(codes.Unavailable, "the collector hasn't read the Assessments yet")
	}
	objs, err := c.assessments.GetIndexer().ByIndex(bySubject, key(req.Subject))
	if err != nil {
		return nil, status.Errorf(codes.Internal, "looking up the Assessments of the subject: %v", err)
	}
	found := make([]cases.Assessment, 0, len(objs))
	for _, obj := range objs {
		a, err := decode(obj)
		if err != nil {
			return nil, status.Errorf(codes.Internal, "reading an Assessment of the subject: %v", err)
		}
		found = append(found, a)
	}
	data, err := json.Marshal(cases.Of(found, req.Subject))
	if err != nil {
		return nil, status.Errorf(codes.Internal, "encoding the cases of the subject: %v", err)
	}
	return []collector.Record{{Type: recordType, Subject: req.Subject, Time: time.Now(), Data: data}}, nil
}

// Watch streams no record: the answers are the operations'. Its start is the feed's version, which moves with each
// stream and not with each change. It ends the initial events at once, and says that the feed changed for every
// subject, so that vexplain asks every answer again, which catches the changes that no stream carried. Then, at the
// same version, it names the subjects of each Assessment that changes, until ctx ends.
func (c *Collector) Watch(ctx context.Context, _ collector.WatchRequest, sink collector.Sink) error {
	w := &watch{pending: map[collector.Ref]bool{}, wake: make(chan struct{}, 1)}
	c.mu.Lock()
	c.feedVersion = now()
	feed := collector.Feed{Name: feedName, Version: c.feedVersion}
	c.watches[w] = true
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.watches, w)
		c.mu.Unlock()
	}()

	if err := sink.Synced(); err != nil {
		return err
	}
	if err := sink.FeedChanged(feed); err != nil {
		return err
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-w.wake:
		}
		c.mu.Lock()
		subjects := slices.Collect(maps.Keys(w.pending))
		clear(w.pending)
		c.mu.Unlock()
		// A change without subjects would be one of every subject.
		if len(subjects) == 0 {
			continue
		}
		if err := sink.FeedChanged(feed, subjects...); err != nil {
			return err
		}
	}
}

// OnAdd names the subject of a created Assessment. One that the informer lists when it starts names nothing: it was
// there before any stream, and a new stream asks every subject anyway.
func (c *Collector) OnAdd(obj any, isInInitialList bool) {
	if !isInInitialList {
		c.changed(obj)
	}
}

// OnUpdate names the subject of a changed Assessment, and both subjects when the change moved it.
func (c *Collector) OnUpdate(oldObj, newObj any) { c.changed(oldObj, newObj) }

// OnDelete names the subject of a deleted Assessment.
func (c *Collector) OnDelete(obj any) { c.changed(obj) }

// changed hands the subjects of the Assessments objs to every open stream, which says them on its own goroutine, so
// that a slow stream holds up neither the informer nor the others. An Assessment that doesn't decode is in no answer,
// so its change touches none.
func (c *Collector) changed(objs ...any) {
	var subjects []collector.Ref
	for _, obj := range objs {
		if a, err := decode(obj); err == nil {
			subjects = append(subjects, a.Subject)
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for w := range c.watches {
		for _, subject := range subjects {
			w.pending[subject] = true
		}
		select {
		case w.wake <- struct{}{}:
		default:
		}
	}
}
