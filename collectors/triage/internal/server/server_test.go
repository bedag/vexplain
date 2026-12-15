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

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/tools/cache"

	"github.com/bedag/vexplain/collectors/triage/internal/cases"
	"github.com/bedag/vexplain/sdk/collector"
	"github.com/bedag/vexplain/sdk/evidence"
)

// wait bounds how long a test waits for a stream to say something.
const wait = 10 * time.Second

var (
	image = collector.Ref{Group: evidence.KindImage.Group, Kind: evidence.KindImage.Kind, Name: "sha256:aa11"}
	other = collector.Ref{Group: evidence.KindImage.Group, Kind: evidence.KindImage.Kind, Name: "sha256:bb22"}
	role  = schema.GroupKind{Group: "rbac.authorization.k8s.io", Kind: "Role"}
	read  = []string{"get", "list", "watch"}
)

// object decodes the JSON that format and args give.
func object(t *testing.T, format string, args ...any) *unstructured.Unstructured {
	t.Helper()
	obj := &unstructured.Unstructured{}
	require.NoError(t, obj.UnmarshalJSON(fmt.Appendf(nil, format, args...)))
	return obj
}

// subjectJSON is subject as a Playbook's or an Assessment's spec holds it, without the fields that it leaves empty.
func subjectJSON(t *testing.T, subject collector.Ref) []byte {
	t.Helper()
	fields := map[string]string{"cluster": subject.Cluster, "group": subject.Group, "kind": subject.Kind,
		"namespace": subject.Namespace, "name": subject.Name}
	maps.DeleteFunc(fields, func(_, value string) bool { return value == "" })
	data, err := json.Marshal(fields)
	require.NoError(t, err)
	return data
}

// playbook is a Playbook named name about subjects of kind, with a triage section when triaged.
func playbook(t *testing.T, name string, kind schema.GroupKind, triaged bool) unstructured.Unstructured {
	t.Helper()
	triage := ""
	if triaged {
		triage = `, "triage": {"agentProfileRef": {"name": "soc"}}`
	}
	return *object(t, `{"apiVersion": "config.vexplain.bedag.ch/v1alpha1", "kind": "Playbook",
		"metadata": {"name": %q}, "spec": {"subject": %s%s}}`,
		name, subjectJSON(t, collector.Ref{Group: kind.Group, Kind: kind.Kind}), triage)
}

// assessment is an Assessment named name about subject, of a CVE of that name, in the state that ready, the reason of
// its Ready condition, gives: Judged holds the agent's proposed fail.
func assessment(t *testing.T, name string, subject collector.Ref, ready string) *unstructured.Unstructured {
	t.Helper()
	inForce, proposal := "", ""
	if ready == "Judged" {
		inForce = `, {"type": "InForce", "status": "True", "reason": "ProposedFail"}`
		proposal = `, "proposal": {"outcome": "Fail", "message": "The vulnerable code runs."}`
	}
	return object(t, `{"apiVersion": "triage.vexplain.bedag.ch/v1alpha1", "kind": "Assessment",
		"metadata": {"name": %q},
		"spec": {"playbookRef": {"name": "container-cves"}, "subject": %s, "findingKey": {"vulnerabilityID": %q}},
		"status": {"conditions": [{"type": "Ready", "status": "True", "reason": %q}%s]%s}}`,
		name, subjectJSON(t, subject), name, ready, inForce, proposal)
}

// informer stands in for the part of the Assessments' informer that the collector reads: an indexer, and whether it
// has synced.
type informer struct {
	cache.Indexer
	synced bool
}

func (i informer) GetIndexer() cache.Indexer { return i.Indexer }
func (i informer) HasSynced() bool           { return i.synced }

func informerOf(t *testing.T, synced bool, objs ...*unstructured.Unstructured) informer {
	t.Helper()
	indexer := cache.NewIndexer(cache.MetaNamespaceKeyFunc, Indexers)
	for _, obj := range objs {
		require.NoError(t, indexer.Add(obj))
	}
	return informer{Indexer: indexer, synced: synced}
}

func TestKindsFollowThePlaybooksWithTriage(t *testing.T) {
	kinds := Kinds([]unstructured.Unstructured{
		playbook(t, "container-cves", evidence.KindImage, true),
		playbook(t, "image-licenses", evidence.KindImage, true),
		playbook(t, "config-secrets", schema.GroupKind{Kind: "ConfigMap"}, true),
		playbook(t, "deployments", schema.GroupKind{Group: "apps", Kind: "Deployment"}, false),
	})

	require.Equal(t, []schema.GroupKind{{Kind: "ConfigMap"}, evidence.KindImage}, kinds)
}

func TestNoKindDeclaresNothing(t *testing.T) {
	caps := Capabilities(nil)

	require.NoError(t, collector.CheckCapabilities(caps))
	require.Empty(t, caps.Produces)
	require.Empty(t, caps.Operations)
	require.Equal(t, []collector.Role{collector.RoleHub}, caps.Roles)
}

// Each kind has an operation of its own, which vexplain asks about every subject of the kind, and the one type has
// every kind as a subject. The answers stay current until replaced, since a change of an Assessment asks its subject
// again. The collector reads the Playbooks and the Assessments, in the whole cluster, since both are cluster-scoped.
func TestEachKindHasAnOperation(t *testing.T) {
	caps := Capabilities([]schema.GroupKind{evidence.KindImage, role})

	require.NoError(t, collector.CheckCapabilities(caps))
	require.Len(t, caps.Produces, 1)
	produced := caps.Produces[0]
	require.Equal(t, "ch.bedag.vexplain.triage.v1alpha1", produced.Type)
	require.Equal(t, []schema.GroupKind{evidence.KindImage, role}, produced.Subjects)
	require.Zero(t, produced.MaxAge)
	require.NotEmpty(t, produced.Schema)
	require.Len(t, caps.Operations, 2)
	for i, want := range []struct {
		name string
		kind schema.GroupKind
	}{{"cases-image", evidence.KindImage}, {"cases-role", role}} {
		op := caps.Operations[i]
		require.Equal(t, want.name, op.Name)
		require.Equal(t, want.kind, op.Subject)
		require.Equal(t, collector.WhenEverySubject, op.When)
		require.Equal(t, []string{produced.Type}, op.Produces)
	}
	require.True(t, caps.Watches, "the feed's changes come on the stream")
	require.Equal(t, []collector.Permission{
		{APIGroups: []string{"config.vexplain.bedag.ch"}, Resources: []string{"playbooks"}, Verbs: read},
		{APIGroups: []string{"triage.vexplain.bedag.ch"}, Resources: []string{"assessments"}, Verbs: read},
	}, caps.Permissions)
}

func TestAnAnswerListsTheSubjectsCases(t *testing.T) {
	all := []*unstructured.Unstructured{
		assessment(t, "cve-2026-0001", image, "Judged"),
		assessment(t, "cve-2026-0002", image, "Queued"),
		assessment(t, "cve-2026-0003", other, "Judged"),
		assessment(t, "cve-2026-0004", collector.Ref{Cluster: "cluster-a", Group: role.Group, Kind: role.Kind,
			Namespace: "team-a", Name: image.Name}, "Judged"),
	}
	c := New("0.1.0", []schema.GroupKind{evidence.KindImage, role}, informerOf(t, true, all...))

	records, err := c.Invoke(t.Context(), collector.InvokeRequest{Subject: image})

	require.NoError(t, err)
	require.Len(t, records, 1)
	r := records[0]
	require.Equal(t, "ch.bedag.vexplain.triage.v1alpha1", r.Type)
	require.Equal(t, image, r.Subject)
	require.False(t, r.Time.IsZero())
	decoded := make([]cases.Assessment, 0, len(all))
	for _, obj := range all {
		data, err := obj.MarshalJSON()
		require.NoError(t, err)
		a, err := cases.Decode(data)
		require.NoError(t, err)
		decoded = append(decoded, a)
	}
	want := cases.Of(decoded, image)
	require.Len(t, want.Cases, 2, "the image's two Assessments, and no other")
	wantJSON, err := json.Marshal(want)
	require.NoError(t, err)
	require.JSONEq(t, string(wantJSON), string(r.Data))
	checker, err := collector.NewChecker(c.Capabilities().Produces)
	require.NoError(t, err)
	require.NoError(t, checker.Check(r), "the data validates against the type's schema")
}

// Until the informer has read the Assessments once, an answer would say that a subject has no cases when the collector
// doesn't know: it fails instead, and vexplain asks again.
func TestAnAnswerWaitsForTheAssessments(t *testing.T) {
	c := New("0.1.0", []schema.GroupKind{evidence.KindImage}, informerOf(t, false))

	_, err := c.Invoke(t.Context(), collector.InvokeRequest{Subject: image})

	require.Equal(t, codes.Unavailable, status.Code(err))
}

func TestAChangedAssessmentNamesItsSubject(t *testing.T) {
	c := New("0.1.0", []schema.GroupKind{evidence.KindImage}, informerOf(t, true))
	first := open(t, c)
	opened := first.next(t)
	require.Equal(t, "assessments", opened.feed.Name)
	require.Empty(t, opened.subjects, "a new stream asks every subject")
	v := opened.feed.Version
	_, err := time.Parse(time.RFC3339Nano, v)
	require.NoError(t, err)
	require.Equal(t, []collector.Feed{{Name: feedName, Version: v}}, c.Feeds())

	c.OnUpdate(assessment(t, "cve-2026-0001", image, "Running"), assessment(t, "cve-2026-0001", image, "Judged"))
	require.Equal(t, change{collector.Feed{Name: feedName, Version: v}, []collector.Ref{image}}, first.next(t))

	c.OnUpdate(assessment(t, "cve-2026-0001", image, "Judged"), assessment(t, "cve-2026-0001", other, "Judged"))
	moved := first.next(t)
	require.Equal(t, v, moved.feed.Version)
	require.ElementsMatch(t, []collector.Ref{image, other}, moved.subjects)
	first.stop(t)

	second := open(t, c)
	reopened := second.next(t)
	require.NotEqual(t, v, reopened.feed.Version, "a second Watch moves the version")
	require.Equal(t, []collector.Feed{{Name: feedName, Version: reopened.feed.Version}}, c.Feeds())
	second.stop(t)
}

// A created or deleted Assessment changes its subject's cases too. One that the informer lists when it starts names
// nothing: it was there before any stream, and a new stream asks every subject anyway.
func TestACreatedOrDeletedAssessmentNamesItsSubject(t *testing.T) {
	c := New("0.1.0", []schema.GroupKind{evidence.KindImage}, informerOf(t, true))
	s := open(t, c)
	opened := s.next(t)

	c.OnAdd(assessment(t, "cve-2026-0001", other, "Judged"), true)
	c.OnAdd(assessment(t, "cve-2026-0002", image, "Queued"), false)
	require.Equal(t, change{opened.feed, []collector.Ref{image}}, s.next(t))
	c.OnDelete(assessment(t, "cve-2026-0002", image, "Queued"))
	require.Equal(t, change{opened.feed, []collector.Ref{image}}, s.next(t))
	c.OnDelete(cache.DeletedFinalStateUnknown{Key: "cve-2026-0003", Obj: assessment(t, "cve-2026-0003", other, "Judged")})
	require.Equal(t, change{opened.feed, []collector.Ref{other}}, s.next(t))
	s.stop(t)
}

// change is a call of FeedChanged.
type change struct {
	feed     collector.Feed
	subjects []collector.Ref
}

// stream is a Watch of the collector that a test reads, and its sink, which refuses what the real one refuses.
type stream struct {
	changes chan change
	synced  atomic.Bool
	cancel  context.CancelFunc
	done    chan error
}

// errNoRecord is what the sink of a test answers to a record: the triage collector streams none.
var errNoRecord = errors.New("the triage collector streams no record")

func (s *stream) Put(collector.Record) error         { return errNoRecord }
func (s *stream) Delete(string, collector.Ref) error { return errNoRecord }

func (s *stream) Synced() error {
	if s.synced.Swap(true) {
		return errors.New("Synced was called twice")
	}
	return nil
}

func (s *stream) FeedChanged(feed collector.Feed, subjects ...collector.Ref) error {
	if !s.synced.Load() {
		return errors.New("FeedChanged was called before Synced")
	}
	s.changes <- change{feed, subjects}
	return nil
}

// open starts a Watch of c.
func open(t *testing.T, c *Collector) *stream {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	s := &stream{changes: make(chan change, 16), cancel: cancel, done: make(chan error, 1)}
	go func() { s.done <- c.Watch(ctx, collector.WatchRequest{Role: collector.RoleHub}, s) }()
	return s
}

// next returns the stream's next change of the feed.
func (s *stream) next(t *testing.T) change {
	t.Helper()
	select {
	case c := <-s.changes:
		return c
	case err := <-s.done:
		require.FailNow(t, "the Watch returned", "error: %v", err)
	case <-time.After(wait):
		require.FailNow(t, "the feed didn't change")
	}
	return change{}
}

// stop ends the Watch, which returns nil, and checks that it said nothing more.
func (s *stream) stop(t *testing.T) {
	t.Helper()
	s.cancel()
	select {
	case err := <-s.done:
		require.NoError(t, err)
	case <-time.After(wait):
		require.FailNow(t, "the Watch didn't return")
	}
	require.Empty(t, s.changes, "the stream said more than the test read")
}
