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
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"
	"unicode/utf8"

	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/bedag/vexplain/internal/text"
	collectorv1beta1 "github.com/bedag/vexplain/sdk/api/collector/v1beta1"
	"github.com/bedag/vexplain/sdk/collector"
)

// maxFeedVersionLength is the most characters of a feed's version that a feed change carries, as the deployer takes it
// from GetInfo.
const maxFeedVersionLength = 128

// stream is the collector's stream, for one generation of what it opens with: it opens the collector's Watch, writes
// what it sends, and opens it again after it broke.
type stream struct {
	generation int
	cancel     context.CancelFunc
	done       chan struct{}
}

// startStream starts the collector's stream with what the worker holds now, as the generation.
func (w *worker) startStream(ctx context.Context, generation int) *stream {
	w.mu.Lock()
	settings, capabilities := w.settings, w.declared.Capabilities
	// Until the new stream opens, no context differs from its, and a renewal doesn't cut its backoff short.
	w.opened = nil
	w.mu.Unlock()
	ctx, cancel := context.WithCancel(ctx)
	s := &stream{generation: generation, cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(s.done)
		w.watch(ctx, settings, capabilities)
	}()
	return s
}

// stop closes the stream, if one runs, and waits until it stopped, so that nothing of it writes later.
func (s *stream) stop() {
	if s == nil {
		return
	}
	s.cancel()
	<-s.done
}

// watch opens the stream again and again until ctx ends: at once, then after each break a second later, twice as long
// after each break that follows, a minute at most, and a second again after a stream that got Live.
//
// A store whose API the cluster doesn't serve can take no record: the stream waits until it does, and says so once
// rather than with an error at each try.
func (w *worker) watch(ctx context.Context, settings []byte, capabilities collector.Capabilities) {
	delay := firstRetry
	waiting := false
	for {
		live, err := w.watchOnce(ctx, settings, capabilities)
		if ctx.Err() != nil {
			return
		}
		w.enter(stateDown)
		if live {
			delay = firstRetry
		}
		switch {
		case !notServed(err):
			waiting = false
			logf.FromContext(ctx).Error(err, "The collector's stream broke, opening it again", "after", delay)
		case !waiting:
			waiting = true
			logf.FromContext(ctx).Info("Waiting for the API server of the role's records, which the cluster doesn't serve",
				"reason", err.Error())
		}
		timer := w.runtime.opts.Clock.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C():
		}
		delay = min(2*delay, lastRetry)
	}
}

// watchOnce opens one stream, and writes what it sends until it ends. It returns why it ended, and whether it got Live.
func (w *worker) watchOnce(ctx context.Context, settings []byte, capabilities collector.Capabilities) (bool, error) {
	checker, err := collector.NewChecker(capabilities.Produces)
	if err != nil {
		return false, err
	}
	cluster, err := w.runtime.opts.Context(ctx)
	if err != nil {
		return false, fmt.Errorf("read the context of the cluster: %w", err)
	}
	held, err := w.store.Held(ctx, w.name)
	if err != nil {
		return false, fmt.Errorf("list the collector's records: %w", err)
	}
	// The stream's resources go once its context ends, also when the runtime stops reading it first.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	events, err := w.runtime.opts.Pool.Watch(ctx, w.name, &collectorv1beta1.WatchRequest{
		Role: collectorv1beta1.Role(w.role), Settings: settings, Context: cluster,
	})
	if err != nil {
		return false, err
	}
	w.mu.Lock()
	w.opened = cluster
	w.mu.Unlock()
	w.enter(stateStarting)
	s := &session{worker: w, checker: checker, held: held, leftOut: maps.Clone(held)}
	for {
		resp, err := events.Recv()
		if err == nil {
			err = s.handle(ctx, resp)
		}
		if err != nil {
			return s.live, err
		}
	}
}

// session is one open stream: what the store holds of the collector, and what the stream left out so far.
type session struct {
	*worker
	checker *collector.Checker
	// held is the digest of each record of the collector in the store, by name: as listed when the stream opened, and
	// as the stream wrote since.
	held map[string]string
	// leftOut are the records of held, as listed, that the stream didn't send yet; nil once its initial events ended.
	leftOut map[string]string
	live    bool
}

// handle writes what one response of the stream says. An error ends the stream.
func (s *session) handle(ctx context.Context, resp *collectorv1beta1.WatchResponse) error {
	if change := resp.GetFeedChange(); change != nil {
		s.feedChanged(ctx, change)
		return nil
	}
	event := resp.GetEvent()
	switch event.GetType() {
	case collectorv1beta1.EventType_EVENT_TYPE_ADDED, collectorv1beta1.EventType_EVENT_TYPE_MODIFIED:
		return s.put(ctx, event.GetRecord())
	case collectorv1beta1.EventType_EVENT_TYPE_DELETED:
		return s.remove(ctx, s.nameOf(event.GetRecord()))
	case collectorv1beta1.EventType_EVENT_TYPE_BOOKMARK:
		if event.GetInitialEventsEnd() && !s.live {
			for name := range s.leftOut {
				if err := s.remove(ctx, name); err != nil {
					return err
				}
			}
			s.leftOut, s.live = nil, true
		}
		s.mu.Lock()
		s.bookmark = s.runtime.opts.Clock.Now()
		s.mu.Unlock()
		if s.live {
			s.enter(stateLive)
		}
	default:
		// The change in it would be lost, and the old record would stand. The next stream brings the current one.
		return errors.New("the collector sent an item that this version doesn't know")
	}
	return nil
}

// put writes a record that the stream added or modified, unless the store holds it. A record that the runtime refuses
// is counted, and the store's record of its type and subject goes, so that the subject reads as missing.
func (s *session) put(ctx context.Context, p *collectorv1beta1.Record) error {
	name := s.nameOf(p)
	delete(s.leftOut, name)
	r, err := collector.RecordOf(p)
	if err == nil {
		// The date of a type with a maximum age, by the clock of the manager that takes the record: the collector's may be
		// the one that is wrong.
		err = cmp.Or(s.checker.Check(r), s.checker.CheckTime(r, s.runtime.opts.Clock.Now()))
	}
	if err == nil {
		var digest string
		if _, digest, err = s.store.Put(ctx, s.name, r, s.held[name], nil); err == nil {
			s.held[name] = digest
			return nil
		}
	}
	var refusal *collector.Refusal
	if !errors.As(err, &refusal) {
		return err
	}
	s.runtime.refusals.Add(s.name, p.GetType(), refusal, s.runtime.opts.Clock.Now())
	return s.remove(ctx, name)
}

// remove deletes the record of the name, if the store holds it.
func (s *session) remove(ctx context.Context, name string) error {
	delete(s.leftOut, name)
	if _, ok := s.held[name]; !ok {
		return nil
	}
	if err := s.store.Delete(ctx, name); err != nil {
		return err
	}
	delete(s.held, name)
	return nil
}

// nameOf returns the name in the store of the record of p's type and subject.
func (s *session) nameOf(p *collectorv1beta1.Record) string {
	return s.store.Name(s.name, p.GetType(), refOf(p.GetSubject()))
}

// feedChanged takes a feed change, which Feeds hears of. The Collector's status shows the feed's new version once the
// deployer's next check reads it from GetInfo. A change of a feed that the collector didn't declare, or with a version
// that the deployer wouldn't take from GetInfo, is ignored.
func (s *session) feedChanged(ctx context.Context, change *collectorv1beta1.FeedChange) {
	p := change.GetFeed()
	feed := collector.Feed{Name: p.GetName(), Version: p.GetVersion()}
	if p.GetBuiltTime() != nil {
		feed.BuiltTime = p.GetBuiltTime().AsTime().Truncate(time.Second)
	}
	valid := feed.Version != "" && utf8.RuneCountInString(feed.Version) <= maxFeedVersionLength &&
		text.Printable(feed.Version) == feed.Version
	s.mu.Lock()
	declared := slices.ContainsFunc(s.declared.Feeds, func(f collector.Feed) bool { return f.Name == feed.Name })
	s.mu.Unlock()
	if !valid || !declared {
		logf.FromContext(ctx).Info("Ignored a feed change of the collector: of a feed that it doesn't declare, " +
			"or with a version that isn't 1 to 128 printable characters")
		return
	}
	if s.runtime.opts.Feeds != nil {
		var subjects []collector.Ref
		for _, subject := range change.GetSubjects() {
			subjects = append(subjects, refOf(subject))
		}
		s.runtime.opts.Feeds(s.name, feed, subjects)
	}
}

func refOf(p *collectorv1beta1.ObjectReference) collector.Ref {
	return collector.Ref{Cluster: p.GetCluster(), Group: p.GetGroup(), Kind: p.GetKind(), Namespace: p.GetNamespace(),
		Name: p.GetName()}
}
