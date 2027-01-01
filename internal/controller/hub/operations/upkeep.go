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

package operations

import (
	"context"
	"maps"
	"slices"
	"time"

	"k8s.io/utils/clock"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	"github.com/bedag/vexplain/internal/catalog"
	"github.com/bedag/vexplain/internal/collector/records"
	"github.com/bedag/vexplain/internal/playbook"
	"github.com/bedag/vexplain/sdk/collector"
)

// unneededAfter is how long an answer of an operation of every subject stays after the last stream record about its
// subject went, so that a rollback within a day asks nothing again.
const unneededAfter = 24 * time.Hour

// Feed asks again what a feed's change can touch: the answers of the operations of the collector name about subjects,
// or every answer of them when subjects is empty, and the asks of them that run, which may have read the feed before it
// changed. The answers that follow are stamped with the versions of the feeds that the collector's heartbeat carries,
// and with the time of the oldest feed that the runtime knows, this one's from now on. Before the runtime runs, it asks
// nothing and notes nothing: the start compares the answers with the collector's feeds, which a heartbeat renewed after
// the start can still carry from before the change, and the deployer's report of the new version is then a change,
// which has them compared again. Once it runs, the runtime notes the feed, whose version the deployer then reports as
// GetInfo gives it after the change, so that the report isn't taken for a change that the collector's stream missed.
//
// shortcut: the streams runtime calls Feed as soon as the stream tells of the new version, so that an answer that
// Feed asks again before the catalog shows the new version, as a change that names subjects asks at once, is stamped
// with the older one; it is asked again at the collector's next comparison with its answers, after a restart or once
// its stream was out of reach for longer than its grace. Stamp with the version that Feed heard until the catalog
// shows it, if those asks cost too much.
//
// shortcut: a change that names subjects leaves the collector's other answers stamped with the older version, though it
// didn't touch them, so that the collector's next comparison with its answers, after a restart, an outage of its stream
// longer than its grace or a report of other feeds, asks each of them again; stamp them with the new version without
// asking, if those asks cost too much.
func (r *Runtime) Feed(name string, feed collector.Feed, subjects []collector.Ref) {
	ops := r.opts.Catalog.Operations()
	r.mu.Lock()
	ctx := r.ctx
	if st := r.collectors[name]; ctx != nil && st != nil && st.known != nil {
		st.known[feed.Name] = feed
	}
	var asked []playbook.Ref
	askAgain := func(subject playbook.Ref) {
		for _, op := range ops {
			if op.Collector == name && kindOf(op.Subject) == subject.GroupKind() && r.askAgain(op, subject) {
				asked = append(asked, subject)
			}
		}
	}
	switch {
	case ctx == nil:
	case len(subjects) > 0:
		for _, subject := range subjects {
			askAgain(playbook.Ref(subject))
		}
	default:
		for subject := range r.bySubject {
			askAgain(subject)
		}
		for k, a := range r.asks {
			if k.collector == name && a.cancel != nil {
				askAgain(k.subject)
			}
		}
	}
	r.mu.Unlock()
	if ctx != nil {
		logf.FromContext(ctx).Info("A feed changed, asking again what it touches", "collector", name, "feed", feed.Name,
			"version", feed.Version, "subjects", len(subjects), "asked", len(asked))
	}
	r.consider(asked...)
}

// askAgain asks the answer of op about subject again, if the runtime holds it whole, or an ask of it runs, which may
// have read what changed before it did, and says whether it did. r.mu is held.
func (r *Runtime) askAgain(op catalog.Operation, subject playbook.Ref) bool {
	k := askKey{collector: op.Collector, operation: op.Name, subject: subject}
	if a := r.asks[k]; (a == nil || a.cancel == nil) && !r.answered(op, subject) {
		return false
	}
	r.askOf(k).changes++
	return true
}

// inputChanged asks again, once the runtime runs, the answers about subject of the operations that consume
// evidenceType with Ask, a record of which about subject came, changed or went. Before, while the hub loads its
// records, they come as they are, and the start compares the answers with them. r.mu is held.
func (r *Runtime) inputChanged(evidenceType string, subject playbook.Ref) {
	if r.ctx == nil {
		return
	}
	for _, op := range r.opts.Catalog.Operations() {
		if kindOf(op.Subject) == subject.GroupKind() && asksAgain(op, evidenceType) {
			r.askAgain(op, subject)
		}
	}
}

// noteHeld takes note of rec, held in place of before, if held: a record that is new, or that carries another digest
// or none, as one written by hand, changes the input of the operations that consume its type, and an answer can move
// when the upkeep is next due. A record written again unchanged, as a renewal writes it, changes nothing. r.mu is held.
func (r *Runtime) noteHeld(before playbook.Record, held bool, rec playbook.Record) {
	if digest := rec.Annotations[records.AnnotationDigest]; !held || digest == "" ||
		digest != before.Annotations[records.AnnotationDigest] {
		r.inputChanged(rec.Type, rec.Subject)
	}
	if isAnswer(rec) {
		r.wake()
	}
}

// beat takes note of a renewal at at of the stream on the hub of the collector name: its latest renewal tells that the
// catalog holds the collector's feeds as this manager learnt them since. A renewal after a gap longer than the
// collector's grace has its answers compared: while its heartbeat was stale, the catalog left its operations out, so
// that the runtime heard of no change of their inputs, and no feed change. r.mu is held.
func (r *Runtime) beat(name string, at time.Time) {
	last := r.beats[name]
	if !at.After(last) {
		return
	}
	r.beats[name] = at
	if c := r.collectors[name]; c != nil && c.grace > 0 && !last.IsZero() && at.Sub(last) > c.grace {
		r.compareAfter(name, at)
	}
	r.wake()
}

// reported takes what the deployer reports of the collector c, d, as GetInfo gave it: its grace, and its feeds. Versions
// other than those known, which the deployer last reported or Feed heard since, are a change that the collector's
// stream didn't tell, as from a collector that restarted with newer data: its answers are compared once its heartbeat
// on the hub is renewed after now, which carries them into the catalog. The first report is the baseline, which the
// start's comparison covers. r.mu is held.
//
// shortcut: a report that flips to another version and back, as a Sync that puts back the version that GetInfo gave
// before a feed change, for up to one resync, two replicas behind the Service whose data differ, or a restart on older
// data give, has the collector's answers compared after each flip, so that those stamped with the version left are
// asked again, up to twice a flip; keep the version that a feed change told until GetInfo reports it, if flips turn out
// frequent.
func (r *Runtime) reported(c *configv1alpha1.Collector, st *collectorState, d *records.Declared) {
	st.grace = time.Duration(records.DeclarationOf(c, d, records.Stream{}).GraceSeconds) * time.Second
	feeds := make(map[string]collector.Feed, len(d.Feeds))
	for _, feed := range d.Feeds {
		feeds[feed.Name] = feed
	}
	// Only the versions count: a feed's time alone changes no answer.
	sameVersion := func(a, b collector.Feed) bool { return a.Version == b.Version }
	if st.known != nil && !maps.EqualFunc(st.known, feeds, sameVersion) {
		r.compareAfter(c.Name, r.opts.Clock.Now())
	}
	st.known = feeds
}

// compareAfter has the answers of the collector name compared with what they would be asked with now, once its
// heartbeat on the hub was renewed at or after at, and after any time that a comparison of them waits for already.
// r.mu is held.
func (r *Runtime) compareAfter(name string, at time.Time) {
	if waits, ok := r.unchecked[name]; !ok || at.After(waits) {
		r.unchecked[name] = at
	}
	r.wake()
}

// track notes since when subject, about which the runtime holds a record of an answer of an operation of every subject,
// whole or not, has had no stream record, a day after which the answer goes, and forgets it once a stream record is
// about subject again. r.mu is held.
//
// shortcut: after a start, the day counts from when the runtime first finds the subject without a stream record, since
// it keeps no time from before, so that an answer can stay up to a day longer than without the start; keep the time in
// the hub, as an annotation of the answers, if that matters.
func (r *Runtime) track(ops []catalog.Operation, subject playbook.Ref, now time.Time) {
	if r.streamed(ops, subject) || !slices.ContainsFunc(ops, func(op catalog.Operation) bool {
		return op.When == configv1alpha1.OperationWhenEverySubject && kindOf(op.Subject) == subject.GroupKind() &&
			r.holds(op, subject)
	}) {
		delete(r.unstreamed, subject)
		return
	}
	if _, since := r.unstreamed[subject]; !since {
		r.unstreamed[subject] = now
		r.wake()
	}
}

// wake tells the upkeep that something changed that can move when it is next due.
func (r *Runtime) wake() {
	select {
	case r.wakes <- struct{}{}:
	default:
	}
}

// keepUp keeps the answers current until ctx ends: at once, whenever something changed that can move when it is next
// due, and then.
func (r *Runtime) keepUp(ctx context.Context) {
	var timer clock.Timer
	var at time.Time // when timer fires; zero: no timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for {
		if next := r.tend(ctx); !next.Equal(at) {
			if timer != nil {
				timer.Stop()
			}
			timer, at = nil, time.Time{}
			if !next.IsZero() {
				wait := next.Sub(r.opts.Clock.Now())
				if wait <= 0 {
					continue
				}
				timer, at = r.opts.Clock.NewTimer(wait), next
			}
		}
		var fired <-chan time.Time
		if timer != nil {
			fired = timer.C()
		}
		select {
		case <-ctx.Done():
			return
		case <-r.wakes:
		case <-fired:
			timer, at = nil, time.Time{}
		}
	}
}

// heldAnswer is an answer that the runtime holds: the ask of it, and its operation, and when it expires, at the
// maximum age of the record of it that reaches it first.
type heldAnswer struct {
	k       askKey
	op      catalog.Operation
	expires time.Time
}

// tend keeps the answers current at now, and returns when it is next due; zero: not before a change. It compares the
// answers of the collectors whose streams may have missed a change with what they would be asked with now, once it
// can, asks again the answers that reached two thirds of their maximum age while something needs them, and deletes
// those that nothing needs: an answer of an operation of every subject a day after the last stream record about its
// subject went, unless one came back, and an answer of an operation on request at its maximum age, once no run reads
// it.
//
// shortcut: it goes through every record that the runtime holds at each wake, which an answer that is written, a
// subject that loses its last stream record and a renewed heartbeat give; keep the answers by their deadlines when the
// hub holds hundreds of thousands of records.
func (r *Runtime) tend(ctx context.Context) time.Time {
	next := r.recheck(ctx)
	ops := r.opts.Catalog.Operations()
	now := r.opts.Clock.Now()
	var renewing []playbook.Ref
	var looking, unneeded []heldAnswer
	r.mu.Lock()
	for k, op := range r.heldAnswers(ops) {
		if since, ok := r.unstreamed[k.subject]; ok && op.When == configv1alpha1.OperationWhenEverySubject &&
			!r.streamed(ops, k.subject) {
			if gone := since.Add(unneededAfter); now.Before(gone) {
				next = earliest(next, gone)
			} else {
				unneeded = append(unneeded, heldAnswer{k: k, op: op})
			}
			continue
		}
		switch renew, expires := r.deadlinesOf(op, k.subject); {
		case renew.IsZero():
		case now.Before(renew):
			next = earliest(next, renew)
		case op.When == configv1alpha1.OperationWhenOnRequest:
			looking = append(looking, heldAnswer{k: k, op: op, expires: expires})
		default:
			renewing = append(renewing, k.subject)
		}
	}
	r.mu.Unlock()
	for _, h := range looking {
		// Readers takes the engine's lock, outside the runtime's.
		read := slices.ContainsFunc(h.op.Produces, func(t string) bool { return len(r.opts.Readers(t, h.k.subject)) > 0 })
		r.mu.Lock()
		if r.collectors[h.k.collector] != nil && (read || r.asks[h.k] != nil) {
			r.askOf(h.k).read = read
		}
		r.mu.Unlock()
		switch {
		case read:
			renewing = append(renewing, h.k.subject)
		case now.Before(h.expires):
			next = earliest(next, h.expires)
		default:
			unneeded = append(unneeded, h)
		}
	}
	for _, h := range unneeded {
		if r.remove(ctx, h) {
			renewing = append(renewing, h.k.subject)
		} else {
			next = earliest(next, now.Add(firstRetry))
		}
	}
	r.consider(renewing...)
	return next
}

// remove deletes the answer h, which nothing needs, and says whether it did: not while an ask of it runs, which would
// write it again, nor when a delete fails, either of which is tried again later. Once an answer of an operation of
// every subject goes, a day counts afresh for the next answer about its subject.
func (r *Runtime) remove(ctx context.Context, h heldAnswer) bool {
	r.mu.Lock()
	var names []string
	for name := range r.bySubject[h.k.subject] {
		if rec := r.records[name]; isAnswer(rec) && answers(h.op, rec) {
			names = append(names, name)
		}
	}
	a := r.asks[h.k]
	running := a != nil && a.cancel != nil
	r.mu.Unlock()
	if running {
		return false
	}
	for _, name := range names {
		if err := r.opts.Store.Delete(ctx, name); err != nil && !notServed(err) {
			if ctx.Err() == nil { // a delete that the stop cut is no failure
				logf.FromContext(ctx).Error(err, "Could not delete an answer that nothing needs, trying again",
					"collector", h.k.collector, "operation", h.k.operation, "answer", name)
			}
			return false
		}
		r.mu.Lock()
		r.drop(name)
		r.mu.Unlock()
	}
	logf.FromContext(ctx).V(1).Info("Deleted an answer that nothing needs", "collector", h.k.collector,
		"operation", h.k.operation, "subject", h.k.subject)
	if h.op.When == configv1alpha1.OperationWhenEverySubject {
		r.mu.Lock()
		delete(r.unstreamed, h.k.subject)
		r.mu.Unlock()
	}
	return true
}

// recheck compares with what they would be asked with now the answers of each collector whose stream may have missed a
// change, as unchecked holds them, once its heartbeat on the hub was renewed after the moment that made it unchecked:
// the catalog then holds the collector's feeds as this manager learnt them since, rather than as an earlier manager
// last wrote them, or as GetInfo gave them before. An answer whose inputs or feeds changed meanwhile is asked again. It
// returns when to try again after a read failed; zero: no need.
func (r *Runtime) recheck(ctx context.Context) time.Time {
	r.mu.Lock()
	var due []string
	for name, after := range r.unchecked {
		if !r.beats[name].Before(after) {
			due = append(due, name)
			delete(r.unchecked, name)
		}
	}
	r.mu.Unlock()
	var again time.Time
	for _, name := range due {
		if err := r.compare(ctx, name); err != nil {
			if ctx.Err() == nil { // a read that the stop cut is no failure
				logf.FromContext(ctx).Error(err, "Could not compare the collector's answers with what they would be "+
					"asked with now, trying again", "collector", name)
			}
			r.mu.Lock()
			if _, waits := r.unchecked[name]; !waits {
				r.unchecked[name] = time.Time{} // at the retry
			}
			r.mu.Unlock()
			again = r.opts.Clock.Now().Add(firstRetry)
		}
	}
	return again
}

// compared is what the runtime compares of an answer: the stamps of its records, and its inputs that ask again, the
// digest of each by its name, "" where the record carries none.
type compared struct {
	stamps []map[string]string
	inputs map[string]string
}

// compare asks again each answer of the collector name whose stamps differ from what it would be asked with now: the
// stamp of its inputs that ask again, of the records about its subject of the types that its operation consumes with
// Ask, whatever their freshness, since a collector out of reach after a long stop, whose records read as stale until
// it is back, changed none of them; or the stamp of the collector's feeds.
//
// shortcut: an ask stamps only its fresh inputs, so that an answer asked while a record of an input type was stale, as
// one from a cluster out of reach, is asked again at each comparison while that record stays: after a restart, after
// the collector's stream was out of reach for longer than its grace, and after the deployer reported other feeds; stamp
// the records that an ask left out too, if a cluster stays out of reach for long.
func (r *Runtime) compare(ctx context.Context, name string) error {
	feeds := feedsStamp(r.opts.Catalog.Feeds(name))
	ops := r.opts.Catalog.Operations()
	held := map[askKey]*compared{}
	r.mu.Lock()
	for k, op := range r.heldAnswers(ops) {
		if k.collector != name {
			continue
		}
		c := &compared{inputs: map[string]string{}}
		for n := range r.bySubject[k.subject] {
			switch rec := r.records[n]; {
			case isAnswer(rec) && answers(op, rec):
				c.stamps = append(c.stamps, rec.Annotations)
			case asksAgain(op, rec.Type):
				c.inputs[n] = rec.Annotations[records.AnnotationDigest]
			}
		}
		held[k] = c
	}
	r.mu.Unlock()
	var changed []askKey
	for k, c := range held {
		inputs, err := r.stampOf(ctx, c.inputs)
		if err != nil {
			return err
		}
		if slices.ContainsFunc(c.stamps, func(s map[string]string) bool {
			return s[records.AnnotationInputs] != inputs || s[records.AnnotationFeeds] != feeds
		}) {
			changed = append(changed, k)
		}
	}
	r.mu.Lock()
	subjects := make([]playbook.Ref, len(changed))
	for i, k := range changed {
		r.askOf(k).changes++
		subjects[i] = k.subject
	}
	r.mu.Unlock()
	if len(changed) > 0 {
		logf.FromContext(ctx).Info("Asking again the answers whose inputs or feeds changed while no manager ran",
			"collector", name, "answers", len(changed))
	}
	r.consider(subjects...)
	return nil
}

// stampOf returns records.AnnotationInputs of inputs, the digest of each by its name, "" where the record carries none,
// whose digest is then that of its body, as an ask stamps it. A record that went is no input.
func (r *Runtime) stampOf(ctx context.Context, inputs map[string]string) (string, error) {
	asking := make([]string, 0, len(inputs))
	for name, digest := range inputs {
		if digest == "" {
			rec, found, err := r.opts.Bodies.Record(ctx, name)
			if err != nil {
				return "", err
			}
			if !found {
				continue
			}
			if digest, err = digestOf(rec); err != nil {
				return "", err
			}
		}
		asking = append(asking, name+"="+digest)
	}
	return inputsStamp(asking), nil
}

// heldAnswers returns the operation of each answer that the runtime holds, by the ask of it: an answer's record, of a
// type that an operation of its source produces for its subject's kind. r.mu is held.
func (r *Runtime) heldAnswers(ops []catalog.Operation) map[askKey]catalog.Operation {
	held := map[askKey]catalog.Operation{}
	for _, rec := range r.records {
		if !isAnswer(rec) {
			continue
		}
		if i := slices.IndexFunc(ops, func(op catalog.Operation) bool {
			return answers(op, rec) && kindOf(op.Subject) == rec.Subject.GroupKind()
		}); i >= 0 {
			held[askKey{collector: ops[i].Collector, operation: ops[i].Name, subject: rec.Subject}] = ops[i]
		}
	}
	return held
}

// deadlinesOf returns when the answer of op about subject is renewed, at two thirds of the maximum age of the record
// of it that reaches it first, and when that record expires; zero times when none of its types has a maximum age.
// r.mu is held.
func (r *Runtime) deadlinesOf(op catalog.Operation, subject playbook.Ref) (renew, expires time.Time) {
	for name := range r.bySubject[subject] {
		rec := r.records[name]
		if !answers(op, rec) {
			continue
		}
		if maxAge := r.opts.Catalog.MaxAge(rec.Type, rec.Source); maxAge > 0 {
			renew = earliest(renew, rec.Time.Add(maxAge*2/3))
			expires = earliest(expires, rec.Time.Add(maxAge))
		}
	}
	return renew, expires
}

// discontinued says whether the answer rec is of a type that its collector gives no more, as after a new version of it:
// the collector declares operations, and none of them produces the type. One that is away declares none, which says
// nothing of its answers.
func discontinued(ops []catalog.Operation, rec playbook.Record) bool {
	declares := false
	for _, op := range ops {
		if op.Collector != rec.Source {
			continue
		}
		if slices.Contains(op.Produces, rec.Type) {
			return false
		}
		declares = true
	}
	return declares
}

// isAnswer says whether rec is the answer of an operation: from the hub, and stamped with the digest of its inputs.
func isAnswer(rec playbook.Record) bool {
	_, stamped := rec.Annotations[records.AnnotationInputs]
	return stamped && rec.Cluster == ""
}

// earliest returns the earlier of a and b, a zero time counting as none.
func earliest(a, b time.Time) time.Time {
	if a.IsZero() || !b.IsZero() && b.Before(a) {
		return b
	}
	return a
}

// Built returns, for each collector with a feed that says when it was built, when the oldest was that an answer in use
// rests on. An answer about a subject that no stream names any more isn't in use, and neither is one of a type that its
// collector gives no more, as after a new version of it. One without the stamp counts from its own time, and a
// collector without answers from its current feed.
//
// A collector counts as having such a feed when the deployer's report or Feed says so, or when an answer of it carries
// the stamp, so that a restarted manager says it before the deployer reports the collector. Until the hub has loaded
// its records it tells nothing, since a current feed alone would seem younger than the answers that rest on older ones.
//
// shortcut: each scrape walks every record under the runtime's lock, which grows with the hub's records; keep the
// oldest time per collector up to date as records come and go once hubs with many records show the cost.
func (r *Runtime) Built() map[string]time.Time {
	if !r.opts.Catalog.Synced() {
		return nil
	}
	ops := r.opts.Catalog.Operations()
	r.mu.Lock()
	defer r.mu.Unlock()
	inUse := map[playbook.Ref]bool{}
	oldest := map[string]time.Time{} // of the answers in use, by collector
	stamped := map[string]bool{}
	for _, rec := range r.records {
		if !isAnswer(rec) || discontinued(ops, rec) {
			continue
		}
		used, seen := inUse[rec.Subject]
		if !seen {
			used = r.streamed(ops, rec.Subject)
			inUse[rec.Subject] = used
		}
		if !used {
			continue
		}
		at, err := time.Parse(time.RFC3339, rec.Annotations[records.AnnotationFeedsBuilt])
		if err == nil {
			stamped[rec.Source] = true
		} else {
			at = rec.Time
		}
		oldest[rec.Source] = earliest(oldest[rec.Source], at.UTC())
	}
	built := map[string]time.Time{}
	for name, at := range oldest {
		if st := r.collectors[name]; stamped[name] || st != nil && !builtOf(st.known).IsZero() {
			built[name] = at
		}
	}
	for name, st := range r.collectors {
		if _, answered := oldest[name]; !answered {
			if at := builtOf(st.known); !at.IsZero() {
				built[name] = at
			}
		}
	}
	return built
}

// builtOf returns when the oldest of feeds was built; zero when none says.
func builtOf(feeds map[string]collector.Feed) time.Time {
	var oldest time.Time
	for _, feed := range feeds {
		oldest = earliest(oldest, feed.BuiltTime)
	}
	return oldest
}
