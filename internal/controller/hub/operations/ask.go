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
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	"github.com/bedag/vexplain/internal/catalog"
	"github.com/bedag/vexplain/internal/collector/records"
	"github.com/bedag/vexplain/internal/playbook"
	collectorv1beta1 "github.com/bedag/vexplain/sdk/api/collector/v1beta1"
	"github.com/bedag/vexplain/sdk/collector"
)

const (
	// firstRetry is how long a failed ask waits before it is asked again, twice as long after each failure that
	// follows, and lastRetry at most.
	firstRetry = time.Minute
	lastRetry  = time.Hour
)

// askKey names an ask: a collector's operation about a subject, of which one runs at a time.
type askKey struct {
	collector, operation string
	subject              playbook.Ref
}

// ask is what the runtime holds of an ask.
type ask struct {
	// requested is the type that Ask asked the operation for, until an answer; "": none.
	requested string
	// cancel stops the goroutine that keeps the ask, asking or waiting to ask again, and done closes once it stopped;
	// both nil while none does.
	cancel context.CancelFunc
	done   chan struct{}
	// failure is how its last ask failed, "<code>: <message>"; "" since an answer.
	failure string
	// delay is how long it waits after its next failure; 0 before the first.
	delay time.Duration
	// torn says that a write of its answer failed after a record of the earlier answer went or one of its own was
	// written: the ask is due, whatever the hub holds, until it writes an answer whole.
	torn bool
	// changes counts what asked its answer again: an input that the operation consumes with Ask, or a feed of its
	// collector, that changed, or a start that found either changed. asked is the count when the running ask read its
	// inputs, and answered the count that its last answer took in: while changes is above answered, it is due.
	changes, asked, answered int
	// read says whether a run read its answer, of an operation on request, as Readers told the upkeep when it last
	// looked, at two thirds of the answer's maximum age or later.
	read bool
}

// whyKey names what the runtime told of: why no record of evidenceType is about about.
type whyKey struct {
	evidenceType string
	about        playbook.Ref
}

// question is what an ask sends, and what checks its answer.
type question struct {
	op      catalog.Operation
	checker *collector.Checker
	inputs  []string // the names of the records of its inputs
	feeds   string   // the collector's feeds, the answer's stamp
	built   string   // records.AnnotationFeedsBuilt of the feeds that the runtime knows; "": none says
}

// Ask asks the operation that answers evidenceType for subject's kind about subject: a key's group, kind and name from
// the engine, or a subject of any kind, with its cluster and namespace. It asks once the subject has a fresh record of
// each type that the operation consumes, and not while the runtime holds a fresh record of evidenceType about the
// subject from the operation's collector: the engine's index can be behind an answer that it asks for again.
//
// shortcut: a request that fails is asked again until it is answered, an hour apart at most, also once no run reads it;
// drop it when Readers gives no run, once the hub's collectors fail for long.
func (r *Runtime) Ask(evidenceType string, subject playbook.Ref) {
	ops := r.opts.Catalog.Operations()
	op, ok := answering(ops, evidenceType, subject.GroupKind())
	if !ok {
		return
	}
	now := r.opts.Clock.Now()
	r.mu.Lock()
	if !r.holdsFresh(op.Collector, evidenceType, subject, now) {
		r.askOf(askKey{collector: op.Collector, operation: op.Name, subject: subject}).requested = evidenceType
	}
	r.mu.Unlock()
	r.consider(subject)
}

// Why says why no fresh record of evidenceType is about about, as the operations know it: "" when no operation answers
// the type for about's kind; "<operation> of <collector> waits for <type>" while the subject has no fresh record of a
// type that it consumes, followed by why that is missing; "<operation> of <collector> failed: <code>: <message>" after
// its last ask failed; and "<operation> of <collector> hasn't answered yet" otherwise. The runtime keeps what it said,
// and queues the runs that read the type about the subject when that changes.
func (r *Runtime) Why(evidenceType string, about playbook.Ref) string {
	ops := r.opts.Catalog.Operations()
	now := r.opts.Clock.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	why := r.whyOf(ops, evidenceType, about, now)
	if why != "" {
		if r.told[about] == nil {
			r.told[about] = map[string]string{}
		}
		r.told[about][evidenceType] = why
	}
	return why
}

// whyOf returns what Why says, for a type that seen doesn't hold yet. r.mu is held.
func (r *Runtime) whyOf(ops []catalog.Operation, evidenceType string, about playbook.Ref, now time.Time) string {
	return r.whyAmong(ops, evidenceType, about, now, map[string]bool{evidenceType: true})
}

// whyAmong returns what Why says of evidenceType, and of each type that it waits for, which seen doesn't hold yet, so
// that operations that consume each other's types end. r.mu is held.
func (r *Runtime) whyAmong(ops []catalog.Operation, evidenceType string, about playbook.Ref, now time.Time,
	seen map[string]bool) string {
	op, ok := answering(ops, evidenceType, about.GroupKind())
	if !ok {
		return ""
	}
	name := op.Name + " of " + op.Collector
	if _, missing := r.inputsOf(op, about, now); missing != "" {
		why := name + " waits for " + missing
		if !seen[missing] {
			seen[missing] = true
			if inner := r.whyAmong(ops, missing, about, now, seen); inner != "" {
				why += ": " + inner
			}
		}
		return why
	}
	if a := r.asks[askKey{collector: op.Collector, operation: op.Name, subject: about}]; a != nil && a.failure != "" {
		return name + " failed: " + a.failure
	}
	return name + " hasn't answered yet"
}

// consider notes whether stream records are about subjects, starts the asks about them that are wanted and don't run,
// and queues the runs that read a type whose why about one of them changed.
func (r *Runtime) consider(subjects ...playbook.Ref) {
	ops := r.opts.Catalog.Operations()
	now := r.opts.Clock.Now()
	r.mu.Lock()
	for _, subject := range subjects {
		r.track(ops, subject, now)
		for _, op := range ops {
			k := askKey{collector: op.Collector, operation: op.Name, subject: subject}
			if kindOf(op.Subject) == subject.GroupKind() && r.wanted(ops, k, op, now) {
				r.start(k)
			}
		}
	}
	changed := r.retold(ops, subjects, now)
	r.mu.Unlock()
	r.queueReaders(changed)
}

// considerAll considers every subject that a record is about, and those that Ask asked about.
func (r *Runtime) considerAll() {
	r.mu.Lock()
	subjects := make([]playbook.Ref, 0, len(r.bySubject))
	for subject := range r.bySubject {
		subjects = append(subjects, subject)
	}
	for k, a := range r.asks {
		if a.requested != "" {
			subjects = append(subjects, k.subject)
		}
	}
	r.mu.Unlock()
	r.consider(subjects...)
}

// retell queues the runs that read a type whose why about one of subjects changed.
func (r *Runtime) retell(subjects ...playbook.Ref) {
	ops := r.opts.Catalog.Operations()
	now := r.opts.Clock.Now()
	r.mu.Lock()
	changed := r.retold(ops, subjects, now)
	r.mu.Unlock()
	r.queueReaders(changed)
}

// retellAll queues the runs that read a type whose why changed about any subject that the runtime told of.
func (r *Runtime) retellAll() {
	r.mu.Lock()
	subjects := make([]playbook.Ref, 0, len(r.told))
	for subject := range r.told {
		subjects = append(subjects, subject)
	}
	r.mu.Unlock()
	r.retell(subjects...)
}

// retold says again what the runtime told about subjects, keeps what changed, and returns what did. r.mu is held.
func (r *Runtime) retold(ops []catalog.Operation, subjects []playbook.Ref, now time.Time) []whyKey {
	var changed []whyKey
	for _, subject := range subjects {
		for evidenceType, was := range r.told[subject] {
			is := r.whyOf(ops, evidenceType, subject, now)
			if is == was {
				continue
			}
			if is == "" {
				delete(r.told[subject], evidenceType)
			} else {
				r.told[subject][evidenceType] = is
			}
			changed = append(changed, whyKey{evidenceType: evidenceType, about: subject})
		}
	}
	return changed
}

// queueReaders queues the runs that read each type about each subject of changed.
func (r *Runtime) queueReaders(changed []whyKey) {
	for _, c := range changed {
		if keys := r.opts.Readers(c.evidenceType, c.about); len(keys) > 0 {
			r.opts.Queue(keys)
		}
	}
}

// wanted says whether the ask k of op is to start: none runs, and it is due. r.mu is held.
func (r *Runtime) wanted(ops []catalog.Operation, k askKey, op catalog.Operation, now time.Time) bool {
	if a := r.asks[k]; a != nil && a.cancel != nil {
		return false
	}
	return r.due(ops, k, op, now)
}

// due says whether the ask k of op is to run: its collector is Ready, the subject has a fresh record of each type that
// op consumes, and either a write of its answer broke off, Ask asked for a type of which the runtime holds no fresh
// record about the subject, op is asked for every subject, and the subject has a stream record but no whole answer of
// op's, or op is asked on request and the runtime holds a fresh part of its answer, as after someone deleted a record
// of it, so that no run reads what is left of it past a change of its inputs or feeds. With one, the ask is due when an
// input or a feed that changed asks it again, and when it reached two thirds of its maximum age while something needs
// it: a stream record about the subject, for an operation of every subject, or a run that reads it, as the upkeep last
// looked, for one on request. r.mu is held.
func (r *Runtime) due(ops []catalog.Operation, k askKey, op catalog.Operation, now time.Time) bool {
	if c := r.collectors[k.collector]; c == nil || !c.ready {
		return false
	}
	if _, missing := r.inputsOf(op, k.subject, now); missing != "" {
		return false
	}
	a := r.asks[k]
	if a != nil && (a.torn || a.requested != "" && !r.holdsFresh(k.collector, a.requested, k.subject, now)) {
		return true
	}
	streamed := op.When == configv1alpha1.OperationWhenEverySubject && r.streamed(ops, k.subject)
	if !r.answered(op, k.subject) {
		return streamed || op.When == configv1alpha1.OperationWhenOnRequest && r.holdsFreshPart(op, k.subject, now)
	}
	if a != nil && a.changes > a.answered {
		return true
	}
	renew, _ := r.deadlinesOf(op, k.subject)
	return !renew.IsZero() && !now.Before(renew) && (streamed || a != nil && a.read)
}

// inputsOf returns the names of the fresh records about subject of each type that op consumes, sorted, and the first
// type of which none is fresh; "" when each has one. r.mu is held.
func (r *Runtime) inputsOf(op catalog.Operation, subject playbook.Ref, now time.Time) ([]string, string) {
	var names []string
	for _, consumed := range op.Consumes {
		found := false
		for name := range r.bySubject[subject] {
			if rec := r.records[name]; rec.Type == consumed.Type && r.fresh(rec, now) {
				names, found = append(names, name), true
			}
		}
		if !found {
			return nil, consumed.Type
		}
	}
	slices.Sort(names)
	return names, ""
}

// fresh says whether rec is current at now, by the hub's clock, as the engine's runs read it. One that is dated ahead
// comes to count by time alone, which the next heartbeat, a minute later at most while a collector lives, considers:
// an operation that waits for it is asked then. One that was answered meanwhile without it, on another record of its
// type, takes it in at its renewal, or at the next compare if the operation consumes the type with Ask, the gap that
// compare documents for stale inputs.
func (r *Runtime) fresh(rec playbook.Record, now time.Time) bool {
	current, _ := playbook.Current(rec.Type, rec, now, r.opts.Catalog.MaxAge,
		func(source, cluster string) bool { return r.opts.Catalog.Fresh(source, cluster, now) })
	return current
}

// streamed says whether a stream record is about subject: one that is no answer, of a type that no operation of its
// source produces. An answer stays one when nothing says so any more, as while its collector is away, or once the
// collector gives the type under another name. r.mu is held.
func (r *Runtime) streamed(ops []catalog.Operation, subject playbook.Ref) bool {
	for name := range r.bySubject[subject] {
		rec := r.records[name]
		if !isAnswer(rec) && !slices.ContainsFunc(ops, func(op catalog.Operation) bool {
			return op.Collector == rec.Source && slices.Contains(op.Produces, rec.Type)
		}) {
			return true
		}
	}
	return false
}

// answered says whether the runtime holds op's answer about subject whole: a record of it each of whose answer's
// records, as records.AnnotationAnswer names them, it holds with the digest named. A record without the annotation, as
// one written by hand, counts as whole. An answer of which a record went, or which a write that broke off left mixed
// with an earlier one, is missing. r.mu is held.
func (r *Runtime) answered(op catalog.Operation, subject playbook.Ref) bool {
	for name := range r.bySubject[subject] {
		if rec := r.records[name]; answers(op, rec) && r.whole(op, subject, rec) {
			return true
		}
	}
	return false
}

// whole says whether the runtime holds each record that rec, a record of op's answer about subject, names in
// records.AnnotationAnswer, with the digest named; true without the annotation. r.mu is held.
func (r *Runtime) whole(op catalog.Operation, subject playbook.Ref, rec playbook.Record) bool {
	stamp, stamped := rec.Annotations[records.AnnotationAnswer]
	if !stamped {
		return true
	}
	held := map[string]string{} // the digest of each record of op's answer about subject, by its type
	for name := range r.bySubject[subject] {
		if other := r.records[name]; answers(op, other) {
			held[other.Type] = other.Annotations[records.AnnotationDigest]
		}
	}
	for named := range strings.SplitSeq(stamp, ",") {
		evidenceType, digest, _ := strings.Cut(named, "=")
		if found, ok := held[evidenceType]; !ok || found != digest {
			return false
		}
	}
	return true
}

// holds says whether the runtime holds a record about subject of op's answer, whole or not. r.mu is held.
func (r *Runtime) holds(op catalog.Operation, subject playbook.Ref) bool {
	for name := range r.bySubject[subject] {
		if answers(op, r.records[name]) {
			return true
		}
	}
	return false
}

// answers says whether rec is of op's answer: of a type that op produces, which op's collector delivered on the hub.
func answers(op catalog.Operation, rec playbook.Record) bool {
	return rec.Source == op.Collector && rec.Cluster == "" && slices.Contains(op.Produces, rec.Type)
}

// holdsFreshPart says whether the runtime holds a fresh record about subject of op's answer, whole or not. r.mu is
// held.
func (r *Runtime) holdsFreshPart(op catalog.Operation, subject playbook.Ref, now time.Time) bool {
	for name := range r.bySubject[subject] {
		if rec := r.records[name]; answers(op, rec) && r.fresh(rec, now) {
			return true
		}
	}
	return false
}

// holdsFresh says whether the runtime holds a fresh record of evidenceType about subject, which source delivered on
// the hub. r.mu is held.
func (r *Runtime) holdsFresh(source, evidenceType string, subject playbook.Ref, now time.Time) bool {
	for name := range r.bySubject[subject] {
		if rec := r.records[name]; rec.Source == source && rec.Cluster == "" && rec.Type == evidenceType && r.fresh(rec, now) {
			return true
		}
	}
	return false
}

// askOf returns the ask k, held from now on. r.mu is held.
func (r *Runtime) askOf(k askKey) *ask {
	a := r.asks[k]
	if a == nil {
		a = &ask{}
		r.asks[k] = a
	}
	return a
}

// start starts a goroutine under Start's context that keeps the ask k until it has its answer, it is no longer due, or
// the context ends; none before Start or after. r.mu is held.
func (r *Runtime) start(k askKey) {
	if r.ctx == nil {
		return
	}
	a := r.askOf(k)
	ctx, cancel := context.WithCancel(r.ctx)
	done := make(chan struct{})
	a.cancel, a.done = cancel, done
	r.running.Go(func() {
		defer close(done)
		r.keep(ctx, k)
		cancel()
		r.finish(k, done)
	})
}

// keep asks k, and after a failure asks again once its backoff passed, while it is due, until ctx ends.
func (r *Runtime) keep(ctx context.Context, k askKey) {
	for {
		retryAfter := r.askOnce(ctx, k)
		if retryAfter == 0 || !r.sleep(ctx, retryAfter) || !r.stillDue(k) {
			return
		}
	}
}

// sleep waits for d on the clock; false when ctx ends first.
func (r *Runtime) sleep(ctx context.Context, d time.Duration) bool {
	timer := r.opts.Clock.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C():
		return true
	}
}

// stillDue says whether the ask k is still due, now that it waited to be asked again.
func (r *Runtime) stillDue(k askKey) bool {
	ops := r.opts.Catalog.Operations()
	now := r.opts.Clock.Now()
	op, ok := operationOf(ops, k)
	r.mu.Lock()
	defer r.mu.Unlock()
	return ok && r.due(ops, k, op, now)
}

// finish records that the goroutine that kept the ask k, whose done it was, stopped, drops the ask when nothing of it
// is left to hold, and considers its subject again: an ask that came while it ran, or a change that asks it again.
func (r *Runtime) finish(k askKey, done chan struct{}) {
	r.mu.Lock()
	if a := r.asks[k]; a != nil && a.done == done {
		a.cancel, a.done = nil, nil
		if a.requested == "" && a.failure == "" && !a.torn && a.changes == a.answered {
			delete(r.asks, k)
		}
	}
	r.mu.Unlock()
	r.consider(k.subject)
}

// askOnce asks k once its collector has a slot free, and returns how long to wait before it is asked again after a
// failure; 0 once it has its answer, it is no longer due, or ctx ended.
func (r *Runtime) askOnce(ctx context.Context, k askKey) time.Duration {
	var c configv1alpha1.Collector
	if err := r.opts.Collectors.Get(ctx, client.ObjectKey{Name: k.collector}, &c); err != nil {
		return r.fail(ctx, k, err)
	}
	own := int(ptr.Deref(c.Spec.MaxConcurrentOperations, defaultConcurrency))
	if !r.acquire(ctx, k.collector, own) {
		return 0
	}
	asked, err := r.call(ctx, k, settingsOf(&c))
	r.release(k.collector, own, asked && err == nil, err != nil && statusOf(err).Code() == codes.ResourceExhausted)
	switch {
	case err != nil:
		return r.fail(ctx, k, err)
	case asked:
		r.succeed(k)
	}
	return 0
}

// call asks k as the runtime holds it now, and stores its answer; false when it is no longer to ask, as its
// operation, its collector's readiness or one of its inputs went.
func (r *Runtime) call(ctx context.Context, k askKey, settings []byte) (bool, error) {
	q, ok := r.question(k)
	if !ok {
		return false, nil
	}
	req, inputs, err := r.request(ctx, k, q, settings)
	if err != nil || req == nil {
		return false, err
	}
	return true, r.answer(ctx, k, q, req, inputs)
}

// question returns what the ask k sends, as the runtime holds it now; false: it is no longer to ask. The changes that
// asked it again until now are those that its answer takes in.
func (r *Runtime) question(k askKey) (question, bool) {
	ops := r.opts.Catalog.Operations()
	now := r.opts.Clock.Now()
	op, ok := operationOf(ops, k)
	if !ok {
		return question{}, false
	}
	feeds := r.opts.Catalog.Feeds(k.collector)
	r.mu.Lock()
	defer r.mu.Unlock()
	c := r.collectors[k.collector]
	if c == nil || !c.ready {
		return question{}, false
	}
	inputs, missing := r.inputsOf(op, k.subject, now)
	if missing != "" {
		return question{}, false
	}
	if a := r.asks[k]; a != nil {
		a.asked = a.changes
	}
	q := question{op: op, checker: c.checker, inputs: inputs, feeds: feedsStamp(feeds)}
	if built := builtOf(c.known); !built.IsZero() {
		q.built = built.UTC().Format(time.RFC3339)
	}
	return q, true
}

// request returns the InvokeRequest of q about k's subject, its inputs read whole, and the stamp of those of a type
// that q's operation is asked again for; nil when one of them went meanwhile.
func (r *Runtime) request(ctx context.Context, k askKey, q question, settings []byte) (
	*collectorv1beta1.InvokeRequest, string, error) {
	cluster, err := r.opts.Context(ctx)
	if err != nil {
		return nil, "", fmt.Errorf("read the context of the cluster: %w", err)
	}
	s := k.subject
	req := &collectorv1beta1.InvokeRequest{
		Operation: k.operation, Settings: settings, Context: cluster,
		Subject: &collectorv1beta1.ObjectReference{Cluster: s.Cluster, Group: s.Group, Kind: s.Kind,
			Namespace: s.Namespace, Name: s.Name},
	}
	var asking []string
	for _, name := range q.inputs {
		rec, found, err := r.opts.Bodies.Record(ctx, name)
		if err != nil {
			return nil, "", err
		}
		if !found {
			// The hub no longer holds it, which the Hub's index tells later: until then, the ask would start again.
			r.mu.Lock()
			r.drop(name)
			r.mu.Unlock()
			return nil, "", nil
		}
		input, err := inputOf(rec)
		if err != nil {
			return nil, "", fmt.Errorf("encode the input %s: %w", name, err)
		}
		req.Inputs = append(req.Inputs, input)
		if asksAgain(q.op, rec.Type) {
			digest, err := digestOf(rec)
			if err != nil {
				return nil, "", fmt.Errorf("digest the input %s: %w", name, err)
			}
			asking = append(asking, name+"="+digest)
		}
	}
	return req, inputsStamp(asking), nil
}

// inputOf returns rec as an input on the wire, with its source and cluster: its data gzipped above
// collector.CompressAbove, as any record's.
//
// shortcut: an input is read decoded and encoded again, which holds several times its JSON in memory for the length of
// the ask, as many times at once as the collector takes asks; send the JSON that the hub stores, or its gzip, when
// inputs of several MiB, such as SBOMs, make the manager's memory tight.
func inputOf(rec playbook.Record) (*collectorv1beta1.Record, error) {
	r, err := recordOf(rec)
	if err != nil {
		return nil, err
	}
	p, err := r.Proto()
	if err != nil {
		return nil, err
	}
	p.Source, p.Cluster = rec.Source, rec.Cluster
	return p, nil
}

// recordOf returns rec, read whole, as a collector sends it: its data encoded again.
func recordOf(rec playbook.Record) (collector.Record, error) {
	data, err := json.Marshal(rec.Data)
	if err != nil {
		return collector.Record{}, err
	}
	var resources []collector.Ref // none, as a collector sends none
	if len(rec.Resources) > 0 {
		resources = make([]collector.Ref, len(rec.Resources))
		for i, resource := range rec.Resources {
			resources[i] = collector.Ref(resource)
		}
	}
	return collector.Record{Type: rec.Type, Subject: collector.Ref(rec.Subject), Resources: resources, Time: rec.Time,
		CoveragePercent: rec.CoveragePercent, Data: data}, nil
}

// digestOf returns the digest of rec, read whole: the one that it carries, and else the one that its writer would have
// set, of rec as a collector sends it, as the copier's digestOf does, so that a change of a record written by hand,
// which carries none, changes the stamp of the answers that it is an input of.
func digestOf(rec playbook.Record) (string, error) {
	if digest := rec.Annotations[records.AnnotationDigest]; digest != "" {
		return digest, nil
	}
	r, err := recordOf(rec)
	if err != nil {
		return "", err
	}
	return records.Digest(r), nil
}

// fail records how the ask k failed, and returns how long it waits before it is asked again: a minute after its first
// failure, twice as long after each that follows, an hour at most. An ask that ctx ended didn't fail.
func (r *Runtime) fail(ctx context.Context, k askKey, err error) time.Duration {
	if ctx.Err() != nil {
		return 0
	}
	failure := failureOf(err)
	r.mu.Lock()
	a := r.asks[k]
	if a == nil {
		r.mu.Unlock()
		return 0
	}
	a.failure = failure
	delay := cmp.Or(a.delay, firstRetry)
	a.delay = min(2*delay, lastRetry)
	r.mu.Unlock()
	logf.FromContext(ctx).Info("An operation failed, asking it again later", "collector", k.collector,
		"operation", k.operation, "subject", k.subject, "after", delay, "failure", failure)
	r.retell(k.subject)
	return delay
}

// succeed records that the ask k has its answer: how it failed, its backoff and its request end, and it took in the
// changes that asked it again until it read its inputs.
func (r *Runtime) succeed(k askKey) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if a := r.asks[k]; a != nil {
		a.failure, a.delay, a.requested, a.torn, a.answered = "", 0, "", false, a.asked
	}
}

// answering returns the operation among ops that answers evidenceType for kind: of the type's one producer, the first
// by its collector and name.
func answering(ops []catalog.Operation, evidenceType string, kind schema.GroupKind) (catalog.Operation, bool) {
	i := slices.IndexFunc(ops, func(op catalog.Operation) bool {
		return kindOf(op.Subject) == kind && slices.Contains(op.Produces, evidenceType)
	})
	if i < 0 {
		return catalog.Operation{}, false
	}
	return ops[i], true
}

// operationOf returns the operation among ops that k asks; false: the catalog no longer holds it.
func operationOf(ops []catalog.Operation, k askKey) (catalog.Operation, bool) {
	i := slices.IndexFunc(ops, func(op catalog.Operation) bool {
		return op.Collector == k.collector && op.Name == k.operation && kindOf(op.Subject) == k.subject.GroupKind()
	})
	if i < 0 {
		return catalog.Operation{}, false
	}
	return ops[i], true
}

// kindOf returns gk as the API machinery names a kind.
func kindOf(gk configv1alpha1.GroupKind) schema.GroupKind {
	return schema.GroupKind{Group: ptr.Deref(gk.Group, ""), Kind: gk.Kind}
}

// asksAgain says whether a change of an input of evidenceType asks op again: unless op consumes it with Ignore.
func asksAgain(op catalog.Operation, evidenceType string) bool {
	return slices.ContainsFunc(op.Consumes, func(c configv1alpha1.ConsumedType) bool {
		return c.Type == evidenceType && c.OnChange != configv1alpha1.OnChangeIgnore
	})
}

// inputsStamp returns records.AnnotationInputs of the inputs that ask again, each name=digest: the SHA-256 of them
// sorted and comma-separated, in hex.
func inputsStamp(inputs []string) string {
	sum := sha256.Sum256([]byte(strings.Join(slices.Sorted(slices.Values(inputs)), ",")))
	return hex.EncodeToString(sum[:])
}

// feedsStamp returns records.AnnotationFeeds of feeds: name=version of each, in their order, comma-separated.
func feedsStamp(feeds []collector.Feed) string {
	versions := make([]string, len(feeds))
	for i, feed := range feeds {
		versions[i] = feed.Name + "=" + feed.Version
	}
	return strings.Join(versions, ",")
}

// settingsOf returns the Collector's settings, or {} without any.
func settingsOf(c *configv1alpha1.Collector) []byte {
	if c.Spec.Settings == nil || len(c.Spec.Settings.Raw) == 0 {
		return []byte("{}")
	}
	return c.Spec.Settings.Raw
}
