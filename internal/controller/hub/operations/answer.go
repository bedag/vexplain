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
	"errors"
	"io"
	"maps"
	"slices"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/bedag/vexplain/internal/collector/records"
	"github.com/bedag/vexplain/internal/collector/streams"
	"github.com/bedag/vexplain/internal/playbook"
	"github.com/bedag/vexplain/internal/text"
	collectorv1beta1 "github.com/bedag/vexplain/sdk/api/collector/v1beta1"
	"github.com/bedag/vexplain/sdk/collector"
)

// writeTimeout bounds the writes of an answer once they have begun, and then the cleanup of writes that failed: no
// cancellation cuts them, so that the hub holds an answer whole or none of it. Together they stay within the 30 seconds
// that the manager's graceful stop waits for its runnables.
const writeTimeout = 15 * time.Second

// answer asks k's collector the question req within its operation's timeout, and stores what it answers once its
// stream ended without an error, stamped with inputs, the stamp of its inputs, q's feeds and when they were built,
// and what the answer holds. An answer that is stale on arrival is stored, and fails.
func (r *Runtime) answer(ctx context.Context, k askKey, q question, req *collectorv1beta1.InvokeRequest,
	inputs string) error {
	answer, err := r.invoke(ctx, k, q, req)
	if err != nil {
		return err
	}
	stamps := map[string]string{records.AnnotationInputs: inputs, records.AnnotationFeeds: q.feeds,
		records.AnnotationAnswer: answerStamp(answer)}
	if q.built != "" {
		stamps[records.AnnotationFeedsBuilt] = q.built
	}
	if err := r.store(ctx, k, q, answer, stamps); err != nil {
		return err
	}
	return r.arrived(k, answer)
}

// answerStamp returns records.AnnotationAnswer of answer: type=digest of each of its records, sorted by type,
// comma-separated.
func answerStamp(answer []collector.Record) string {
	held := make([]string, len(answer))
	for i, rec := range slices.SortedFunc(slices.Values(answer), func(a, b collector.Record) int {
		return strings.Compare(a.Type, b.Type)
	}) {
		held[i] = rec.Type + "=" + records.Digest(rec)
	}
	return strings.Join(held, ",")
}

// arrived returns why answer, which store wrote, is stale on arrival: a record of it is past two thirds of its maximum
// age, when it is due to be renewed, or the runtime holds no fresh record about k's subject of the type that Ask asked
// for. Asked again at once, as the record's renewal or the run that reads it would ask, the collector would answer the
// same, as fast as it answers: the ask fails, and is asked again after its backoff.
func (r *Runtime) arrived(k askKey, answer []collector.Record) error {
	now := r.opts.Clock.Now()
	for _, rec := range answer {
		if maxAge := r.opts.Catalog.MaxAge(rec.Type, k.collector); maxAge > 0 && !now.Before(rec.Time.Add(maxAge*2/3)) {
			return status.Errorf(codes.Internal, "the answer is stale on arrival: its record of %s is older than two "+
				"thirds of its maximum age", rec.Type)
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if a := r.asks[k]; a != nil && a.requested != "" && !r.holdsFresh(k.collector, a.requested, k.subject, now) {
		return status.Errorf(codes.Internal, "the answer is stale on arrival: it holds no fresh record of %s",
			a.requested)
	}
	return nil
}

// invoke calls the operation with req, and returns the records of its answer, each checked, once its stream ended
// without an error. The call has the operation's timeout as its deadline. A record that the runtime refuses refuses the
// whole answer: its refusal is the error.
func (r *Runtime) invoke(ctx context.Context, k askKey, q question, req *collectorv1beta1.InvokeRequest) (
	[]collector.Record, error) {
	timeout := cmp.Or(time.Duration(q.op.TimeoutSeconds)*time.Second, collector.DefaultTimeout)
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	stream, err := r.opts.Pool.Invoke(ctx, k.collector, req)
	if err != nil {
		return nil, err
	}
	var answer []collector.Record
	for {
		resp, err := stream.Recv()
		switch {
		case errors.Is(err, io.EOF) && len(answer) == 0:
			return nil, status.Error(codes.Internal, `the answer holds no record, and "no" is a record too`)
		case errors.Is(err, io.EOF):
			return answer, nil
		case err != nil:
			return nil, err
		}
		rec, err := r.check(k, q, answer, resp.GetRecord())
		if err != nil {
			return nil, err
		}
		answer = append(answer, rec)
	}
}

// check returns p, a record of the answer to k after answer, the records before it, once it passes collector.RecordOf
// and the collector's Checker, isn't dated ahead by the hub's clock where the collector declares a maximum age of its
// type, is of a type that the operation produces and that answer doesn't hold, is about the subject, and fits the hub;
// else a *collector.Refusal, which it counts under p's type. The Checker doesn't know an age that only spec.produces
// gives: such a record is stored, and the catalog's age keeps it from counting while it is dated ahead.
func (r *Runtime) check(k askKey, q question, answer []collector.Record, p *collectorv1beta1.Record) (
	collector.Record, error) {
	rec, err := collector.RecordOf(p)
	switch {
	case err != nil:
	case !slices.Contains(q.op.Produces, rec.Type):
		err = &collector.Refusal{Reason: collector.ReasonUndeclaredType,
			Message: "the record's type isn't one that the operation produces"}
	case rec.Subject != collector.Ref(k.subject):
		err = &collector.Refusal{Reason: collector.ReasonMalformed,
			Message: "the record is about another subject than the operation was asked about"}
	case slices.ContainsFunc(answer, func(before collector.Record) bool { return before.Type == rec.Type }):
		err = &collector.Refusal{Reason: collector.ReasonMalformed, Message: "the record is the answer's second of its type"}
	default:
		if err = cmp.Or(q.checker.Check(rec), q.checker.CheckTime(rec, r.opts.Clock.Now())); err == nil {
			err = streams.CheckSize(rec, r.opts.Store.Limit())
		}
	}
	var refusal *collector.Refusal
	if errors.As(err, &refusal) {
		r.refusals.Add(k.collector, p.GetType(), refusal, r.opts.Clock.Now())
	}
	return rec, err
}

// store writes answer, each record with stamps, in place of the collector's records of q's operation's types about
// k's subject: those of the types that it leaves out go first, so that a write that breaks off never leaves a newer
// record beside an older one of a left-out type. It holds each record that it wrote as soon as it is written, before
// the Hub's index hands it on, so that it doesn't ask again for what it just wrote, and so that a Forget that races the
// write deletes it.
//
// The hub holds an answer whole or none of it. A cancellation of the ask, as by Sync, Forget or the manager's stop,
// doesn't cut the writes once they have begun: they run to their end within writeTimeout. A write that fails after a
// left-out type was deleted or the first record was written deletes the collector's records of the operation's
// types about the subject, so that they read as missing rather than as a mix of two answers, and the ask stays due
// until it writes an answer whole. A failure before either leaves the earlier answer as it was.
//
// shortcut: a cleanup that fails too, or a stop that cuts the writes anyway, as a lost leadership does at once, leaves
// the records written so far beside the earlier answer's others. Each record names the records of its answer, so that
// the runtime reads such an answer as missing, also after a restart, and asks it again; the rules read the records
// held until it writes a whole one. Have the engine read an answer that isn't whole as missing too, if that shows.
func (r *Runtime) store(ctx context.Context, k askKey, q question, answer []collector.Record, stamps map[string]string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	writing, cancel := context.WithTimeout(context.WithoutCancel(ctx), writeTimeout)
	defer cancel()
	answered := map[string]bool{}
	for _, rec := range answer {
		answered[rec.Type] = true
	}
	begun := false // a left-out type was deleted, or a record of this answer written
	for _, evidenceType := range q.op.Produces {
		if answered[evidenceType] {
			continue
		}
		name := r.opts.Store.Name(k.collector, evidenceType, collector.Ref(k.subject))
		if err := r.opts.Store.Delete(writing, name); err != nil {
			return r.broken(ctx, k, q, begun, err)
		}
		begun = true
		r.mu.Lock()
		r.drop(name)
		r.mu.Unlock()
	}
	for _, rec := range answer {
		// An answer is written whatever digest the hub holds: data asked again unchanged takes its new time and stamps.
		name, digest, err := r.opts.Store.Put(writing, k.collector, rec, "", stamps)
		var refusal *collector.Refusal
		if errors.As(err, &refusal) {
			r.refusals.Add(k.collector, rec.Type, refusal, r.opts.Clock.Now())
		}
		if err != nil {
			return r.broken(ctx, k, q, begun, err)
		}
		begun = true
		annotations := maps.Clone(stamps)
		annotations[records.AnnotationDigest] = digest
		r.mu.Lock()
		r.hold(playbook.Record{Name: name, Source: k.collector, Type: rec.Type, Time: rec.Time,
			Subject: playbook.Ref(rec.Subject), Annotations: annotations})
		r.mu.Unlock()
	}
	return nil
}

// broken returns err, why a write of the answer to k failed. When begun says that a record of the earlier answer went
// or one of its own was written, it first marks the ask torn, due until it writes an answer whole, and deletes, as far
// as it can within writeTimeout, whatever ctx says, the collector's records of q's operation's types about the subject.
func (r *Runtime) broken(ctx context.Context, k askKey, q question, begun bool, err error) error {
	if !begun {
		return err
	}
	r.mu.Lock()
	if a := r.asks[k]; a != nil {
		a.torn = true
	}
	r.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), writeTimeout)
	defer cancel()
	for _, evidenceType := range q.op.Produces {
		name := r.opts.Store.Name(k.collector, evidenceType, collector.Ref(k.subject))
		if r.opts.Store.Delete(ctx, name) == nil {
			r.mu.Lock()
			r.drop(name)
			r.mu.Unlock()
		}
	}
	return err
}

// statusOf returns the gRPC status that err carries: the collector's, also within the pool's error; a context's error
// as gRPC names it; and anything else as Unknown.
func statusOf(err error) *status.Status {
	var carrier interface{ GRPCStatus() *status.Status }
	switch {
	case errors.As(err, &carrier):
		return carrier.GRPCStatus()
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return status.FromContextError(err)
	default:
		return status.New(codes.Unknown, err.Error())
	}
}

// failureOf says how an ask failed: the reason of the record that it refused, or the code of the call's status, each
// with its message. A status's message is the collector's text: it is made printable, and cut.
func failureOf(err error) string {
	var refusal *collector.Refusal
	if errors.As(err, &refusal) {
		return refusal.Reason + ": " + refusal.Message
	}
	s := statusOf(err)
	return s.Code().String() + ": " + text.CutChars(text.Printable(s.Message()), maxFailureLength)
}
