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

// Package api is the ledger in the hub API server: each entry a LedgerEntry, named by its run and its number, so that
// the name is the lock between replicas that append to one run at once.
package api

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	fleetv1beta1 "github.com/bedag/vexplain/api/fleet/v1beta1"
	"github.com/bedag/vexplain/internal/agent/evidence"
	"github.com/bedag/vexplain/internal/agent/ledger"
	"github.com/bedag/vexplain/internal/fleetclient"
)

// gzipAboveBytes is the size of output above which an entry stores it gzipped.
const gzipAboveBytes = 64 << 10

type hubLedger struct{ hub client.Client }

// New returns the ledger in the hub API server that hub reaches. hub reads the server itself, not a cache, so that a
// run's entries are whole as soon as they are written.
func New(hub client.Client) ledger.Ledger { return hubLedger{hub} }

// Append lists the run's names, takes the highest number plus one and creates the entry under it. When another
// replica took that name first, it lists again and takes the next. A run with a submission takes no more entries.
func (l hubLedger) Append(ctx context.Context, assessment string, attempt int32, e ledger.Entry) (ledger.Entry, error) {
	switch {
	case e.Time.IsZero():
		return ledger.Entry{}, ledger.ErrNoTime
	case len(e.Output) > ledger.MaxOutputBytes:
		return ledger.Entry{}, ledger.ErrTooLarge
	}
	obj, err := object(assessment, attempt, e)
	if err != nil {
		return ledger.Entry{}, err
	}
	var taken int32 // the highest number that a create found taken
	for {
		names := &metav1.PartialObjectMetadataList{}
		names.SetGroupVersionKind(fleetv1alpha1.SchemeGroupVersion.WithKind("LedgerEntryList"))
		if err := fleetclient.List(ctx, l.hub, names, runOf(assessment, attempt)); err != nil {
			return ledger.Entry{}, err
		}
		n := taken
		for _, m := range names.Items {
			if m.Labels[fleetv1alpha1.LabelSubmission] == "true" {
				return ledger.Entry{}, ledger.ErrEnded
			}
			n = max(n, number(m.Name[strings.LastIndexByte(m.Name, '-')+1:]))
		}
		n++
		obj.ID, obj.ResourceVersion = "ev-"+strconv.Itoa(int(n)), ""
		obj.Identify()
		err := l.hub.Create(ctx, obj)
		switch {
		case apierrors.IsAlreadyExists(err):
			taken = n
			continue
		case apierrors.IsRequestEntityTooLargeError(err):
			return ledger.Entry{}, ledger.ErrTooLarge
		case err != nil:
			return ledger.Entry{}, err
		}
		e.ID = obj.ID
		return e, nil
	}
}

// Begin creates the run's first entry, whose name is the lock: the replica that loses finds it taken.
func (l hubLedger) Begin(ctx context.Context, assessment string, attempt int32, e ledger.Entry) (ledger.Entry, error) {
	switch {
	case e.Kind != fleetv1alpha1.LedgerEntryStart:
		return ledger.Entry{}, ledger.ErrNotStart
	case e.Time.IsZero():
		return ledger.Entry{}, ledger.ErrNoTime
	case len(e.Output) > ledger.MaxOutputBytes:
		return ledger.Entry{}, ledger.ErrTooLarge
	}
	obj, err := object(assessment, attempt, e)
	if err != nil {
		return ledger.Entry{}, err
	}
	obj.ID = "ev-1"
	obj.Identify()
	switch err := l.hub.Create(ctx, obj); {
	case apierrors.IsAlreadyExists(err):
		return ledger.Entry{}, ledger.ErrTaken
	case apierrors.IsRequestEntityTooLargeError(err):
		return ledger.Entry{}, ledger.ErrTooLarge
	case err != nil:
		return ledger.Entry{}, err
	}
	e.ID = obj.ID
	return e, nil
}

func (l hubLedger) Entries(ctx context.Context, assessment string, attempt int32) ([]ledger.Entry, error) {
	objs, err := l.list(ctx, runOf(assessment, attempt))
	if err != nil {
		return nil, err
	}
	entries := make([]ledger.Entry, 0, len(objs))
	for i := range objs {
		e, err := entry(&objs[i])
		if err != nil {
			return nil, err
		}
		entries = append(entries, e)
	}
	return entries, nil
}

func (l hubLedger) Submission(ctx context.Context, assessment string, attempt int32) (*ledger.Submission, error) {
	selector := runOf(assessment, attempt)
	selector[fleetv1alpha1.LabelSubmission] = "true"
	objs, err := l.list(ctx, selector)
	if err != nil || len(objs) == 0 {
		return nil, err
	}
	out, err := decode(&objs[0])
	if err != nil {
		return nil, err
	}
	var s ledger.Submission
	if err := json.Unmarshal(out, &s); err != nil {
		return nil, fmt.Errorf("the submission %s: %w", objs[0].ID, err)
	}
	return &s, nil
}

// list returns the entries that selector takes, in the order of their numbers.
func (l hubLedger) list(ctx context.Context, selector client.MatchingLabels) ([]fleetv1alpha1.LedgerEntry, error) {
	var list fleetv1alpha1.LedgerEntryList
	if err := fleetclient.List(ctx, l.hub, &list, selector); err != nil {
		return nil, err
	}
	slices.SortFunc(list.Items, func(a, b fleetv1alpha1.LedgerEntry) int {
		return cmp.Compare(number(strings.TrimPrefix(a.ID, "ev-")), number(strings.TrimPrefix(b.ID, "ev-")))
	})
	return list.Items, nil
}

// runOf returns the labels of a run's entries.
func runOf(assessment string, attempt int32) client.MatchingLabels {
	return fleetv1alpha1.LedgerEntry{Assessment: assessment, Attempt: attempt}.DerivedLabels()
}

// number reads an entry's number; 0 when s holds none, which no entry has.
func number(s string) int32 {
	n, _ := strconv.ParseInt(s, 10, 32)
	return int32(n)
}

// object returns e as the LedgerEntry of the run, without its ID.
func object(assessment string, attempt int32, e ledger.Entry) (*fleetv1alpha1.LedgerEntry, error) {
	obj := &fleetv1alpha1.LedgerEntry{
		Assessment: assessment, Attempt: attempt, EntryKind: e.Kind, CallResult: fleetv1alpha1.CallFailed,
		Time: metav1.NewTime(e.Time),
	}
	if e.OK {
		obj.CallResult = fleetv1alpha1.CallSucceeded
	}
	if e.Tool != "" {
		obj.Tool = ptr.To(e.Tool)
	}
	if len(e.Arguments) > 0 {
		obj.Arguments = ptr.To(string(e.Arguments))
	}
	if e.Error != "" {
		obj.Error = ptr.To(e.Error)
	}
	if e.Duration != 0 {
		obj.DurationMilliseconds = ptr.To(e.Duration.Milliseconds())
	}
	if r := e.Record; r != nil {
		obj.Record = &fleetv1alpha1.LedgerRecord{
			Type: r.Type, Source: r.Source, Cluster: r.Cluster, Subject: r.Subject, Resources: r.Resources,
			Time: metav1.NewTime(r.Time), CoveragePercent: r.CoveragePercent,
		}
		if r.StaleSince != nil {
			obj.Record.StaleSince = ptr.To(metav1.NewTime(*r.StaleSince))
		}
	}
	obj.Output = e.Output
	if len(e.Output) > gzipAboveBytes {
		var zipped bytes.Buffer
		zw := gzip.NewWriter(&zipped)
		if _, err := zw.Write(e.Output); err != nil {
			return nil, err
		}
		if err := zw.Close(); err != nil {
			return nil, err
		}
		if zipped.Len() < len(e.Output) {
			obj.Output, obj.OutputContentEncoding = zipped.Bytes(), ptr.To(fleetv1beta1.DataContentEncodingGzip)
		}
	}
	return obj, nil
}

// entry returns obj as an entry of the ledger.
func entry(obj *fleetv1alpha1.LedgerEntry) (ledger.Entry, error) {
	out, err := decode(obj)
	if err != nil {
		return ledger.Entry{}, err
	}
	e := ledger.Entry{
		ID: obj.ID, Kind: obj.EntryKind, Tool: ptr.Deref(obj.Tool, ""), OK: obj.CallResult == fleetv1alpha1.CallSucceeded,
		Error: ptr.Deref(obj.Error, ""), Duration: time.Duration(ptr.Deref(obj.DurationMilliseconds, 0)) * time.Millisecond,
		Output: out, Time: obj.Time.UTC(),
	}
	if obj.Arguments != nil {
		e.Arguments = json.RawMessage(*obj.Arguments)
	}
	if r := obj.Record; r != nil {
		e.Record = &evidence.Record{
			Type: r.Type, Source: r.Source, Cluster: r.Cluster, Subject: r.Subject, Resources: r.Resources,
			Time: r.Time.UTC(), CoveragePercent: r.CoveragePercent,
		}
		if r.StaleSince != nil {
			e.Record.StaleSince = ptr.To(r.StaleSince.UTC())
		}
	}
	return e, nil
}

// decode returns obj's output as it was given.
func decode(obj *fleetv1alpha1.LedgerEntry) ([]byte, error) {
	switch {
	case len(obj.Output) == 0:
		return nil, nil
	case obj.OutputContentEncoding == nil:
		return obj.Output, nil
	case *obj.OutputContentEncoding != fleetv1beta1.DataContentEncodingGzip:
		return nil, fmt.Errorf("the entry %s: unknown output encoding %q", obj.ID, *obj.OutputContentEncoding)
	}
	zr, err := gzip.NewReader(bytes.NewReader(obj.Output))
	if err != nil {
		return nil, fmt.Errorf("the entry %s: %w", obj.ID, err)
	}
	// No more than the ledger takes, so that a stored output can't unpack without bound.
	out, err := io.ReadAll(io.LimitReader(zr, ledger.MaxOutputBytes+1))
	switch {
	case err != nil:
		return nil, fmt.Errorf("the entry %s: %w", obj.ID, err)
	case len(out) > ledger.MaxOutputBytes:
		return nil, fmt.Errorf("the entry %s: %w", obj.ID, ledger.ErrTooLarge)
	}
	return out, nil
}
