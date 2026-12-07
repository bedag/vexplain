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

package cases

import (
	"context"
	"fmt"

	"k8s.io/utils/ptr"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/evidence"
	"github.com/bedag/vexplain/internal/agent/ledger"
)

// RefusalReason says why a case can't be given a record.
type RefusalReason string

const (
	// RefusedNotServed is a type that nothing serves, so nobody knows what it withholds.
	RefusedNotServed RefusalReason = "NotServed"
	// RefusedKey is a type whose key can't be applied to the case: it doesn't compile, errs, names no subject or another
	// one, or the type is about more than one kind.
	RefusedKey RefusalReason = "Key"
	// RefusedTooLarge is a record that the ledger can't take, so a run would fail at its first call of get_case.
	RefusedTooLarge RefusalReason = "TooLarge"
)

// Refusal is the error of a record that a case can't be given: its type isn't served, its key names no subject, or the
// record is larger than the ledger takes. It is ErrIncomplete too, since the case lacks what its playbook promises.
// Message is what a caller may show; Cause and Log are what it keeps to itself: Log says what a caller should log, with
// Cause when there is one.
type Refusal struct {
	Reason  RefusalReason
	Message string
	Type    string
	Log     string
	Cause   error
}

func (e *Refusal) Error() string { return e.Message }

func (e *Refusal) Unwrap() error { return e.Cause }

// Is makes a refusal an ErrIncomplete.
func (e *Refusal) Is(target error) bool { return target == ErrIncomplete }

// ReadError is the error of a read of the hub's records that failed, which says nothing about the case.
type ReadError struct {
	Type string
	Err  error
}

func (e *ReadError) Error() string {
	return fmt.Sprintf("read the records of the type %s: %v", e.Type, e.Err)
}

func (e *ReadError) Unwrap() error { return e.Err }

// Records returns the hub's records of the type t that the case may read: those about the case's subject or, when t has
// a key, those about the one subject that the key names for the case. key is the name that a caller gave, "" for none:
// it may only be the name that t's key gives. A type that nothing serves is a refusal, since nobody knows what it
// withholds. The error is a *Refusal when the case can't be given the records, and a *ReadError when the read failed.
func Records(ctx context.Context, r evidence.Reader, c Case, t configv1alpha1.TriageEvidenceType, key string) (
	[]evidence.Record, error) {
	served, ok, err := r.Type(t.Type)
	switch {
	case err != nil:
		return nil, &ReadError{Type: t.Type, Err: err}
	case !ok:
		return nil, &Refusal{Reason: RefusedNotServed, Type: t.Type, Message: fmt.Sprintf("nothing serves the type %s", t.Type)}
	}
	subject := Ref(c.Subject)
	switch {
	case t.Key == nil && key != "":
		return nil, &Refusal{Reason: RefusedKey, Type: t.Type,
			Message: fmt.Sprintf("the type %s has no key: its records are those about the case's subject alone", t.Type)}
	case t.Key != nil:
		// A key is a name, which two kinds could each hold.
		if len(served.Subjects) != 1 {
			return nil, &Refusal{Reason: RefusedKey, Type: t.Type, Message: fmt.Sprintf("the type %s is about %d kinds, so a key names no subject of it",
				t.Type, len(served.Subjects))}
		}
		// The key reads the whole finding, withheld fields included, so the text of its error stays out of the message.
		noName := fmt.Sprintf("the playbook's key of the type %s gives no name for the case", t.Type)
		compiled, err := CompileKey(*t.Key)
		if err != nil {
			return nil, &Refusal{Reason: RefusedKey, Type: t.Type, Message: noName, Log: "A playbook's key doesn't compile", Cause: err}
		}
		name, err := compiled.Name(c)
		if err != nil {
			return nil, &Refusal{Reason: RefusedKey, Type: t.Type, Message: noName, Log: "A playbook's key gives no name for a case"}
		}
		if name == "" || (key != "" && key != name) {
			return nil, &Refusal{Reason: RefusedKey, Type: t.Type, Message: fmt.Sprintf(
				"the playbook's key of the type %s names another subject, and no other is read", t.Type)}
		}
		kind := served.Subjects[0]
		subject = fleetv1alpha1.ObjectRef{Kind: kind.Kind, Name: name}
		if kind.Group != "" {
			subject.Group = ptr.To(kind.Group)
		}
	}
	records, err := r.Records(ctx, t.Type, subject)
	if err != nil {
		return nil, &ReadError{Type: t.Type, Err: err}
	}
	return records, nil
}

// Included returns the records that the case is given from the start: those of each type of include, by type, a type
// without a record under its name too, which InputHash then calls incomplete. It stops at the first type that Records
// refuses or can't read, and refuses a record that is larger than the ledger takes (ledger.MaxOutputBytes), which get_case
// couldn't write into it. The case's finding must be set when a key reads it.
func Included(ctx context.Context, r evidence.Reader, include []configv1alpha1.TriageEvidenceType, c Case) (
	map[string][]evidence.Record, error) {
	records := make(map[string][]evidence.Record, len(include))
	for _, t := range include {
		found, err := Records(ctx, r, c, t, "")
		if err != nil {
			return nil, err
		}
		for _, record := range found {
			if len(record.Data) > ledger.MaxOutputBytes {
				return nil, &Refusal{Reason: RefusedTooLarge, Type: t.Type, Message: fmt.Sprintf(
					"a record of the type %s is larger than the ledger takes, so the case can't be handed over", t.Type)}
			}
		}
		records[t.Type] = found
	}
	return records, nil
}
