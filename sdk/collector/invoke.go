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

package collector

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	collectorv1alpha2 "github.com/bedag/vexplain/sdk/api/collector/v1alpha2"
)

// InvokeRequest is a run of an operation for one subject. Inputs are the subject's current records of
// the types that the operation consumes, each with its source and cluster. The settings have passed
// their checks, and are an empty object when vexplain has none.
type InvokeRequest struct {
	Operation string
	Subject   Ref
	Inputs    []Input
	Settings  json.RawMessage
	Context   Context
}

// Invoker is a collector with operations. Invoke answers with the subject's records, "no" included,
// or fails with a gRPC status, such as status.Error(codes.Unavailable, …). Any other error reaches
// vexplain as Unknown.
//
// The records are about the subject, of the types that the operation produces, one of each type at
// most, and at least one. The server sends them once Invoke returned, and none of them when it
// returned an error, so a call that fails sends nothing.
type Invoker interface {
	Invoke(ctx context.Context, req InvokeRequest) ([]Record, error)
}

func (s *evidenceServer) Invoke(req *collectorv1alpha2.InvokeRequest,
	stream grpc.ServerStreamingServer[collectorv1alpha2.InvokeResponse]) error {
	op, ok := s.operations[req.GetOperation()]
	if !ok {
		return status.Errorf(codes.Unimplemented, "the collector has no operation %q", req.GetOperation())
	}
	settings, err := s.settings.accept(req.GetSettings())
	if err != nil {
		return err
	}
	subject := refOf(req.GetSubject())
	if subject.GroupKind() != op.Subject || subject.Name == "" {
		return status.Errorf(codes.InvalidArgument, "the subject isn't one of the kind %s, with a name", op.Subject)
	}
	inputs := make([]Input, 0, len(req.GetInputs()))
	for i, p := range req.GetInputs() {
		in, err := InputOf(p)
		switch {
		case err != nil:
			return status.Errorf(codes.InvalidArgument, "input %d: %v", i, err)
		case !slices.ContainsFunc(op.Consumes, func(c Consumed) bool { return c.Type == in.Type }):
			return status.Errorf(codes.InvalidArgument, "input %d is of a type that operation %q doesn't consume", i, op.Name)
		case in.Subject != subject:
			return status.Errorf(codes.InvalidArgument, "input %d is about another subject than the request's", i)
		}
		inputs = append(inputs, in)
	}

	ctx, cancel := s.callContext(stream.Context())
	defer cancel(nil)
	answer, err := s.invoker.Invoke(ctx, InvokeRequest{
		Operation: op.Name, Subject: subject, Inputs: inputs, Settings: settings, Context: contextOf(req.GetContext()),
	})
	if err := callError(ctx, stream.Context(), err); err != nil {
		return err
	}
	items, err := s.answer(op, subject, answer)
	if err != nil {
		return err
	}
	for _, item := range items {
		if err := stream.Send(&collectorv1alpha2.InvokeResponse{Record: item}); err != nil {
			return err
		}
	}
	return nil
}

// answer checks an operation's answer as a whole, and returns its records as the wire carries them.
// The messages name a record by its place and never repeat a value of it.
func (s *evidenceServer) answer(op Operation, subject Ref, answer []Record) ([]*collectorv1alpha2.Record, error) {
	broken := func(format string, args ...any) error {
		return status.Errorf(codes.Internal, "the answer of operation %q breaks the contract: %s", op.Name,
			fmt.Sprintf(format, args...))
	}
	if len(answer) == 0 {
		return nil, broken("it has no record, and \"no\" is a record too")
	}
	limit := RecordLimit(RoleHub)
	seen := make(map[string]bool, len(answer))
	items := make([]*collectorv1alpha2.Record, 0, len(answer))
	for i, r := range answer {
		switch {
		case r.Subject != subject:
			return nil, broken("record %d is about another subject", i)
		case !slices.Contains(op.Produces, r.Type):
			return nil, broken("record %d is of a type that the operation doesn't produce", i)
		case seen[r.Type]:
			return nil, broken("record %d is the second of its type", i)
		}
		seen[r.Type] = true
		if err := s.checker.Check(r); err != nil {
			return nil, broken("record %d: %v", i, err)
		}
		p, err := r.Proto()
		if err != nil {
			return nil, broken("record %d doesn't encode", i)
		}
		if proto.Size(p) > limit {
			return nil, status.Errorf(codes.FailedPrecondition, "a record of %s is larger than vexplain takes", r.Type)
		}
		items = append(items, p)
	}
	return items, nil
}
