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

package collector_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
	"k8s.io/apimachinery/pkg/runtime/schema"

	collectorv1alpha2 "github.com/bedag/vexplain/sdk/api/collector/v1alpha2"
	"github.com/bedag/vexplain/sdk/collector"
)

const (
	typePresence = "com.example.presence.v1alpha1"
	typeScan     = "com.example.scan.v1alpha1"
	typeSBOM     = "com.example.sbom.v1alpha1"
	operationRun = "scan"
	digestA      = "sha256:aaaa"
	// pods is the source of the tests' inputs, and the resource that a permission names.
	pods              = "pods"
	operatorNamespace = "vexplain-system"
)

var image = schema.GroupKind{Group: "vexplain.bedag.ch", Kind: "Image"}

// scanCaps declare an operation on an image, which consumes presence and may produce a scan and an
// SBOM. typeOther is produced by the collector, and not by the operation.
func scanCaps() collector.Capabilities {
	untyped := func(name string) collector.EvidenceType {
		return collector.EvidenceType{Type: name, Subjects: []schema.GroupKind{image}, MaxAge: time.Hour}
	}
	return collector.Capabilities{
		Roles:    []collector.Role{collector.RoleHub},
		Kinds:    []collector.Kind{{GroupKind: image, Key: "the digest", Scope: collector.KindScopeFleet}},
		Produces: []collector.EvidenceType{untyped(typeScan), untyped(typeSBOM), untyped(typeOther)},
		Operations: []collector.Operation{{
			Name: operationRun, Subject: image, Produces: []string{typeScan, typeSBOM},
			Consumes: []collector.Consumed{{Type: typePresence, OnChange: collector.OnChangeIgnore}},
			When:     collector.WhenOnRequest,
		}},
		SettingsSchema: []byte(settingsSchema),
	}
}

func imageRef() *collectorv1alpha2.ObjectReference {
	return &collectorv1alpha2.ObjectReference{Group: image.Group, Kind: image.Kind, Name: digestA}
}

func imageRecord(evidenceType string) collector.Record {
	return collector.Record{
		Type:    evidenceType,
		Subject: collector.Ref{Group: image.Group, Kind: image.Kind, Name: digestA},
		Time:    time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC),
		Data:    json.RawMessage(`{"found": 0}`),
	}
}

// presenceInput is an input of the scan: presence about the image, from a source and a cluster.
func presenceInput() *collectorv1alpha2.Record {
	return &collectorv1alpha2.Record{
		Type: typePresence, Subject: imageRef(), Source: pods, Cluster: clusterA,
		Time: timestamppb.New(imageRecord("").Time),
		Data: []byte(`{"running": true}`),
	}
}

// scanning serves a collector with scanCaps whose Invoke is invoke.
func scanning(t *testing.T, invoke func(ctx context.Context, req collector.InvokeRequest) ([]collector.Record, error),
) *testServer {
	t.Helper()
	return serve(t, scanner{plainCollector{caps: scanCaps()}, invoke})
}

// scanner is a collector with operations and no schedules.
type scanner struct {
	plainCollector
	invoke func(ctx context.Context, req collector.InvokeRequest) ([]collector.Record, error)
}

// ValidateSettings refuses what the fake collector refuses.
func (scanner) ValidateSettings(settings json.RawMessage) []string {
	return (&fakeCollector{}).ValidateSettings(settings)
}

func (s scanner) Invoke(ctx context.Context, req collector.InvokeRequest) ([]collector.Record, error) {
	return s.invoke(ctx, req)
}

func scanRequest(inputs ...*collectorv1alpha2.Record) *collectorv1alpha2.InvokeRequest {
	return &collectorv1alpha2.InvokeRequest{
		Operation: operationRun, Subject: imageRef(), Inputs: inputs, Settings: []byte(validSettings),
		Context: &collectorv1alpha2.Context{Cluster: clusterA, OperatorNamespace: operatorNamespace},
	}
}

// invoked calls Invoke, and returns what arrived and why the call ended.
func invoked(t *testing.T, s *testServer, req *collectorv1alpha2.InvokeRequest, opts ...grpc.CallOption) (
	[]*collectorv1alpha2.InvokeResponse, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), bigWait)
	t.Cleanup(cancel)
	stream, err := s.evidenceClient().Invoke(ctx, req, opts...)
	require.NoError(t, err)
	return receiveAll(stream)
}

func TestInvokeGetsItsInputsAndAnswers(t *testing.T) {
	var got collector.InvokeRequest
	s := scanning(t, func(_ context.Context, req collector.InvokeRequest) ([]collector.Record, error) {
		got = req
		return []collector.Record{imageRecord(typeScan), imageRecord(typeSBOM)}, nil
	})

	items, err := invoked(t, s, scanRequest(presenceInput()))
	require.NoError(t, err)

	require.Equal(t, operationRun, got.Operation)
	require.Equal(t, collector.Ref{Group: image.Group, Kind: image.Kind, Name: digestA}, got.Subject)
	require.JSONEq(t, validSettings, string(got.Settings))
	require.Equal(t, clusterA, got.Context.Cluster)
	require.Len(t, got.Inputs, 1)
	require.Equal(t, typePresence, got.Inputs[0].Type)
	require.Equal(t, pods, got.Inputs[0].Source)
	require.Equal(t, clusterA, got.Inputs[0].Cluster)
	require.JSONEq(t, `{"running": true}`, string(got.Inputs[0].Data))

	require.Len(t, items, 2)
	require.Equal(t, typeScan, items[0].GetRecord().GetType())
	require.Equal(t, typeSBOM, items[1].GetRecord().GetType())
	require.Equal(t, digestA, items[0].GetRecord().GetSubject().GetName())
}

func TestAnAnswerMustBeWholeAndAboutItsSubject(t *testing.T) {
	other := imageRecord(typeScan)
	other.Subject.Name = "sha256:bbbb"
	broken := imageRecord(typeScan)
	broken.Data = json.RawMessage(`[1]`)
	tests := map[string]struct {
		answer []collector.Record
		code   codes.Code
		inMsg  string
	}{
		"no record": {nil, codes.Internal, "no record"},
		"a record about another subject": {
			[]collector.Record{imageRecord(typeScan), other}, codes.Internal, "record 1",
		},
		"a type that the operation doesn't produce": {
			[]collector.Record{imageRecord(typeOther)}, codes.Internal, "record 0",
		},
		"two records of one type": {
			[]collector.Record{imageRecord(typeScan), imageRecord(typeScan)}, codes.Internal, "record 1",
		},
		"a record that the Checker refuses": {
			[]collector.Record{imageRecord(typeSBOM), broken}, codes.Internal, "record 1: " + collector.ReasonMalformed,
		},
		"a record above the limit": {
			[]collector.Record{bigImageRecord(t, 51*mib)}, codes.FailedPrecondition,
			"a record of " + typeScan + " is larger than vexplain takes",
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			s := scanning(t, func(context.Context, collector.InvokeRequest) ([]collector.Record, error) {
				return tc.answer, nil
			})

			items, err := invoked(t, s, scanRequest(presenceInput()))
			require.Empty(t, items, "an answer that is refused sends none of its records")
			require.Equal(t, tc.code, status.Code(err), "%v", err)
			require.Contains(t, status.Convert(err).Message(), tc.inMsg)
		})
	}
}

// bigImageRecord is a scan whose data takes about rawBytes, which hardly compress.
func bigImageRecord(t *testing.T, rawBytes int) collector.Record {
	t.Helper()
	r := imageRecord(typeScan)
	r.Data = bigRecord(t, rawBytes).Data
	return r
}

func TestAFailureIsTheStatusThatInvokeReturns(t *testing.T) {
	tests := map[string]struct {
		err     error
		code    codes.Code
		message string
	}{
		"a status": {
			status.Error(codes.Unavailable, "the registry doesn't answer"), codes.Unavailable, "the registry doesn't answer",
		},
		"a plain error": {errors.New("boom"), codes.Unknown, "boom"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			s := scanning(t, func(context.Context, collector.InvokeRequest) ([]collector.Record, error) {
				// Records that come with an error are never sent.
				return []collector.Record{imageRecord(typeScan)}, tc.err
			})

			items, err := invoked(t, s, scanRequest())
			require.Empty(t, items)
			require.Equal(t, tc.code, status.Code(err))
			require.Equal(t, tc.message, status.Convert(err).Message())
		})
	}
}

func TestInvokeRefusesWhatTheOperationDoesntTake(t *testing.T) {
	withInput := func(change func(in *collectorv1alpha2.Record)) func(req *collectorv1alpha2.InvokeRequest) {
		return func(req *collectorv1alpha2.InvokeRequest) {
			in := presenceInput()
			change(in)
			req.Inputs = []*collectorv1alpha2.Record{in}
		}
	}
	tests := map[string]struct {
		change func(req *collectorv1alpha2.InvokeRequest)
		code   codes.Code
	}{
		"an unknown operation": {func(req *collectorv1alpha2.InvokeRequest) { req.Operation = "wave" }, codes.Unimplemented},
		"settings that fail their schema": {
			func(req *collectorv1alpha2.InvokeRequest) { req.Settings = []byte(`{"greeting": 7}`) }, codes.InvalidArgument,
		},
		"settings that fail the collector's checks": {
			func(req *collectorv1alpha2.InvokeRequest) { req.Settings = []byte(refusedSettings) }, codes.InvalidArgument,
		},
		"a subject of another kind": {
			func(req *collectorv1alpha2.InvokeRequest) { req.Subject.Kind = "Layer" }, codes.InvalidArgument,
		},
		"no subject": {func(req *collectorv1alpha2.InvokeRequest) { req.Subject = nil }, codes.InvalidArgument},
		"an input of a type that the operation doesn't consume": {
			withInput(func(in *collectorv1alpha2.Record) { in.Type = typeOther }), codes.InvalidArgument,
		},
		"an input about another subject": {
			withInput(func(in *collectorv1alpha2.Record) { in.Subject.Name = "sha256:bbbb" }), codes.InvalidArgument,
		},
		"an input that doesn't convert": {
			withInput(func(in *collectorv1alpha2.Record) { in.DataContentEncoding = "br" }), codes.InvalidArgument,
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			called := false
			s := scanning(t, func(context.Context, collector.InvokeRequest) ([]collector.Record, error) {
				called = true
				return []collector.Record{imageRecord(typeScan)}, nil
			})
			req := scanRequest(presenceInput())
			tc.change(req)

			items, err := invoked(t, s, req)
			require.Empty(t, items)
			require.Equal(t, tc.code, status.Code(err), "%v", err)
			require.False(t, called, "the collector doesn't run")
		})
	}
}

func TestAStoppingServerAnswersUnavailable(t *testing.T) {
	// A collector's call returns once the stop has ended its context. Whether it returns its context's
	// error or nil, the call ends with Unavailable: what it returns may be cut short, and must not
	// look complete.
	results := map[string]func(ctx context.Context) error{
		"returning its context's error": func(ctx context.Context) error { return ctx.Err() },
		"returning nil":                 func(context.Context) error { return nil },
	}
	for name, result := range results {
		t.Run("an Invoke "+name+", with an answer", func(t *testing.T) {
			running := make(chan struct{})
			s := scanning(t, func(ctx context.Context, _ collector.InvokeRequest) ([]collector.Record, error) {
				close(running)
				<-ctx.Done()
				return []collector.Record{imageRecord(typeScan)}, result(ctx)
			})
			stream, err := s.evidenceClient().Invoke(callContext(t), scanRequest(presenceInput()))
			require.NoError(t, err)
			select {
			case <-running:
			case <-time.After(wait):
				t.Fatal("the collector's Invoke wasn't called")
			}

			stopping := time.Now()
			require.NoError(t, s.stop(), "Serve returns nil once its context ends")
			items, err := receiveAll(stream)
			require.Empty(t, items, "nothing of an answer that the stop cut short arrives")
			requireStopping(t, err, stopping)
		})
	}
}

func TestInvokeTakesGzipAndLargeInputs(t *testing.T) {
	var got int
	s := scanning(t, func(_ context.Context, req collector.InvokeRequest) ([]collector.Record, error) {
		got = len(req.Inputs[0].Data)
		return []collector.Record{imageRecord(typeScan)}, nil
	})
	data := bigRecord(t, 100<<10).Data // above CompressAbove
	large := imageRecord(typePresence)
	large.Data = data
	p, err := large.Proto()
	require.NoError(t, err)
	require.Equal(t, "gzip", p.GetDataContentEncoding())
	p.Source, p.Cluster = pods, clusterA

	items, err := invoked(t, s, scanRequest(p), grpc.UseCompressor("gzip"))
	require.NoError(t, err)
	require.Len(t, items, 1)
	require.Equal(t, len(data), got, "the input arrives decoded")
}
