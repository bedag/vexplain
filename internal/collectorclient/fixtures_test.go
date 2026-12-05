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

package collectorclient_test

import (
	"context"
	"encoding/json"
	"slices"
	"sync"
	"time"

	"google.golang.org/grpc/health"
	"google.golang.org/grpc/stats"
	"k8s.io/apimachinery/pkg/runtime/schema"

	collectorv1alpha2 "github.com/bedag/vexplain/sdk/api/collector/v1alpha2"
	"github.com/bedag/vexplain/sdk/collector"
)

// helloType is the type of evidence that the collectors of the tests produce.
const (
	helloType = "com.example.hello.v1alpha1"
	// helloKind is the kind of subject of helloType, and clusterA the name of the cluster in the calls' context.
	helloKind = "Hello"
	clusterA  = "cluster-a"
)

// hello is a collector of the tests, which the SDK serves in the test's process. It takes the roles that a test
// gives it, watches, and produces helloType. Its settings take a greeting, unless settingsSchema gives another schema.
type hello struct {
	roles          []collector.Role
	settingsSchema []byte
}

func newHello(roles ...collector.Role) *hello {
	return &hello{roles: roles}
}

func (h *hello) Info() collector.Info {
	return collector.Info{Name: "hello", Version: "0.1.0"}
}

func (h *hello) Capabilities() collector.Capabilities {
	settings := h.settingsSchema
	if settings == nil {
		settings = []byte(`{"type": "object", "properties": {"greeting": {"type": "string"}}, "additionalProperties": false}`)
	}
	return collector.Capabilities{
		Roles: h.roles,
		Produces: []collector.EvidenceType{
			{Type: helloType, Subjects: []schema.GroupKind{{Kind: helloKind}}, Schema: []byte(`{"type": "object"}`)},
		},
		Watches:        true,
		SettingsSchema: settings,
	}
}

// Watch sends nothing until the stream ends: only a streaming collector sends records.
func (h *hello) Watch(ctx context.Context, _ collector.WatchRequest, _ collector.Sink) error {
	<-ctx.Done()
	return ctx.Err()
}

// greeting is a record of helloType about the Hello of the name.
func greeting(name string) collector.Record {
	return collector.Record{
		Type:    helloType,
		Subject: collector.Ref{Kind: helloKind, Name: name},
		Time:    time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC),
		Data:    json.RawMessage(`{"greeting": "hello"}`),
	}
}

// streaming is a hello that sends one record on its stream, and answers its operation with one record.
type streaming struct{ hello }

func (s *streaming) Capabilities() collector.Capabilities {
	capabilities := s.hello.Capabilities()
	capabilities.Operations = []collector.Operation{{
		Name: "greet", Subject: schema.GroupKind{Kind: helloKind}, Produces: []string{helloType},
		When: collector.WhenEverySubject,
	}}
	return capabilities
}

func (s *streaming) Watch(ctx context.Context, _ collector.WatchRequest, sink collector.Sink) error {
	if err := sink.Put(greeting("streamed")); err != nil {
		return err
	}
	if err := sink.Synced(); err != nil {
		return err
	}
	<-ctx.Done()
	return ctx.Err()
}

func (s *streaming) Invoke(_ context.Context, req collector.InvokeRequest) ([]collector.Record, error) {
	return []collector.Record{greeting(req.Subject.Name)}, nil
}

// raw is a collector that answers whatever the test tells it, without the SDK and its checks, as a collector that
// isn't built with the SDK can. It records the compression of each call that comes in.
type raw struct {
	collectorv1alpha2.UnimplementedEvidenceServer
	health *health.Server

	mu           sync.Mutex
	compressions []string
	// fire is what Fire does for a request. Without it, Fire answers at once.
	fire func(ctx context.Context, req *collectorv1alpha2.FireRequest) error
}

func newRaw() *raw {
	return &raw{health: health.NewServer()}
}

// fireWith makes Fire do what fire does.
func (r *raw) fireWith(fire func(ctx context.Context, req *collectorv1alpha2.FireRequest) error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.fire = fire
}

func (r *raw) Fire(ctx context.Context, req *collectorv1alpha2.FireRequest) (*collectorv1alpha2.FireResponse, error) {
	r.mu.Lock()
	fire := r.fire
	r.mu.Unlock()
	if fire == nil {
		return &collectorv1alpha2.FireResponse{}, nil
	}
	return &collectorv1alpha2.FireResponse{}, fire(ctx, req)
}

// The methods of stats.Handler, through which raw records the compression of the calls that come in.

func (r *raw) TagRPC(ctx context.Context, _ *stats.RPCTagInfo) context.Context { return ctx }

func (r *raw) HandleRPC(_ context.Context, s stats.RPCStats) {
	if header, ok := s.(*stats.InHeader); ok {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.compressions = append(r.compressions, header.Compression)
	}
}

func (r *raw) TagConn(ctx context.Context, _ *stats.ConnTagInfo) context.Context { return ctx }

func (r *raw) HandleConn(context.Context, stats.ConnStats) {}

// compressionsOfCalls returns the compression of each call that came in, in order.
func (r *raw) compressionsOfCalls() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.compressions)
}
