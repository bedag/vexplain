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
	"slices"
	"sync"

	"google.golang.org/grpc/health"
	"google.golang.org/grpc/stats"

	collectorv1alpha1 "github.com/bedag/vexplain/sdk/api/collector/v1alpha1"
	"github.com/bedag/vexplain/sdk/collector"
)

// helloType is the type of evidence that the collectors of the tests produce.
const helloType = "com.example.hello.v1alpha1"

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
	schema := h.settingsSchema
	if schema == nil {
		schema = []byte(`{"type": "object", "properties": {"greeting": {"type": "string"}}, "additionalProperties": false}`)
	}
	return collector.Capabilities{
		Roles: h.roles,
		Produces: []collector.EvidenceType{
			{Type: helloType, Scope: collector.ScopeSpoke, Schema: []byte(`{"type": "object"}`)},
		},
		Watches:        true,
		SettingsSchema: schema,
	}
}

// Watch sends nothing until the stream ends: no test opens a stream.
func (h *hello) Watch(ctx context.Context, _ collector.WatchRequest, _ collector.Sink) error {
	<-ctx.Done()
	return ctx.Err()
}

// raw is a collector that answers whatever the test tells it, without the SDK and its checks, as a collector that
// isn't built with the SDK can. It records the compression of each call that comes in.
type raw struct {
	collectorv1alpha1.UnimplementedEvidenceServer
	health *health.Server

	mu           sync.Mutex
	compressions []string
	// fire is what Fire does for a request. Without it, Fire answers at once.
	fire func(ctx context.Context, req *collectorv1alpha1.FireRequest) error
}

func newRaw() *raw {
	return &raw{health: health.NewServer()}
}

// fireWith makes Fire do what fire does.
func (r *raw) fireWith(fire func(ctx context.Context, req *collectorv1alpha1.FireRequest) error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.fire = fire
}

func (r *raw) Fire(ctx context.Context, req *collectorv1alpha1.FireRequest) (*collectorv1alpha1.FireResponse, error) {
	r.mu.Lock()
	fire := r.fire
	r.mu.Unlock()
	if fire == nil {
		return &collectorv1alpha1.FireResponse{}, nil
	}
	return &collectorv1alpha1.FireResponse{}, fire(ctx, req)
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
