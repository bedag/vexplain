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

package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/test/bufconn"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/rest"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/klog/v2"

	"github.com/bedag/vexplain/collectors/triage/internal/server"
	collectorv1beta1 "github.com/bedag/vexplain/sdk/api/collector/v1beta1"
	"github.com/bedag/vexplain/sdk/collector"
	"github.com/bedag/vexplain/sdk/conformance"
)

// The tests run the collector as main does, on a fake API server of client-go's that holds the objects below. They
// call it over gRPC, as vexplain does, without TLS and on a listener that only the test reaches.

const (
	// wait bounds how long a test waits for the collector.
	wait = 30 * time.Second
	// casesImage is the operation of the image playbook's subject kind.
	casesImage = "cases-image"
)

// The objects of the fake API server: a playbook of images with a triage section, one of Roles without, and an
// Assessment of an image's CVE, whose proposed fail the agent decided.
const (
	imagePlaybook = `{"apiVersion": "config.vexplain.bedag.ch/v1beta1", "kind": "Playbook",
		"metadata": {"name": "container-cves"},
		"spec": {"subject": {"group": "vexplain.bedag.ch", "kind": "Image"}, "triage": {"agentProfileRef": {"name": "soc"}}}}`
	rolePlaybook = `{"apiVersion": "config.vexplain.bedag.ch/v1beta1", "kind": "Playbook",
		"metadata": {"name": "role-grants"},
		"spec": {"subject": {"group": "rbac.authorization.k8s.io", "kind": "Role"}}}`
	judged = `{"apiVersion": "triage.vexplain.bedag.ch/v1alpha1", "kind": "Assessment",
		"metadata": {"name": "container-cves-3f9c8a12"},
		"spec": {"playbookRef": {"name": "container-cves"},
			"subject": {"group": "vexplain.bedag.ch", "kind": "Image", "name": "sha256:aa11"},
			"findingKey": {"vulnerabilityID": "CVE-2026-0001", "packageID": "pkg:deb/debian/libbrotli1@1.0.9"}},
		"status": {"conditions": [{"type": "Ready", "status": "True", "reason": "Judged"},
			{"type": "InForce", "status": "True", "reason": "ProposedFail"}],
			"proposal": {"outcome": "Fail", "message": "The image's HTTP/2 server runs the vulnerable code path.",
				"properties": {"cvss": "9.8"}}}}`
)

var image = collector.Ref{Group: "vexplain.bedag.ch", Kind: "Image", Name: "sha256:aa11"}

func TestMain(m *testing.M) {
	// The SDK's server logs through slog, and client-go through klog. Their lines would only crowd the output of a
	// test that fails.
	slog.SetDefault(slog.New(slog.DiscardHandler))
	klog.SetSlogLogger(slog.Default())
	os.Exit(m.Run())
}

func object(t *testing.T, doc string) *unstructured.Unstructured {
	t.Helper()
	obj := &unstructured.Unstructured{}
	require.NoError(t, obj.UnmarshalJSON([]byte(doc)))
	return obj
}

// cluster is a fake API server that holds docs.
func cluster(t *testing.T, docs ...string) *dynamicfake.FakeDynamicClient {
	t.Helper()
	objs := make([]runtime.Object, 0, len(docs))
	for _, doc := range docs {
		objs = append(objs, object(t, doc))
	}
	return dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
		map[schema.GroupVersionResource]string{
			server.PlaybookResource: "PlaybookList", server.AssessmentResource: "AssessmentList",
		}, objs...)
}

// running is the collector that a test runs.
type running struct {
	dial func(ctx context.Context) (*grpc.ClientConn, error)
	// stopped closes once run returned, and err is then what it returned.
	stopped chan struct{}
	err     error
}

// start runs the collector on client until the test ends, as main runs it.
func start(t *testing.T, client dynamic.Interface) *running {
	t.Helper()
	return startWith(t, func(ctx context.Context, opts collector.Options) error { return run(ctx, client, opts) })
}

// startWith runs the collector with serve until the test ends.
func startWith(t *testing.T, serve func(ctx context.Context, opts collector.Options) error) *running {
	t.Helper()
	listener := bufconn.Listen(1 << 20)
	health, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	r := &running{stopped: make(chan struct{})}
	go func() {
		defer close(r.stopped)
		r.err = serve(ctx, collector.Options{
			Insecure: true, GRPCListener: listener, HealthListener: health, BookmarkInterval: time.Second,
		})
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-r.stopped:
		case <-time.After(wait):
			assert.Fail(t, "the collector didn't stop")
		}
	})
	r.dial = func(context.Context) (*grpc.ClientConn, error) {
		return grpc.NewClient("passthrough:///bufconn",
			grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
				return listener.DialContext(ctx)
			}),
			grpc.WithTransportCredentials(insecure.NewCredentials()))
	}
	return r
}

// capabilities returns what the collector declares, once it serves.
func (r *running) capabilities(t *testing.T) collector.Capabilities {
	t.Helper()
	conn, err := r.dial(t.Context())
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	ctx, cancel := context.WithTimeout(t.Context(), wait)
	defer cancel()
	resp, err := collectorv1beta1.NewIdentityClient(conn).GetCapabilities(ctx,
		&collectorv1beta1.GetCapabilitiesRequest{}, grpc.WaitForReady(true))
	require.NoError(t, err)
	caps, err := collector.CapabilitiesOf(resp)
	require.NoError(t, err)
	return caps
}

// stops waits for run to return, and checks that it returned errKindsChanged.
func (r *running) stops(t *testing.T) {
	t.Helper()
	select {
	case <-r.stopped:
		require.ErrorIs(t, r.err, errKindsChanged)
	case <-time.After(wait):
		require.FailNow(t, "the collector didn't stop")
	}
}

func operations(caps collector.Capabilities) []string {
	names := make([]string, 0, len(caps.Operations))
	for _, op := range caps.Operations {
		names = append(names, op.Name)
	}
	return names
}

// TestTheCollectorConforms runs the conformance suite of the SDK against the collector, with one playbook of images
// that has a triage section, and an image whose case the agent decided, so that the answer holds a case whose data the
// suite checks against the type's schema.
func TestTheCollectorConforms(t *testing.T) {
	r := start(t, cluster(t, imagePlaybook, rolePlaybook, judged))
	require.Equal(t, []string{casesImage}, operations(r.capabilities(t)))

	conformance.Run(t, conformance.Target{
		Dial:        r.dial,
		Context:     collector.Context{Cluster: "cluster-a"},
		Invocations: []conformance.Invocation{{Operation: casesImage, Subject: image}},
		// The collector sends a bookmark every second here, so that the suite needn't wait the 30 seconds of vexplain.
		BookmarkWithin: 5 * time.Second,
	})
}

// The SDK fixes what a collector declares when it starts, so a playbook that gains a triage section with a kind that no
// other has stops the collector, and its Deployment starts it again with the new kind.
func TestANewSubjectKindStopsTheCollector(t *testing.T) {
	client := cluster(t, imagePlaybook, rolePlaybook)
	r := start(t, client)
	require.Equal(t, []string{casesImage}, operations(r.capabilities(t)))

	triaged := object(t, rolePlaybook)
	require.NoError(t, unstructured.SetNestedField(triaged.Object,
		map[string]any{"agentProfileRef": map[string]any{"name": "soc"}}, "spec", "triage"))
	_, err := client.Resource(server.PlaybookResource).Update(t.Context(), triaged, metav1.UpdateOptions{})
	require.NoError(t, err)

	r.stops(t)
}

// vexplain grants a collector the permissions that it declares, which it reads from the collector, so on a first start
// the collector can't read the playbooks yet. It serves what it has read after a while, which declares its
// permissions, and stops once it reads a kind that it didn't declare.
func TestAFirstStartServesBeforeItCanRead(t *testing.T) {
	previous := syncWait
	syncWait = 100 * time.Millisecond
	t.Cleanup(func() { syncWait = previous })
	client := cluster(t, imagePlaybook)
	var granted atomic.Bool
	refuse := func(action k8stesting.Action) (bool, runtime.Object, error) {
		if granted.Load() {
			return false, nil, nil
		}
		return true, nil, apierrors.NewForbidden(action.GetResource().GroupResource(), "",
			errors.New("the collector isn't granted its permissions yet"))
	}
	client.PrependReactor("list", "playbooks", refuse)
	client.PrependReactor("list", "assessments", refuse)
	r := start(t, client)

	caps := r.capabilities(t)
	require.Empty(t, caps.Operations, "it has read no playbook")
	require.Len(t, caps.Permissions, 2, "vexplain grants what it declares")

	granted.Store(true)
	r.stops(t)
}

// The collector's informers start by themselves, so its health check says why it can't read before anybody asks it for
// anything.
func TestTheHealthCheckFailsWhileTheCollectorCantReadItsCluster(t *testing.T) {
	previous := syncWait
	syncWait = 100 * time.Millisecond
	t.Cleanup(func() { syncWait = previous })
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"kind": "Status", "apiVersion": "v1", "status": "Failure", "reason": "Forbidden",
			"code": 403, "message": "playbooks.config.vexplain.bedag.ch is forbidden"}`))
	}))
	t.Cleanup(api.Close)
	r := startWith(t, func(ctx context.Context, opts collector.Options) error {
		if code := serve(ctx, &rest.Config{Host: api.URL}, opts); code != 0 {
			return fmt.Errorf("the collector exited with %d", code)
		}
		return nil
	})

	conn, err := r.dial(t.Context())
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	_, err = healthpb.NewHealthClient(conn).Check(t.Context(), &healthpb.HealthCheckRequest{}, grpc.WaitForReady(true))
	require.ErrorContains(t, err, "playbooks.config.vexplain.bedag.ch is forbidden")
}
