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

package config_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	grpcstatus "google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	eventsv1 "k8s.io/api/events/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	"github.com/bedag/vexplain/internal/collector/certs"
	collectorv1beta1 "github.com/bedag/vexplain/sdk/api/collector/v1beta1"
	"github.com/bedag/vexplain/sdk/collector"
)

// The deployer's specs serve their collectors in the suite's process, over mutual TLS with the certificates that
// the operator's authority issued for them, as their Deployments would serve them. The suite's manager reaches
// them through collectorRoutes, the dialer of its collector pool. envtest runs no Deployment controller and no
// kubelet, so a spec writes the status of a collector's Deployment, and the pod that reports the digest it runs.

const (
	// collectorLabel is the label of everything that the deployer makes for a Collector, with the Collector's name.
	collectorLabel = "vexplain.bedag.ch/collector"
	// evidenceFinalizer is the finalizer through which the deployer deletes a deleted Collector's TLS Secret.
	evidenceFinalizer = "vexplain.bedag.ch/evidence"
	// tlsDir is where a collector's Deployment mounts its TLS Secret, as the collector's contract says.
	tlsDir = "/run/vexplain/tls"
	// unhealthyReason is the reason of the event that reports a collector turning to Ready=False.
	unhealthyReason = "CollectorUnhealthy"

	// helloName is the name that the specs' collectors give themselves in GetInfo, helloType and greetingType are
	// the types of evidence that they produce, and greet the operation that they run.
	helloName    = "hello"
	helloType    = "com.example.hello.v1alpha1"
	greetingType = "com.example.greeting.v1alpha1"
	greet        = "greet"
	// helloKind is the kind of subject of the specs' types.
	helloKind = "Hello"
	// speaks is the version of the collector API that the specs' collectors speak, the operator's.
	speaks = collector.APIVersion
	// collectorContainer is the name of the container that runs a collector.
	collectorContainer = "collector"
	// defaultRuntimeConfig is the runtime config of a Collector that names none.
	defaultRuntimeConfig = "default"
	// listenVariable names where the collector's contract has it serve the collector API, grpcListen.
	listenVariable = "VEXPLAIN_LISTEN"
	grpcListen     = ":9443"

	// deployTimeout bounds how long a spec waits for the deployer, which checks each Collector every second in
	// the suite, and deployPoll is how often it looks.
	deployTimeout = 30 * time.Second
	deployPoll    = 100 * time.Millisecond
)

// helloSettingsSchema is the settings schema of the specs' collectors: an object with a greeting, and nothing else.
const helloSettingsSchema = `{"type": "object", "properties": {"greeting": {"type": "string"}}, "additionalProperties": false}`

// fixtureT is what the fixtures need of a test: a *testing.T, or GinkgoT() in a spec.
type fixtureT interface {
	require.TestingT
	Helper()
	Cleanup(func())
	TempDir() string
}

// suiteClock is the clock of the suite's deployer: the wall clock, moved forward by what a spec asks for, until
// the spec ends.
type suiteClock struct{ offset atomic.Int64 }

func (c *suiteClock) now() time.Time { return time.Now().Add(time.Duration(c.offset.Load())) }

// advance moves the clock forward by d, and back again when the spec ends.
func (c *suiteClock) advance(d time.Duration) {
	c.offset.Add(int64(d))
	DeferCleanup(func() { c.offset.Add(-int64(d)) })
}

// collectorRoutes is the dialer of a collector pool: it reaches the collector of a name, whose Service the pool
// dials, where a test serves it.
type collectorRoutes struct {
	mu     sync.Mutex
	routes map[string]string
	dialed map[string]int
}

func newCollectorRoutes() *collectorRoutes {
	return &collectorRoutes{routes: map[string]string{}, dialed: map[string]int{}}
}

// route makes the pool reach the collector of the name at listen.
func (r *collectorRoutes) route(name, listen string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.routes[serviceAddress(name)] = listen
}

// dials says how often the pool dialed the collector of the name.
func (r *collectorRoutes) dials(name string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.dialed[serviceAddress(name)]
}

func (r *collectorRoutes) dial(ctx context.Context, address string) (net.Conn, error) {
	r.mu.Lock()
	r.dialed[address]++
	listen, ok := r.routes[address]
	r.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("no collector is served at %s", address)
	}
	var dialer net.Dialer
	return dialer.DialContext(ctx, "tcp", listen)
}

// serviceAddress is where the pool reaches the collector of the name: its Service, on port 9443.
func serviceAddress(name string) string {
	return net.JoinHostPort(certs.ServerName(name, operatorNamespace), "9443")
}

// writeTLSFiles writes the files of a collector's TLS Secret into a directory of their own, as its Deployment
// mounts them, and returns the directory.
func writeTLSFiles(t fixtureT, secret *corev1.Secret) string {
	t.Helper()
	dir := t.TempDir()
	for _, file := range []string{corev1.TLSCertKey, corev1.TLSPrivateKeyKey, "ca.crt"} {
		require.NotEmpty(t, secret.Data[file], file)
		require.NoError(t, os.WriteFile(filepath.Join(dir, file), secret.Data[file], 0o600))
	}
	return dir
}

// deployedTLSFiles waits for the TLS Secret that the deployer keeps for the Collector of the name, and writes its
// files, as writeTLSFiles does.
func deployedTLSFiles(name string) string {
	GinkgoHelper()
	var secret corev1.Secret
	Eventually(func() error {
		return k8sClient.Get(ctx, client.ObjectKey{Namespace: operatorNamespace, Name: certs.SecretName(name)}, &secret)
	}, deployTimeout, deployPoll).Should(Succeed())
	return writeTLSFiles(GinkgoT(), &secret)
}

// listen returns a listener on a port of its own, on the loopback interface, which the test closes.
func listen(t fixtureT) net.Listener {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	return listener
}

// fakeCollector serves the services of the collector API that the deployer and the scheduler call, Identity, Fire
// and the standard health service, with whatever answers the test gives it, as a collector that isn't built with the
// SDK can. It answers SERVING until the test says otherwise, and takes every fire until the test says otherwise.
type fakeCollector struct {
	collectorv1beta1.UnimplementedIdentityServer
	collectorv1beta1.UnimplementedEvidenceServer
	health *health.Server
	// unknown makes the collector register no service of the collector API, as one that knows it under another version's
	// name alone. It is set before start.
	unknown bool

	mu           sync.Mutex
	info         *collectorv1beta1.GetInfoResponse
	capabilities *collectorv1beta1.GetCapabilitiesResponse
	problems     []string
	// inTurn are the lists of permissions that GetCapabilities answers in turn, one per call, when there are any, and
	// calls counts the calls.
	inTurn [][]*collectorv1beta1.PolicyRule
	calls  int
	// fired are the schedules that Fire was called for, in order, and fireError what Fire answers, nil for a fire
	// that the collector takes.
	fired     []string
	fireError error
	// unreadable is what the health check fails with, as the SDK's does while the collector can't read its source, and
	// nil while it can.
	unreadable error
}

// newFakeCollector returns a collector that speaks v1beta1, and whose capabilities are helloCapabilities.
func newFakeCollector() *fakeCollector {
	return &fakeCollector{
		health:       health.NewServer(),
		info:         &collectorv1beta1.GetInfoResponse{Name: helloName, Version: "0.1.0", ApiVersions: []string{speaks}},
		capabilities: helloCapabilities(),
	}
}

// helloCapabilities is what the fake collector answers to GetCapabilities until a test changes it: the spoke role,
// both roles, one type of evidence with its schema, a watch, and one operation.
func helloCapabilities() *collectorv1beta1.GetCapabilitiesResponse {
	return &collectorv1beta1.GetCapabilitiesResponse{
		Roles: []collectorv1beta1.Role{collectorv1beta1.Role_ROLE_SPOKE, collectorv1beta1.Role_ROLE_HUB},
		Produces: []*collectorv1beta1.EvidenceType{{
			Type: helloType, Subjects: []*collectorv1beta1.GroupKind{{Kind: helloKind}}, Schema: []byte(`{"type": "object"}`),
		}},
		Watches: true,
		Operations: []*collectorv1beta1.Operation{{
			Name: greet, Subject: &collectorv1beta1.GroupKind{Kind: helloKind}, Produces: []string{helloType},
			When: collectorv1beta1.When_WHEN_EVERY_SUBJECT,
		}},
		SettingsSchema: []byte(helloSettingsSchema),
	}
}

func (f *fakeCollector) GetInfo(context.Context, *collectorv1beta1.GetInfoRequest) (*collectorv1beta1.GetInfoResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.info, nil
}

func (f *fakeCollector) GetCapabilities(context.Context, *collectorv1beta1.GetCapabilitiesRequest) (
	*collectorv1beta1.GetCapabilitiesResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.inTurn) == 0 {
		return f.capabilities, nil
	}
	// A copy, since the server encodes the answer after the lock is released.
	answer, _ := proto.Clone(f.capabilities).(*collectorv1beta1.GetCapabilitiesResponse)
	answer.Permissions = f.inTurn[f.calls%len(f.inTurn)]
	f.calls++
	return answer, nil
}

// answerInTurn makes the collector answer GetCapabilities with each of the lists of permissions in turn, one per call.
func (f *fakeCollector) answerInTurn(permissions ...[]*collectorv1beta1.PolicyRule) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.inTurn = permissions
}

func (f *fakeCollector) ValidateSettings(context.Context, *collectorv1beta1.ValidateSettingsRequest) (
	*collectorv1beta1.ValidateSettingsResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return &collectorv1beta1.ValidateSettingsResponse{Problems: f.problems}, nil
}

// answer changes what the collector answers to GetInfo and GetCapabilities.
func (f *fakeCollector) answer(change func(*collectorv1beta1.GetInfoResponse, *collectorv1beta1.GetCapabilitiesResponse)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change(f.info, f.capabilities)
}

// refuseSettings makes the collector's own check of the settings find the problems.
func (f *fakeCollector) refuseSettings(problems ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.problems = problems
}

// Fire notes the schedule, and answers with what failFires said last.
func (f *fakeCollector) Fire(_ context.Context, req *collectorv1beta1.FireRequest) (*collectorv1beta1.FireResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fired = append(f.fired, req.GetSchedule())
	if f.fireError != nil {
		return nil, f.fireError
	}
	return &collectorv1beta1.FireResponse{}, nil
}

// fires returns the schedules that Fire was called for, in order.
func (f *fakeCollector) fires() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.fired)
}

// failFires makes Fire fail with err, or take each fire again when err is nil.
func (f *fakeCollector) failFires(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fireError = err
}

// serve answers the health check with SERVING when serving is true, and with NOT_SERVING otherwise.
func (f *fakeCollector) serve(serving bool) {
	status := healthpb.HealthCheckResponse_NOT_SERVING
	if serving {
		status = healthpb.HealthCheckResponse_SERVING
	}
	f.health.SetServingStatus("", status)
}

// failSource makes the health check fail as the SDK's does while the collector can't read its source, for the reason, or
// pass again when reason is empty.
func (f *fakeCollector) failSource(reason string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.unreadable = nil
	if reason != "" {
		f.unreadable = grpcstatus.Error(codes.Unavailable, "the collector can't read its source: "+reason)
	}
}

// fakeHealth is the health service of a fake collector, whose check fails as failSource says.
type fakeHealth struct {
	*health.Server
	collector *fakeCollector
}

func (h fakeHealth) Check(ctx context.Context, req *healthpb.HealthCheckRequest) (*healthpb.HealthCheckResponse, error) {
	h.collector.mu.Lock()
	err := h.collector.unreadable
	h.collector.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return h.Server.Check(ctx, req)
}

// start serves the collector with the TLS files in dir until the test ends, and returns where it listens. It
// requires a client certificate that the authority of ca.crt signed, as the SDK's server does.
func (f *fakeCollector) start(t fixtureT, dir string) string {
	t.Helper()
	pair, err := tls.LoadX509KeyPair(filepath.Join(dir, corev1.TLSCertKey), filepath.Join(dir, corev1.TLSPrivateKeyKey))
	require.NoError(t, err)
	caPEM, err := os.ReadFile(filepath.Join(dir, "ca.crt"))
	require.NoError(t, err)
	clients := x509.NewCertPool()
	require.True(t, clients.AppendCertsFromPEM(caPEM))
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{pair},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    clients,
	})))
	if !f.unknown {
		collectorv1beta1.RegisterIdentityServer(server, f)
		collectorv1beta1.RegisterEvidenceServer(server, f)
	}
	healthpb.RegisterHealthServer(server, fakeHealth{Server: f.health, collector: f})
	listener := listen(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = server.Serve(listener)
	}()
	t.Cleanup(func() {
		server.Stop()
		<-done
	})
	return listener.Addr().String()
}

// serveFake serves f as the collector of the Collector of the name, with the certificates that the deployer keeps
// for it, until the spec ends.
func serveFake(name string, f *fakeCollector) {
	GinkgoHelper()
	collectors.route(name, f.start(GinkgoT(), deployedTLSFiles(name)))
}

// helloCollector is a collector of the specs that the SDK serves, as vexplain's own collectors are served. It takes
// both roles, introduces the kind Hello, produces two types of evidence about it, watches, runs greet in the hub role,
// and checks its settings against helloSettingsSchema and with refuse, when it is set. It has the feeds that feeds
// returns.
type helloCollector struct {
	refuse func(settings json.RawMessage) []string
	feeds  []collector.Feed
}

func (h *helloCollector) Info() collector.Info {
	return collector.Info{Name: helloName, Version: "1.2.3"}
}

func (h *helloCollector) Feeds() []collector.Feed { return h.feeds }

func (h *helloCollector) Capabilities() collector.Capabilities {
	hello := schema.GroupKind{Kind: helloKind}
	return collector.Capabilities{
		Roles: []collector.Role{collector.RoleSpoke, collector.RoleHub},
		Kinds: []collector.Kind{{GroupKind: hello, Key: "the name of the greeting", Scope: collector.KindScopeCluster}},
		Produces: []collector.EvidenceType{
			{Type: helloType, Subjects: []schema.GroupKind{hello}, Resources: []schema.GroupKind{{Group: "apps", Kind: "Deployment"}},
				Schema: []byte(`{"type": "object"}`), MaxAge: time.Hour},
			{Type: greetingType, Subjects: []schema.GroupKind{hello}, Schema: []byte(`{"type": "object", "required": ["text"]}`)},
		},
		Watches: true,
		Operations: []collector.Operation{{
			Name: greet, Subject: hello, Produces: []string{greetingType},
			Consumes: []collector.Consumed{{Type: helloType, OnChange: collector.OnChangeIgnore}},
			When:     collector.WhenEverySubject,
		}},
		SettingsSchema: []byte(helloSettingsSchema),
	}
}

func (h *helloCollector) Watch(ctx context.Context, _ collector.WatchRequest, _ collector.Sink) error {
	<-ctx.Done()
	return ctx.Err()
}

func (h *helloCollector) Invoke(context.Context, collector.InvokeRequest) ([]collector.Record, error) {
	return nil, nil
}

func (h *helloCollector) ValidateSettings(settings json.RawMessage) []string {
	if h.refuse == nil {
		return nil
	}
	return h.refuse(settings)
}

// scheduledHello is a helloCollector with one schedule.
type scheduledHello struct{ helloCollector }

func (s *scheduledHello) Capabilities() collector.Capabilities {
	capabilities := s.helloCollector.Capabilities()
	capabilities.Schedules = []collector.Schedule{{Name: scheduleRefresh, Cron: cronEverySixHours}}
	return capabilities
}

func (s *scheduledHello) Fire(context.Context, collector.FireRequest) error { return nil }

// serveSDK serves c with the SDK's server as the collector of the Collector of the name, with the certificates that
// the deployer keeps for it, until the spec ends.
func serveSDK(name string, c collector.Collector) {
	GinkgoHelper()
	dir := deployedTLSFiles(name)
	grpcListener, healthListener := listen(GinkgoT()), listen(GinkgoT())
	serving, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- collector.Serve(serving, c, collector.Options{TLSDir: dir, GRPCListener: grpcListener, HealthListener: healthListener})
	}()
	DeferCleanup(func() {
		cancel()
		Eventually(done, deployTimeout).Should(Receive(BeNil()))
	})
	collectors.route(name, grpcListener.Addr().String())
}

// newCollector creates a Collector with a name of its own and spec, and deletes it when the spec ends. It returns
// the name.
func newCollector(spec configv1beta1.CollectorSpec) string {
	GinkgoHelper()
	name := apiName("hello")
	createObject(&configv1beta1.Collector{ObjectMeta: metav1.ObjectMeta{Name: name}, Spec: spec})
	return name
}

// helloSpec is the spec of a Collector of the specs, with settings unless they are empty.
func helloSpec(settings string) configv1beta1.CollectorSpec {
	spec := configv1beta1.CollectorSpec{Package: examplePackage}
	if settings != "" {
		spec.Settings = &runtime.RawExtension{Raw: []byte(settings)}
	}
	return spec
}

// deploymentOf reads the Deployment that the deployer keeps for the Collector of the name, once it exists.
func deploymentOf(name string) *appsv1.Deployment {
	GinkgoHelper()
	var d appsv1.Deployment
	Eventually(func() error {
		return k8sClient.Get(ctx, client.ObjectKey{Namespace: operatorNamespace, Name: certs.ServiceName(name)}, &d)
	}, deployTimeout, deployPoll).Should(Succeed())
	return &d
}

// runningDigest is the digest of the image that the pods of the specs report as running.
var runningDigest = fmt.Sprintf("sha256:%064x", 0xc0ffee)

// makeAvailable creates the pod of the Collector's Deployment, whose container reports that it runs the image of
// digest, and then writes the status of the Deployment as the Deployment controller would once that pod is available
// and the rollout has completed.
// The pod is deleted when the spec ends.
func makeAvailable(name, digest string) {
	GinkgoHelper()
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: operatorNamespace, Name: certs.ServiceName(name) + "-5d8f9-x2k4p",
			Labels: map[string]string{collectorLabel: name},
		},
		Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: collectorContainer, Image: examplePackage}}},
	}
	createObject(pod)
	pod.Status = corev1.PodStatus{Phase: corev1.PodRunning, ContainerStatuses: []corev1.ContainerStatus{{
		Name: collectorContainer, Image: examplePackage, Ready: true,
		ImageID: "artifacts.example/vexplain/hello@" + digest,
	}}}
	Expect(k8sClient.Status().Update(ctx, pod)).To(Succeed())

	key := client.ObjectKeyFromObject(deploymentOf(name))
	Eventually(func(g Gomega) {
		var d appsv1.Deployment
		g.Expect(k8sClient.Get(ctx, key, &d)).To(Succeed())
		d.Status = appsv1.DeploymentStatus{
			ObservedGeneration: d.Generation, Replicas: 1, UpdatedReplicas: 1, ReadyReplicas: 1, AvailableReplicas: 1,
			Conditions: []appsv1.DeploymentCondition{
				{Type: appsv1.DeploymentAvailable, Status: corev1.ConditionTrue, Reason: "MinimumReplicasAvailable"},
				{Type: appsv1.DeploymentProgressing, Status: corev1.ConditionTrue, Reason: "NewReplicaSetAvailable"},
			},
		}
		g.Expect(k8sClient.Status().Update(ctx, &d)).To(Succeed())
	}, deployTimeout, deployPoll).Should(Succeed())
}

// readyOf returns a function that reads the Collector of the name, and returns it with its Ready condition. It
// fails, so that an Eventually tries again, until the deployer has set the condition for the current generation.
func readyOf(name string) func(g Gomega) (*configv1beta1.Collector, *metav1.Condition) {
	return func(g Gomega) (*configv1beta1.Collector, *metav1.Condition) {
		var got configv1beta1.Collector
		g.Expect(k8sClient.Get(ctx, client.ObjectKey{Name: name}, &got)).To(Succeed())
		ready := meta.FindStatusCondition(got.Status.Conditions, configv1beta1.ConditionReady)
		g.Expect(ready).NotTo(BeNil())
		g.Expect(ready.ObservedGeneration).To(Equal(got.Generation))
		return &got, ready
	}
}

// expectReady waits until the Ready condition of the Collector of the name has the status and the reason, and
// returns the Collector and the condition.
func expectReady(name string, status metav1.ConditionStatus, reason string) (*configv1beta1.Collector, *metav1.Condition) {
	GinkgoHelper()
	var got *configv1beta1.Collector
	var ready *metav1.Condition
	Eventually(func(g Gomega) {
		got, ready = readyOf(name)(g)
		g.Expect(ready.Status).To(Equal(status), ready.Message)
		g.Expect(ready.Reason).To(Equal(reason), ready.Message)
	}, deployTimeout, deployPoll).Should(Succeed())
	return got, ready
}

// unhealthyEvents returns a function that lists the CollectorUnhealthy events about the Collector of the name.
func unhealthyEvents(name string) func(g Gomega) []eventsv1.Event {
	return eventsOf(name, unhealthyReason)
}

// eventsOf returns a function that lists the events of the reason about the Collector of the name. The events API
// files the events of a cluster-scoped object in the namespace default.
func eventsOf(name, reason string) func(g Gomega) []eventsv1.Event {
	return func(g Gomega) []eventsv1.Event {
		var list eventsv1.EventList
		g.Expect(k8sClient.List(ctx, &list,
			client.InNamespace(metav1.NamespaceDefault),
			client.MatchingFields{eventRegardingField: name, eventReasonField: reason},
		)).To(Succeed())
		return list.Items
	}
}
