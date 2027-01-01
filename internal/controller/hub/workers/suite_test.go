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

package workers_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/rest"
	"k8s.io/klog/v2"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"

	clusterv1beta1 "github.com/bedag/vexplain/api/cluster/v1beta1"
	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	fleetv1beta1 "github.com/bedag/vexplain/api/fleet/v1beta1"
	"github.com/bedag/vexplain/internal/apiserver/server"
	"github.com/bedag/vexplain/internal/apiserver/server/servertest"
	"github.com/bedag/vexplain/internal/apiserver/store"
	"github.com/bedag/vexplain/internal/apitest"
	"github.com/bedag/vexplain/internal/collector/records"
	"github.com/bedag/vexplain/internal/controller/hub/clusters"
	"github.com/bedag/vexplain/internal/controller/hub/copier"
	"github.com/bedag/vexplain/internal/controller/hub/reports"
	"github.com/bedag/vexplain/internal/controller/hub/workers"
	"github.com/bedag/vexplain/internal/fleetclient"
	"github.com/bedag/vexplain/internal/remote"
	"github.com/bedag/vexplain/internal/settings"
	"github.com/bedag/vexplain/internal/setup"
	"github.com/bedag/vexplain/internal/testenv"
	"github.com/bedag/vexplain/sdk/collector"
)

const (
	operatorNamespace = "vexplain-hub"
	// waitTimeout bounds how long a spec waits for the workers, and waitPoll is how often it looks.
	waitTimeout = 30 * time.Second
	waitPoll    = 50 * time.Millisecond
	// quietFor is how long a spec watches that something doesn't happen.
	quietFor     = 3 * time.Second
	presenceType = "ch.bedag.vexplain.presence.v1"
	workloads    = "workloads"
	teamA        = "team-a"
	imageKind    = "Image"
	deployment   = "Deployment"
	appsGroup    = "apps"
	// envLabel is the label of the specs' Spokes and Namespaces, and prod its value in production.
	envLabel, prod = "env", "prod"
)

var (
	ctx = context.Background()
	// suiteT is the suite's test, which the in-process API servers run under.
	suiteT *testing.T
	// k8sClient reads and writes the hub's cluster, without a cache.
	k8sClient client.Client
	// kube is the hub's cluster as a set reaches a cluster's Kubernetes kinds: every test cluster has its identity, its
	// Namespaces and, through kubeDiscovery, its discovery.
	kube          client.WithWatch
	kubeDiscovery discovery.DiscoveryInterface
	// clusterID is that identity, the UID of the kube-system namespace of the hub's cluster.
	clusterID string
	// hub is the hub API server, for the specs; hubWrites is what the workers write it through.
	hub       client.WithWatch
	hubWrites *recordingHub
	// connector is the Connect of the suite's Reconciler.
	connector = &connections{by: map[string]func() (remote.Clients, error){}}
	// reconciler is the workers controller under test, which the suite's manager runs.
	reconciler *workers.Reconciler
	// registry is the suite's Reconciler's, which the sets fill.
	registry = clusters.NewRegistry()
	// namespacesChanged counts, by cluster, the calls of the suite's Reconciler's NamespacesChanged.
	namespacesChanged = &counter{by: map[string]int{}}
	// deleted records, by cluster, what the clean-up of a deleted Spoke deleted, in order.
	deleted = &journal{entries: map[string][]string{}}
	// made is when the fixtures were made.
	made = time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
)

// TestMain discards the klog of the in-process API servers, so that the output is the suite's alone.
func TestMain(m *testing.M) {
	klog.SetLogger(logr.Discard())
	os.Exit(m.Run())
}

func TestWorkers(t *testing.T) {
	RegisterFailHandler(Fail)
	suiteT = t

	RunSpecs(t, "Workers Suite")
}

var _ = BeforeSuite(func() {
	logf.SetLogger(zap.New(zap.WriteTo(GinkgoWriter), zap.UseDevMode(true)))

	By("starting a hub API server in the process")
	var err error
	hub, err = fleetclient.New(servertest.Start(suiteT, server.ModeHub,
		store.NewMemory(store.Options{History: 100, Buffer: 100})), hubMapper())
	Expect(err).NotTo(HaveOccurred())
	// The workers page every list of the hub's kinds; the suite's own reads go to hub.
	hubWrites = &recordingHub{WithWatch: apitest.Paged(hub), clusters: map[string]string{}}

	// The suite's first manager runs no controller of the hub's: the workers controller runs beside it, with the
	// suite's hub API server and clusters.
	env := testenv.Start(setup.Options{OperatorNamespace: operatorNamespace, Mode: setup.ModeSpoke})
	k8sClient = env.Client
	kube, err = client.NewWithWatch(env.Manager.GetConfig(), client.Options{Scheme: env.Manager.GetScheme()})
	Expect(err).NotTo(HaveOccurred())
	clusterID, err = settings.ClusterID(ctx, kube)
	Expect(err).NotTo(HaveOccurred())
	kubeDiscovery, err = discovery.NewDiscoveryClientForConfig(env.Manager.GetConfig())
	Expect(err).NotTo(HaveOccurred())
	env.StartManager(setup.CacheOptions(operatorNamespace), func(mgr ctrl.Manager) error {
		reconciler = &workers.Reconciler{
			Client: &finalizing{Client: mgr.GetClient()}, APIReader: mgr.GetAPIReader(),
			OperatorNamespace: operatorNamespace, Hub: hubWrites, Connect: connector.connect,
			Registry: registry, NamespacesChanged: namespacesChanged.add,
		}
		return reconciler.SetupWithManager(mgr)
	})
})

// hubMapper knows the kinds of the hub API server that the workers read and write.
func hubMapper() meta.RESTMapper {
	m := meta.NewDefaultRESTMapper([]schema.GroupVersion{fleetv1beta1.SchemeGroupVersion, fleetv1alpha1.SchemeGroupVersion})
	m.Add(fleetv1beta1.SchemeGroupVersion.WithKind("HubEvidence"), meta.RESTScopeRoot)
	m.Add(fleetv1beta1.SchemeGroupVersion.WithKind("Result"), meta.RESTScopeRoot)
	m.Add(fleetv1alpha1.SchemeGroupVersion.WithKind("CollectorHeartbeat"), meta.RESTScopeRoot)
	return m
}

// spokeMapper knows the kinds of a spoke API server, and apps/v1 Deployments, as a cluster's discovery does.
func spokeMapper() meta.RESTMapper {
	apps := schema.GroupVersion{Group: appsGroup, Version: "v1"}
	m := meta.NewDefaultRESTMapper([]schema.GroupVersion{clusterv1beta1.SchemeGroupVersion, apps})
	m.Add(clusterv1beta1.SchemeGroupVersion.WithKind("SpokeEvidence"), meta.RESTScopeRoot)
	m.Add(clusterv1beta1.SchemeGroupVersion.WithKind("ResourceReport"), meta.RESTScopeNamespace)
	m.Add(clusterv1beta1.SchemeGroupVersion.WithKind("ClusterResourceReport"), meta.RESTScopeRoot)
	m.Add(apps.WithKind("Deployment"), meta.RESTScopeNamespace)
	return m
}

// nameCounter numbers the clusters that the specs make.
var nameCounter atomic.Int64

// apiName returns a name that no other spec uses: a DNS label that starts with prefix.
func apiName(prefix string) string {
	return fmt.Sprintf("%s-%d", prefix, nameCounter.Add(1))
}

// connections is the Connect of the suite's Reconciler: by Spoke, what it builds, counting its calls.
type connections struct {
	mu    sync.Mutex
	by    map[string]func() (remote.Clients, error)
	calls map[string]int
}

func (c *connections) connect(_ context.Context, spoke *configv1beta1.Spoke) (remote.Clients, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.calls == nil {
		c.calls = map[string]int{}
	}
	c.calls[spoke.Name]++
	if build := c.by[spoke.Name]; build != nil {
		return build()
	}
	return remote.Clients{}, fmt.Errorf("no cluster for the Spoke %s", spoke.Name)
}

// set makes Connect build the clients of the Spoke name with build.
func (c *connections) set(name string, build func() (remote.Clients, error)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.by[name] = build
}

// of returns how often Connect was called for the Spoke name.
func (c *connections) of(name string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls[name]
}

// testCluster is a cluster of a spec: a spoke API server in the process, which its Spoke's set reaches through a client
// that counts its calls and open watches, records the reports it deletes, and fails while failing is set.
type testCluster struct {
	name    string
	spoke   client.WithWatch // the spoke API server, for the spec
	calls   atomic.Int64
	watches atomic.Int64
	failing atomic.Bool
}

// newCluster starts the spoke API server of a cluster named after prefix, and has Connect reach it. The hub holds the
// heartbeat of its workloads collector, whose records put writes, and without which the copier would copy none.
func newCluster(prefix string) *testCluster {
	GinkgoHelper()
	spoke, err := spokeClient(servertest.Start(suiteT, server.ModeSpoke,
		store.NewMemory(store.Options{History: 100, Buffer: 100})), spokeMapper())
	Expect(err).NotTo(HaveOccurred())
	c := &testCluster{name: apiName(prefix), spoke: spoke}
	connector.set(c.name, func() (remote.Clients, error) {
		return remote.Clients{Kube: kube, Cluster: &trackedCluster{WithWatch: spoke, c: c}, Discovery: kubeDiscovery}, nil
	})
	fleetImages(c.name)
	return c
}

// put writes a record of the workloads collector about the image named into the cluster, as its stream writes it.
func (c *testCluster) put(image string) *clusterv1beta1.SpokeEvidence {
	GinkgoHelper()
	e, err := records.ClusterEvidence(presence(image), workloads)
	Expect(err).NotTo(HaveOccurred())
	Expect(c.spoke.Create(ctx, e)).To(Succeed())
	return e
}

// managedReports returns the names of the reports that the cluster holds labelled as the builder's.
func (c *testCluster) managedReports() []string {
	GinkgoHelper()
	var list clusterv1beta1.ResourceReportList
	Expect(c.spoke.List(ctx, &list, client.MatchingLabels{reports.ManagedByLabel: reports.ManagedBy})).To(Succeed())
	names := make([]string, 0, len(list.Items))
	for _, r := range list.Items {
		names = append(names, r.Name)
	}
	return names
}

// trackedCluster is the client of a testCluster that its set reaches it through.
type trackedCluster struct {
	client.WithWatch
	c *testCluster
}

// call counts a call, and fails it while the cluster fails, as a spoke API server that answers 503.
func (t *trackedCluster) call() error {
	t.c.calls.Add(1)
	if t.c.failing.Load() {
		return apierrors.NewServiceUnavailable("the spoke API server is restarting")
	}
	return nil
}

func (t *trackedCluster) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if err := t.call(); err != nil {
		return err
	}
	return t.WithWatch.Get(ctx, key, obj, opts...)
}

func (t *trackedCluster) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	if err := t.call(); err != nil {
		return err
	}
	return t.WithWatch.List(ctx, list, opts...)
}

func (t *trackedCluster) Create(ctx context.Context, obj client.Object, opts ...client.CreateOption) error {
	if err := t.call(); err != nil {
		return err
	}
	return t.WithWatch.Create(ctx, obj, opts...)
}

func (t *trackedCluster) Update(ctx context.Context, obj client.Object, opts ...client.UpdateOption) error {
	if err := t.call(); err != nil {
		return err
	}
	return t.WithWatch.Update(ctx, obj, opts...)
}

func (t *trackedCluster) Delete(ctx context.Context, obj client.Object, opts ...client.DeleteOption) error {
	if err := t.call(); err != nil {
		return err
	}
	err := t.WithWatch.Delete(ctx, obj, opts...)
	if err == nil {
		deleted.add(t.c.name, "report")
	}
	return err
}

func (t *trackedCluster) Watch(ctx context.Context, list client.ObjectList, opts ...client.ListOption) (watch.Interface,
	error) {
	if err := t.call(); err != nil {
		return nil, err
	}
	w, err := t.WithWatch.Watch(ctx, list, opts...)
	if err != nil {
		return nil, err
	}
	t.c.watches.Add(1)
	return &countedWatch{Interface: w, stop: sync.OnceFunc(func() { t.c.watches.Add(-1) })}, nil
}

// countedWatch is a watch that counts itself closed once it is stopped.
type countedWatch struct {
	watch.Interface
	stop func()
}

func (w *countedWatch) Stop() {
	w.stop()
	w.Interface.Stop()
}

// recordingHub is the hub API server as the workers write it: it notes the cluster of each record written, and records
// each delete of a copy with that cluster.
type recordingHub struct {
	client.WithWatch
	mu       sync.Mutex
	clusters map[string]string // by record, the cluster label it was written with
}

func (h *recordingHub) note(obj client.Object) {
	if cluster := obj.GetLabels()[fleetv1beta1.LabelCluster]; cluster != "" {
		h.mu.Lock()
		h.clusters[obj.GetName()] = cluster
		h.mu.Unlock()
	}
}

func (h *recordingHub) Create(ctx context.Context, obj client.Object, opts ...client.CreateOption) error {
	h.note(obj)
	return h.WithWatch.Create(ctx, obj, opts...)
}

func (h *recordingHub) Update(ctx context.Context, obj client.Object, opts ...client.UpdateOption) error {
	h.note(obj)
	return h.WithWatch.Update(ctx, obj, opts...)
}

func (h *recordingHub) Delete(ctx context.Context, obj client.Object, opts ...client.DeleteOption) error {
	err := h.WithWatch.Delete(ctx, obj, opts...)
	if _, ok := obj.(*fleetv1beta1.HubEvidence); ok && err == nil {
		h.mu.Lock()
		cluster := h.clusters[obj.GetName()]
		h.mu.Unlock()
		deleted.add(cluster, "copy")
	}
	return err
}

// written returns the clusters whose records the workers wrote into the hub.
func (h *recordingHub) written() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	var names []string
	for _, cluster := range h.clusters {
		if !slices.Contains(names, cluster) {
			names = append(names, cluster)
		}
	}
	return names
}

// finalizing is the hub's cluster as the workers controller writes it: it records the patch that lets a deleted Spoke go.
type finalizing struct {
	client.Client
}

func (f *finalizing) Patch(ctx context.Context, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
	err := f.Client.Patch(ctx, obj, patch, opts...)
	if spoke, ok := obj.(*configv1beta1.Spoke); ok && err == nil && !spoke.DeletionTimestamp.IsZero() &&
		!slices.Contains(spoke.Finalizers, workers.Finalizer) {
		deleted.add(spoke.Name, "finalizer")
	}
	return err
}

// counter counts calls by cluster.
type counter struct {
	mu sync.Mutex
	by map[string]int
}

func (c *counter) add(cluster string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.by[cluster]++
}

// of returns how often cluster was counted.
func (c *counter) of(cluster string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.by[cluster]
}

// journal holds, by cluster, what the clean-up of its Spoke deleted, in order.
type journal struct {
	mu      sync.Mutex
	entries map[string][]string
}

func (j *journal) add(cluster, what string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.entries[cluster] = append(j.entries[cluster], what)
}

// of returns what was deleted of cluster, in order, each run of one thing once.
func (j *journal) of(cluster string) []string {
	j.mu.Lock()
	defer j.mu.Unlock()
	return slices.Compact(slices.Clone(j.entries[cluster]))
}

// presence is a record of the workloads collector about the image named, which the Deployment shop of team-a runs.
func presence(image string) collector.Record {
	return collector.Record{Type: presenceType, Time: made, Data: json.RawMessage(`{}`),
		Subject:   collector.Ref{Group: "vexplain.bedag.ch", Kind: imageKind, Name: image},
		Resources: []collector.Ref{{Group: appsGroup, Kind: deployment, Namespace: teamA, Name: "shop"}}}
}

// newSpoke creates the Spoke of the cluster named, which a spec's end deletes.
func newSpoke(name string) {
	GinkgoHelper()
	spoke := &configv1beta1.Spoke{ObjectMeta: metav1.ObjectMeta{Name: name}, Spec: configv1beta1.SpokeSpec{
		CredentialsSecretRef: configv1beta1.SecretReference{Name: name + "-credentials"}}}
	Expect(k8sClient.Create(ctx, spoke)).To(Succeed())
	DeferCleanup(func() {
		Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, spoke))).To(Succeed())
	})
}

// expires is when the token of a Spoke that ready writes expires, unless a spec moves it.
var expires = time.Now().Add(12 * time.Hour).Truncate(time.Second)

// ready writes the status of the Spoke named as the Spoke controller writes it once it reaches the cluster: Connected
// and Ready, the suite's identity, and the token's expiry.
func ready(name string) {
	GinkgoHelper()
	writeStatus(name, func(s *configv1beta1.SpokeStatus) {
		setConditions(s, metav1.ConditionTrue, configv1beta1.ReasonConnected)
		s.ClusterID, s.TokenExpirationTime = ptr.To(clusterID), &metav1.Time{Time: expires}
	})
}

// setConditions sets Connected and Ready of s.
func setConditions(s *configv1beta1.SpokeStatus, status metav1.ConditionStatus, reason string) {
	for _, kind := range []string{configv1beta1.ConditionConnected, configv1beta1.ConditionReady} {
		meta.SetStatusCondition(&s.Conditions, metav1.Condition{Type: kind, Status: status, Reason: reason,
			Message: "Written by the test."})
	}
}

// writeStatus changes the status of the Spoke named with change, and writes it.
func writeStatus(name string, change func(*configv1beta1.SpokeStatus)) {
	GinkgoHelper()
	Eventually(func() error {
		var spoke configv1beta1.Spoke
		if err := k8sClient.Get(ctx, client.ObjectKey{Name: name}, &spoke); err != nil {
			return err
		}
		change(&spoke.Status)
		return k8sClient.Status().Update(ctx, &spoke)
	}, waitTimeout, waitPoll).Should(Succeed())
}

// copiesOf returns the hub's copies of the cluster's records, by the name of the record that each copies.
func copiesOf(g Gomega, cluster string) map[string]fleetv1beta1.HubEvidence {
	var list fleetv1beta1.HubEvidenceList
	g.Expect(hub.List(ctx, &list, client.MatchingLabels{fleetv1beta1.LabelCluster: cluster})).To(Succeed())
	copies := map[string]fleetv1beta1.HubEvidence{}
	for _, e := range list.Items {
		copies[e.Annotations[copier.AnnotationCopyOf]] = e
	}
	return copies
}

// expectCopy waits for the hub's copy of the cluster's record, and returns it.
func expectCopy(cluster string, record *clusterv1beta1.SpokeEvidence) fleetv1beta1.HubEvidence {
	GinkgoHelper()
	var got fleetv1beta1.HubEvidence
	Eventually(func(g Gomega) {
		copies := copiesOf(g, cluster)
		g.Expect(copies).To(HaveKey(record.Name))
		got = copies[record.Name]
	}, waitTimeout, waitPoll).Should(Succeed())
	return got
}

// expectGone waits until the Spoke named is gone, its finalizer removed.
func expectGone(name string) {
	GinkgoHelper()
	Eventually(func() bool {
		return apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKey{Name: name}, &configv1beta1.Spoke{}))
	}, waitTimeout, waitPoll).Should(BeTrue(), "the Spoke %s stays", name)
}

// deleteSpoke deletes the Spoke named.
func deleteSpoke(name string) {
	GinkgoHelper()
	Expect(k8sClient.Delete(ctx, &configv1beta1.Spoke{ObjectMeta: metav1.ObjectMeta{Name: name}})).To(Succeed())
}

// putResult stores a passed result about the Deployment shop of team-a in the cluster into the hub, as the engine
// writes it, and returns the name of the report that it makes.
func putResult(cluster string) string {
	GinkgoHelper()
	r := &fleetv1beta1.Result{Playbook: "cves", Outcome: fleetv1beta1.OutcomePass, Time: metav1.NewTime(made),
		Subject: fleetv1beta1.ObjectRef{Group: ptr.To("vexplain.bedag.ch"), Kind: imageKind, Name: "sha256:aa11"},
		Resource: fleetv1beta1.ObjectRef{Cluster: ptr.To(cluster), Group: ptr.To(appsGroup), Kind: deployment,
			Namespace: ptr.To(teamA), Name: "shop"}}
	r.Name, r.Labels = fleetv1beta1.ResultName(r.Playbook, r.Subject, r.Finding, r.Resource), r.DerivedLabels()
	Expect(hub.Create(ctx, r)).To(Succeed())
	return reports.Name(appsGroup, deployment, "shop")
}

// errDial stands for a cluster whose API server can't be dialled.
var errDial = errors.New("dial tcp 192.0.2.1:443: connect: connection refused")

// spokeClient returns an uncached client of the spoke API server at config, whose scheme holds the cluster group alone.
func spokeClient(config *rest.Config, mapper meta.RESTMapper) (client.WithWatch, error) {
	scheme := runtime.NewScheme()
	if err := clusterv1beta1.AddToScheme(scheme); err != nil {
		return nil, err
	}
	return client.NewWithWatch(config, client.Options{Scheme: scheme, Mapper: mapper})
}
