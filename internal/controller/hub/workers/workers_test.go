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
	"errors"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/component-base/metrics/legacyregistry"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/metrics"

	clusterv1alpha1 "github.com/bedag/vexplain/api/cluster/v1alpha1"
	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/collector/records"
	"github.com/bedag/vexplain/internal/controller/hub/clusters"
	"github.com/bedag/vexplain/internal/controller/hub/reports"
	"github.com/bedag/vexplain/internal/controller/hub/workers"
	"github.com/bedag/vexplain/internal/remote"
)

var _ = Describe("The workers of the Spokes", func() {
	It("copies a Ready Spoke's records into the hub, and writes its results as reports into its cluster", func() {
		c := newCluster("cluster-b")
		newSpoke(c.name)
		ready(c.name)
		record := c.put("sha256:aa11")

		got := expectCopy(c.name, record)
		Expect(got.Cluster).To(HaveValue(Equal(c.name)))
		Expect(got.Labels).To(HaveKeyWithValue(fleetv1alpha1.LabelSource, workloads))
		Expect(got.Resources).To(ConsistOf(HaveField("Cluster", HaveValue(Equal(c.name)))))

		report := putResult(c.name)
		Eventually(c.managedReports, waitTimeout, waitPoll).Should(ConsistOf(report))
		var written clusterv1alpha1.ResourceReport
		Expect(c.spoke.Get(ctx, client.ObjectKey{Namespace: teamA, Name: report}, &written)).To(Succeed())
		Expect(written.Scope.Name).To(Equal("shop"))
		Expect(written.Summary.Pass).To(HaveValue(BeEquivalentTo(1)))
	})

	It("stops the set when the Spoke isn't Ready, and copies nothing of its cluster meanwhile", func() {
		c := newCluster("cluster-b")
		newSpoke(c.name)
		ready(c.name)
		expectCopy(c.name, c.put("sha256:aa11"))
		Expect(c.watches.Load()).To(BeNumerically(">", 0), "the copier watches the cluster's records")

		writeStatus(c.name, func(s *configv1alpha1.SpokeStatus) {
			setConditions(s, metav1.ConditionFalse, configv1alpha1.ReasonUnreachable)
		})
		Eventually(c.watches.Load, waitTimeout, waitPoll).Should(BeZero(), "the set stops watching the cluster")
		calls := c.calls.Load()
		second := c.put("sha256:bb22")
		Consistently(func(g Gomega) {
			g.Expect(copiesOf(g, c.name)).NotTo(HaveKey(second.Name))
			g.Expect(c.calls.Load()).To(Equal(calls), "a call to the cluster")
		}, quietFor, waitPoll).Should(Succeed())

		By("making the Spoke Ready again")
		ready(c.name)
		expectCopy(c.name, second)
	})

	// Review Focus 2: a set reads the Spoke's Secrets anew, which can reach another cluster by now.
	It("starts no set on a cluster whose identity isn't the recorded one", func() {
		c := newCluster("cluster-b")
		newSpoke(c.name)
		writeStatus(c.name, func(s *configv1alpha1.SpokeStatus) {
			setConditions(s, metav1.ConditionTrue, configv1alpha1.ReasonConnected)
			s.ClusterID, s.TokenExpirationTime = ptr.To(otherCluster), &metav1.Time{Time: expires}
		})
		record := c.put("sha256:aa11")
		Eventually(func() int { return connector.of(c.name) }, waitTimeout, waitPoll).Should(BeNumerically(">", 0))
		Consistently(func(g Gomega) {
			g.Expect(copiesOf(g, c.name)).To(BeEmpty())
			g.Expect(c.watches.Load()).To(BeZero())
		}, quietFor, waitPoll).Should(Succeed())

		By("asking again, as the requeue does")
		connects := connector.of(c.name)
		result, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKey{Name: c.name}})
		Expect(err).NotTo(HaveOccurred())
		Expect(result.RequeueAfter).To(Equal(time.Minute))
		Expect(connector.of(c.name)).To(Equal(connects+1), "the set connects again")
		Expect(c.watches.Load()).To(BeZero())

		By("recording the cluster's identity, as an admin who clears status.clusterID and the next check do")
		writeStatus(c.name, func(s *configv1alpha1.SpokeStatus) { s.ClusterID = nil })
		ready(c.name)
		expectCopy(c.name, record)
	})

	It("starts the set again when the token is renewed, and not when the labels change", func() {
		c := newCluster("cluster-b")
		newSpoke(c.name)
		ready(c.name)
		expectCopy(c.name, c.put("sha256:aa11"))
		Expect(connector.of(c.name)).To(Equal(1))

		Eventually(func() error {
			var spoke configv1alpha1.Spoke
			if err := k8sClient.Get(ctx, client.ObjectKey{Name: c.name}, &spoke); err != nil {
				return err
			}
			spoke.Spec.Labels = map[string]configv1alpha1.LabelValue{envLabel: prod}
			return k8sClient.Update(ctx, &spoke)
		}, waitTimeout, waitPoll).Should(Succeed())
		Consistently(func() int { return connector.of(c.name) }, quietFor, waitPoll).Should(Equal(1))

		writeStatus(c.name, func(s *configv1alpha1.SpokeStatus) {
			s.TokenExpirationTime = &metav1.Time{Time: expires.Add(12 * time.Hour)}
		})
		Eventually(func() int { return connector.of(c.name) }, waitTimeout, waitPoll).Should(Equal(2))
		expectCopy(c.name, c.put("sha256:bb22"))
		Consistently(func() int { return connector.of(c.name) }, quietFor, waitPoll).Should(Equal(2))
	})

	It("on deletion, deletes the cluster's reports, then its copies, then lets the Spoke go", func() {
		c := newCluster("cluster-b")
		newSpoke(c.name)
		ready(c.name)
		expectCopy(c.name, c.put("sha256:aa11"))
		report := putResult(c.name)
		Eventually(c.managedReports, waitTimeout, waitPoll).Should(ConsistOf(report))
		admins := &clusterv1alpha1.ResourceReport{ObjectMeta: metav1.ObjectMeta{Namespace: teamA, Name: "admins-own"},
			Scope: clusterv1alpha1.ReportScope{APIVersion: "apps/v1", Kind: deployment, Namespace: ptr.To(teamA),
				Name: "cart"},
			Summary: clusterv1alpha1.ReportSummary{Pass: ptr.To[int32](0), Fail: ptr.To[int32](0), Warn: ptr.To[int32](0),
				Error: ptr.To[int32](0), Skip: ptr.To[int32](0)}}
		Expect(c.spoke.Create(ctx, admins)).To(Succeed())

		deleteSpoke(c.name)
		expectGone(c.name)
		Expect(deleted.of(c.name)).To(Equal([]string{"report", "copy", "finalizer"}))
		Expect(c.managedReports()).To(BeEmpty())
		Expect(c.spoke.Get(ctx, client.ObjectKeyFromObject(admins), admins)).To(Succeed(), "a report without the label")
		Eventually(func(g Gomega) { g.Expect(copiesOf(g, c.name)).To(BeEmpty()) }).Should(Succeed())
	})

	// Review Focus 3: a cluster out of reach, or whose spoke API server fails, never holds its Spoke for ever.
	DescribeTable("on deletion of a Spoke whose cluster fails, deletes the copies, leaves the reports and lets the Spoke go",
		func(fail func(*testCluster)) {
			c := newCluster("cluster-b")
			newSpoke(c.name)
			ready(c.name)
			expectCopy(c.name, c.put("sha256:aa11"))
			report := putResult(c.name)
			Eventually(c.managedReports, waitTimeout, waitPoll).Should(ConsistOf(report))

			fail(c)
			deleteSpoke(c.name)
			expectGone(c.name)
			Eventually(func(g Gomega) { g.Expect(copiesOf(g, c.name)).To(BeEmpty()) }).Should(Succeed())
			Expect(c.managedReports()).To(ConsistOf(report), "the labelled report stays for the cluster's admin")
		},
		Entry("a cluster that can't be dialled", func(c *testCluster) {
			connector.set(c.name, func() (remote.Clients, error) { return remote.Clients{}, errDial })
		}),
		Entry("a spoke API server that answers 503", func(c *testCluster) { c.failing.Store(true) }),
	)

	// Review Focus 5: each cluster's copy of a record about one image is its own.
	It("keeps two clusters' copies of one image apart, and deleting one Spoke leaves the other's", func() {
		b, c := newCluster("cluster-b"), newCluster("cluster-c")
		for _, cluster := range []*testCluster{b, c} {
			fleetImages(cluster.name)
			newSpoke(cluster.name)
			ready(cluster.name)
		}
		copyB, copyC := expectCopy(b.name, b.put("sha256:aa11")), expectCopy(c.name, c.put("sha256:aa11"))
		Expect(copyB.Name).NotTo(Equal(copyC.Name))
		Expect(copyB.Subject).To(Equal(copyC.Subject), "both are about the image, which belongs to no cluster")
		Expect(copyB.Subject.Cluster).To(BeNil())

		deleteSpoke(c.name)
		expectGone(c.name)
		Expect(apierrors.IsNotFound(hub.Get(ctx, client.ObjectKeyFromObject(&copyC), &fleetv1alpha1.HubEvidence{}))).
			To(BeTrue())
		Consistently(func() error {
			return hub.Get(ctx, client.ObjectKeyFromObject(&copyB), &fleetv1alpha1.HubEvidence{})
		}, quietFor, waitPoll).Should(Succeed())
	})

	It("sweeps the copies of a cluster that no Spoke names, and leaves the hub's own records", func() {
		b := newCluster("cluster-b")
		newSpoke(b.name)
		ready(b.name)
		named := expectCopy(b.name, b.put("sha256:aa11"))
		stray, err := records.FleetEvidence(presence("sha256:cc33"), workloads, apiName("cluster-gone"))
		Expect(err).NotTo(HaveOccurred())
		own, err := records.FleetEvidence(presence("sha256:dd44"), workloads, "")
		Expect(err).NotTo(HaveOccurred())
		Expect(own.Labels).NotTo(HaveKey(fleetv1alpha1.LabelCluster), "what the hub produces belongs to no cluster")
		for _, e := range []*fleetv1alpha1.HubEvidence{stray, own} {
			Expect(hub.Create(ctx, e)).To(Succeed())
		}

		workers.Sweep(ctx, reconciler)
		Expect(apierrors.IsNotFound(hub.Get(ctx, client.ObjectKeyFromObject(stray), &fleetv1alpha1.HubEvidence{}))).
			To(BeTrue(), "the copy of a cluster without a Spoke")
		Expect(hub.Get(ctx, client.ObjectKeyFromObject(own), &fleetv1alpha1.HubEvidence{})).To(Succeed())
		Expect(hub.Get(ctx, client.ObjectKeyFromObject(&named), &fleetv1alpha1.HubEvidence{})).To(Succeed())
	})

	It("sweeps the Spoke-role heartbeats of a cluster that no Spoke names, and leaves the others", func() {
		b := newCluster("cluster-b")
		newSpoke(b.name)
		ready(b.name)
		name := apiName("workloads")
		newCollector(name, configv1alpha1.CollectorRoleSpoke)
		Eventually(heartbeatOf(b.name, name), waitTimeout, waitPoll).ShouldNot(BeNil())
		gone := apiName("cluster-gone")
		heartbeat := func(collector string, role configv1alpha1.CollectorRole, managed bool) {
			labels := map[string]string{fleetv1alpha1.LabelCluster: gone, fleetv1alpha1.LabelRole: string(role)}
			if managed {
				labels[reports.ManagedByLabel] = reports.ManagedBy
			}
			Expect(hub.Create(ctx, &fleetv1alpha1.CollectorHeartbeat{ObjectMeta: metav1.ObjectMeta{
				Name: fleetv1alpha1.HeartbeatName(gone, collector), Labels: labels},
				Cluster: gone, Collector: collector, GraceSeconds: 300})).To(Succeed())
		}
		heartbeat("workloads", configv1alpha1.CollectorRoleSpoke, true)
		heartbeat("scanner", configv1alpha1.CollectorRoleHub, true)
		heartbeat("stand-in", configv1alpha1.CollectorRoleSpoke, false)

		workers.Sweep(ctx, reconciler)
		Expect(heartbeatOf(gone, "workloads")()).To(BeNil(), "a Spoke-role heartbeat of a cluster without a Spoke")
		Expect(heartbeatOf(gone, "scanner")()).NotTo(BeNil(), "a Hub-role heartbeat, which the hub's own writer keeps")
		Expect(heartbeatOf(gone, "stand-in")()).NotTo(BeNil(), "a heartbeat that someone else wrote")
		Expect(heartbeatOf(b.name, name)()).NotTo(BeNil(), "a heartbeat of a cluster that a Spoke names")
	})

	It("writes every set through the one hub client", func() {
		b, c := newCluster("cluster-b"), newCluster("cluster-c")
		for _, cluster := range []*testCluster{b, c} {
			newSpoke(cluster.name)
			ready(cluster.name)
			expectCopy(cluster.name, cluster.put("sha256:aa11"))
		}
		Expect(hubWrites.written()).To(ContainElements(b.name, c.name))
	})

	It("names each set's queues after its cluster", func() {
		c := newCluster("cluster-b")
		newSpoke(c.name)
		ready(c.name)
		expectCopy(c.name, c.put("sha256:aa11"))
		putResult(c.name)
		newCollector(apiName(workloads), configv1alpha1.CollectorRoleSpoke)
		Eventually(c.managedReports, waitTimeout, waitPoll).ShouldNot(BeEmpty())

		// client-go takes one metrics provider for its work queues, the first that a package's init sets: in the manager
		// it is controller-runtime's, whose registry the manager serves; here the in-process API servers link
		// component-base's too, which can come first.
		var families []*dto.MetricFamily
		for _, gatherer := range []prometheus.Gatherer{metrics.Registry, legacyregistry.DefaultGatherer} {
			gathered, err := gatherer.Gather()
			Expect(err).NotTo(HaveOccurred())
			families = append(families, gathered...)
		}
		added := map[string]float64{}
		for _, family := range families {
			if family.GetName() != "workqueue_adds_total" {
				continue
			}
			for _, m := range family.GetMetric() {
				for _, label := range m.GetLabel() {
					if label.GetName() == "name" {
						added[label.GetValue()] = m.GetCounter().GetValue()
					}
				}
			}
		}
		Expect(added).To(HaveKeyWithValue("copier-"+c.name, BeNumerically(">", 0)))
		Expect(added).To(HaveKeyWithValue("reports-"+c.name, BeNumerically(">", 0)))
		Expect(added).To(HaveKeyWithValue("heartbeats-"+c.name, BeNumerically(">", 0)))
	})

	It("keeps a heartbeat of each Spoke-role Collector of a Ready Spoke's cluster, and none while it isn't Ready", func() {
		c := newCluster("cluster-b")
		newSpoke(c.name)
		ready(c.name)
		name := apiName("workloads")
		collector := newCollector(name, configv1alpha1.CollectorRoleSpoke)
		hubOwn := newCollector(apiName("scanner"), configv1alpha1.CollectorRoleHub)

		Eventually(heartbeatOf(c.name, name), waitTimeout, waitPoll).Should(And(
			HaveField("Labels", HaveKeyWithValue(fleetv1alpha1.LabelRole, string(configv1alpha1.CollectorRoleSpoke))),
			HaveField("Streams", ConsistOf(HaveField("RenewTime.Time", BeTemporally("==", made))))))
		Consistently(heartbeatOf(c.name, hubOwn.Name), quietFor, waitPoll).Should(BeNil(),
			"the set doesn't write the heartbeat of a Hub-role Collector")

		By("renewing the Collector's stream")
		renew(collector, made.Add(time.Minute))
		Eventually(heartbeatOf(c.name, name), waitTimeout, waitPoll).Should(
			HaveField("Streams", ConsistOf(HaveField("RenewTime.Time", BeTemporally("==", made.Add(time.Minute))))))

		By("making the Spoke not Ready")
		writeStatus(c.name, func(s *configv1alpha1.SpokeStatus) {
			setConditions(s, metav1.ConditionFalse, configv1alpha1.ReasonUnreachable)
		})
		Eventually(c.watches.Load, waitTimeout, waitPoll).Should(BeZero())
		renew(collector, made.Add(2*time.Minute))
		Consistently(heartbeatOf(c.name, name), quietFor, waitPoll).Should(
			HaveField("Streams", ConsistOf(HaveField("RenewTime.Time", BeTemporally("==", made.Add(time.Minute))))))
	})

	It("keeps a cluster's namespace labels and discovery while its Spoke isn't Ready, and forgets them with the Spoke", func() {
		c := newCluster("cluster-b")
		team := newNamespace(map[string]string{envLabel: prod})
		newSpoke(c.name)
		ready(c.name)
		Eventually(namespaceLabels(c.name, team), waitTimeout, waitPoll).Should(HaveKeyWithValue(envLabel, prod))
		Eventually(registry.Mappers, waitTimeout, waitPoll).Should(HaveKey(c.name))
		_, err := registry.Mappers()[c.name].RESTMapping(schema.GroupKind{Group: appsGroup, Kind: deployment})
		Expect(err).NotTo(HaveOccurred(), "the snapshot of the cluster's discovery")

		By("making the Spoke not Ready, and relabelling the Namespace meanwhile")
		writeStatus(c.name, func(s *configv1alpha1.SpokeStatus) {
			setConditions(s, metav1.ConditionFalse, configv1alpha1.ReasonUnreachable)
		})
		Eventually(c.watches.Load, waitTimeout, waitPoll).Should(BeZero())
		relabel(team, map[string]string{envLabel: "test"})
		Consistently(func(g Gomega) {
			g.Expect(namespaceLabels(c.name, team)()).To(HaveKeyWithValue(envLabel, prod), "the labels last read")
			g.Expect(registry.Mappers()).To(HaveKey(c.name), "the discovery last read")
		}, quietFor, waitPoll).Should(Succeed())

		deleteSpoke(c.name)
		expectGone(c.name)
		Eventually(func(g Gomega) {
			_, known := registry.NamespaceLabels(c.name, team)
			g.Expect(known).To(BeFalse())
			g.Expect(registry.Mappers()).NotTo(HaveKey(c.name))
		}, waitTimeout, waitPoll).Should(Succeed())
	})

	It("queues only the cluster's subjects when one of its Namespaces changes its labels", func() {
		c := newCluster("cluster-b")
		team := newNamespace(nil)
		newSpoke(c.name)
		ready(c.name)
		Eventually(func() int { return namespacesChanged.of(c.name) }, waitTimeout, waitPoll).Should(Equal(1),
			"once the set has read the cluster's Namespaces")
		set, known := registry.NamespaceLabels(c.name, team)
		Expect(known).To(BeTrue())
		Expect(set).NotTo(HaveKey(envLabel))

		relabel(team, map[string]string{envLabel: prod})
		Eventually(func() int { return namespacesChanged.of(c.name) }, waitTimeout, waitPoll).Should(Equal(2))
		Expect(namespaceLabels(c.name, team)()).To(HaveKeyWithValue(envLabel, prod))
		Consistently(func() int { return namespacesChanged.of(c.name) }, quietFor, waitPoll).Should(Equal(2),
			"once per change")

		By("annotating the Namespace, which changes no label")
		Eventually(func() error {
			var ns corev1.Namespace
			if err := k8sClient.Get(ctx, client.ObjectKey{Name: team}, &ns); err != nil {
				return err
			}
			ns.Annotations = map[string]string{"example.com/note": "annotated"}
			return k8sClient.Update(ctx, &ns)
		}, waitTimeout, waitPoll).Should(Succeed())
		Consistently(func() int { return namespacesChanged.of(c.name) }, quietFor, waitPoll).Should(Equal(2))
	})

	It("deletes the cluster's Spoke-role heartbeats with its Spoke, and leaves its Hub-role ones", func() {
		c := newCluster("cluster-b")
		newSpoke(c.name)
		ready(c.name)
		name := apiName("workloads")
		newCollector(name, configv1alpha1.CollectorRoleSpoke)
		Eventually(heartbeatOf(c.name, name), waitTimeout, waitPoll).ShouldNot(BeNil())
		hubOwn := &fleetv1alpha1.CollectorHeartbeat{ObjectMeta: metav1.ObjectMeta{
			Name: fleetv1alpha1.HeartbeatName(c.name, "scanner"), Labels: map[string]string{
				reports.ManagedByLabel: reports.ManagedBy, fleetv1alpha1.LabelCluster: c.name,
				fleetv1alpha1.LabelRole: string(configv1alpha1.CollectorRoleHub)}},
			Cluster: c.name, Collector: "scanner", GraceSeconds: 300}
		Expect(hub.Create(ctx, hubOwn)).To(Succeed())

		deleteSpoke(c.name)
		expectGone(c.name)
		Expect(heartbeatOf(c.name, name)()).To(BeNil(), "the Spoke-role heartbeat")
		Expect(heartbeatOf(c.name, "scanner")()).NotTo(BeNil(), "the Hub-role heartbeat, which the hub's own writer keeps")
	})

	It("tells the times of a Spoke that is never Ready from its first reconcile on", func() {
		c := newCluster("cluster-b")
		newSpoke(c.name)
		seen := seenOf(c.name)
		Expect(seen).To(HaveKeyWithValue(clusters.PartReports, seen[clusters.PartEvidence]))
		Consistently(func() map[clusters.Part]time.Time { return registry.UpToDate()[c.name] }, quietFor, waitPoll).
			Should(Equal(seen))
	})

	It("lets a cluster that refuses the list of its Namespaces fall behind, though its records are copied as before", func() {
		refusing, heard := newCluster("cluster-b"), newCluster("cluster-c")
		connector.set(refusing.name, func() (remote.Clients, error) {
			return remote.Clients{Kube: noNamespaces{kube}, Cluster: &trackedCluster{WithWatch: refusing.spoke, c: refusing},
				Discovery: kubeDiscovery}, nil
		})
		seen := map[string]time.Time{}
		for _, c := range []*testCluster{refusing, heard} {
			newSpoke(c.name)
			seen[c.name] = seenOf(c.name)[clusters.PartEvidence]
			ready(c.name)
			expectCopy(c.name, c.put("sha256:aa11"))
		}
		evidence := func(cluster string) func() time.Time {
			return func() time.Time { return registry.UpToDate()[cluster][clusters.PartEvidence] }
		}
		Eventually(evidence(heard.name), waitTimeout, waitPoll).Should(BeTemporally(">", seen[heard.name]))
		Consistently(evidence(refusing.name), quietFor, waitPoll).Should(Equal(seen[refusing.name]))
	})
})

// fleetImages writes a heartbeat of the cluster's workloads collector into the hub, which introduces the images as
// fleet-wide, as the cluster's heartbeat writer writes it.
func fleetImages(cluster string) {
	GinkgoHelper()
	Expect(hub.Create(ctx, &fleetv1alpha1.CollectorHeartbeat{
		ObjectMeta: metav1.ObjectMeta{Name: fleetv1alpha1.HeartbeatName(cluster, workloads), Labels: map[string]string{
			reports.ManagedByLabel: reports.ManagedBy, fleetv1alpha1.LabelCluster: cluster,
			fleetv1alpha1.LabelSource: workloads}},
		Cluster: cluster, Collector: workloads, GraceSeconds: 300,
		Declaration: &configv1alpha1.CollectorCapabilities{Watch: configv1alpha1.CollectorWatchSupported,
			Kinds: []configv1alpha1.IntroducedKind{{Group: "vexplain.bedag.ch", Kind: imageKind, Key: "digest",
				Scope: configv1alpha1.KindScopeFleet}}},
	})).To(Succeed())
}

// otherCluster is the identity of a cluster that isn't the suite's.
const otherCluster = "11111111-2222-4333-8444-555555555555"

// newCollector creates the Collector name of role in the hub's cluster, with a stream renewed at made, which a spec's end
// deletes.
func newCollector(name string, role configv1alpha1.CollectorRole) *configv1alpha1.Collector {
	GinkgoHelper()
	c := &configv1alpha1.Collector{ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: configv1alpha1.CollectorSpec{Package: "artifacts.example/collectors/" + name + ":v1", Role: role}}
	Expect(k8sClient.Create(ctx, c)).To(Succeed())
	DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, c))).To(Succeed()) })
	renew(c, made)
	return c
}

// renew writes a renewal of the Collector's stream at t into its status.
func renew(c *configv1alpha1.Collector, t time.Time) {
	GinkgoHelper()
	Eventually(func() error {
		if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(c), c); err != nil {
			return err
		}
		c.Status.Streams = []configv1alpha1.CollectorStream{{Role: configv1alpha1.CollectorRoleSpoke,
			State: configv1alpha1.CollectorStreamLive, Since: metav1.NewTime(made), RenewTime: metav1.NewTime(t)}}
		return k8sClient.Status().Update(ctx, c)
	}, waitTimeout, waitPoll).Should(Succeed())
}

// heartbeatOf returns what reads the hub's heartbeat of the Collector in the cluster, nil where there is none.
func heartbeatOf(cluster, collector string) func() *fleetv1alpha1.CollectorHeartbeat {
	return func() *fleetv1alpha1.CollectorHeartbeat {
		var h fleetv1alpha1.CollectorHeartbeat
		if err := hub.Get(ctx, client.ObjectKey{Name: fleetv1alpha1.HeartbeatName(cluster, collector)}, &h); err != nil {
			Expect(apierrors.IsNotFound(err)).To(BeTrue(), "%v", err)
			return nil
		}
		return &h
	}
}

// newNamespace creates a Namespace labelled set in the hub's cluster, which every test cluster's Kube reaches, and
// returns its name.
func newNamespace(set map[string]string) string {
	GinkgoHelper()
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: apiName("team"), Labels: set}}
	Expect(k8sClient.Create(ctx, ns)).To(Succeed())
	return ns.Name
}

// relabel gives the Namespace name the labels set.
func relabel(name string, set map[string]string) {
	GinkgoHelper()
	Eventually(func() error {
		var ns corev1.Namespace
		if err := k8sClient.Get(ctx, client.ObjectKey{Name: name}, &ns); err != nil {
			return err
		}
		ns.Labels = set
		return k8sClient.Update(ctx, &ns)
	}, waitTimeout, waitPoll).Should(Succeed())
}

// namespaceLabels returns what reads the labels of the Namespace that the registry holds of the cluster, nil where it
// holds none.
func namespaceLabels(cluster, namespace string) func() map[string]string {
	return func() map[string]string {
		set, _ := registry.NamespaceLabels(cluster, namespace)
		return set
	}
}

// seenOf waits until the registry tells the times of the cluster, and returns them.
func seenOf(cluster string) map[clusters.Part]time.Time {
	GinkgoHelper()
	var seen map[clusters.Part]time.Time
	Eventually(func() map[clusters.Part]time.Time {
		seen = registry.UpToDate()[cluster]
		return seen
	}, waitTimeout, waitPoll).Should(HaveLen(2))
	return seen
}

// noNamespaces is the Kube of a cluster that refuses the list and the watch of its Namespaces.
type noNamespaces struct{ client.WithWatch }

func (n noNamespaces) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	if list.GetObjectKind().GroupVersionKind().Kind == "NamespaceList" {
		return apierrors.NewForbidden(corev1.Resource("namespaces"), "", errors.New("the hub may not list them"))
	}
	return n.WithWatch.List(ctx, list, opts...)
}

func (n noNamespaces) Watch(ctx context.Context, list client.ObjectList, opts ...client.ListOption) (watch.Interface,
	error) {
	if list.GetObjectKind().GroupVersionKind().Kind == "NamespaceList" {
		return nil, apierrors.NewForbidden(corev1.Resource("namespaces"), "", errors.New("the hub may not watch them"))
	}
	return n.WithWatch.Watch(ctx, list, opts...)
}
