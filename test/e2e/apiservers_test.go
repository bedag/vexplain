//go:build e2e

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

package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/watch"
	"sigs.k8s.io/controller-runtime/pkg/client"

	clusterv1alpha1 "github.com/bedag/vexplain/api/cluster/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
)

// owners are the namespaces team-a and team-b, and the ServiceAccount owner, which views team-a.
const owners = `apiVersion: v1
kind: Namespace
metadata:
  name: team-a
---
apiVersion: v1
kind: Namespace
metadata:
  name: team-b
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: owner
  namespace: team-a
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: owner-view
  namespace: team-a
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: view
subjects:
- kind: ServiceAccount
  name: owner
  namespace: team-a
`

// apiServer is one of vexplain's API servers, as the suite installs it, and the Evidence of its group.
type apiServer struct {
	// deployment is the server's Deployment, in the namespace of the install.
	deployment string
	// pods are the labels of its pods.
	pods         client.MatchingLabels
	apiService   string
	groupVersion string
	// evidences is the resource of its Evidence, as kubectl names it.
	evidences string
	// list is a typed list of its Evidence, for a watch.
	list client.ObjectList
	// fields are what its Evidence sets besides what every group's Evidence does.
	fields map[string]any
}

var (
	spokeServer = apiServer{
		deployment:   "vexplain-spoke-apiserver",
		pods:         client.MatchingLabels{"app.kubernetes.io/component": "spoke-apiserver"},
		apiService:   "apiservice/v1alpha1.cluster.vexplain.bedag.ch",
		groupVersion: clusterv1alpha1.SchemeGroupVersion.String(),
		evidences:    "evidences.cluster.vexplain.bedag.ch",
		list:         &clusterv1alpha1.EvidenceList{},
	}
	hubServer = apiServer{
		deployment:   "vexplain-hub-apiserver",
		pods:         client.MatchingLabels{"app.kubernetes.io/component": "hub-apiserver"},
		apiService:   "apiservice/v1alpha1.fleet.vexplain.bedag.ch",
		groupVersion: fleetv1alpha1.SchemeGroupVersion.String(),
		evidences:    "evidences.fleet.vexplain.bedag.ch",
		list:         &fleetv1alpha1.EvidenceList{},
		// The hub holds what each cluster delivered: here, what cluster-a delivered about an image that a Deployment
		// there runs.
		fields: map[string]any{"cluster": "cluster-a", "resources": []any{deployment(shop)}},
	}
	// apiServers are both servers, which the suite installs, as the default install does.
	apiServers = []apiServer{spokeServer, hubServer}
)

// Phase 2 runs vexplain's API servers from their installs: behind the aggregation layer, with the certificates that
// the manager issues, authentication and authorization delegated to the cluster, and a store of their own. Its specs
// run in the order written: the second reads back what the first stored.
var _ = Describe("Phase 2: the API servers", Ordered, func() {
	// sbom is the data of the Evidence sbom that the first spec stores on each server.
	var sbom any
	// applied is the Evidence that the last spec applies, which each server refuses.
	const applied = "e2e-applied"

	BeforeAll(func() {
		// The servers outlast these specs, so what the specs store goes once the last of them has run.
		DeferCleanup(kubectl, "", "delete", "--ignore-not-found", spokeServer.evidences, "sbom", "sbom-30mib", applied)
		DeferCleanup(kubectl, "", "delete", "--ignore-not-found", hubServer.evidences, "sbom", "sbom-48mib", applied)
	})

	AfterEach(func() {
		if CurrentSpecReport().Failed() {
			for _, s := range apiServers {
				logs, _ := kubectl("", "logs", "-n", namespace, "deployment/"+s.deployment, "--tail=200")
				AddReportEntry(s.deployment+" logs", logs)
			}
		}
	})

	It("an SBOM larger than etcd allows is stored and served", func() {
		for _, s := range apiServers {
			By("storing it in " + s.deployment)
			events := watchEvidence(s.groupVersion, "sbom", s.list)
			manifest, data := bigEvidence(s.groupVersion, "sbom", 5<<20, s.fields)
			createEvidence(manifest)
			Expect(reflect.DeepEqual(getData(s.evidences, "sbom"), data)).To(BeTrue(),
				"kubectl get gives other data than the %d bytes of JSON that were sent", len(manifest))

			var event watch.Event
			Eventually(events).Should(Receive(&event))
			Expect(event.Type).To(Equal(watch.Added), "%v", errorOf(event))
			evidence, ok := event.Object.(client.Object)
			Expect(ok).To(BeTrue(), "the watch gives %T", event.Object)
			Expect(evidence.GetName()).To(Equal("sbom"))
			Expect(reflect.DeepEqual(dataOf(evidence), data)).To(BeTrue(),
				"the watch gives other data than the %d bytes of JSON that were sent", len(manifest))
			sbom = data
		}
	})

	It("keeps its objects across a restart", func() {
		for _, s := range apiServers {
			// The restart replaces the pods and their restart counts: these pods are checked now, the new ones at the
			// suite's end.
			requireNoRestarts(s.pods)
			By("restarting " + s.deployment)
			out, err := kubectl("", "rollout", "restart", "deployment/"+s.deployment, "-n", namespace)
			Expect(err).NotTo(HaveOccurred(), out)
			out, err = kubectl("", "rollout", "status", "deployment/"+s.deployment, "-n", namespace, "--timeout=180s")
			Expect(err).NotTo(HaveOccurred(), out)
			waitForTheAPIService(s.apiService, s.evidences)
			Expect(reflect.DeepEqual(getData(s.evidences, "sbom"), sbom)).To(BeTrue(),
				"%s gives other data than it stored before the restart", s.deployment)
		}
	})

	It("lets a namespace's users read the Reports of their namespace alone", func() {
		// The cleanup doesn't wait for the namespaces to go: the next spec pins that a namespace goes, within a bound.
		DeferCleanup(kubectl, "", "delete", "namespace", "team-a", "team-b", "--ignore-not-found", "--wait=false")
		out, err := kubectl(owners+report("team-a")+report("team-b"), "apply", "-f", "-")
		Expect(err).NotTo(HaveOccurred(), out)

		owner := "--as=system:serviceaccount:team-a:owner"
		// The role view gains the reports by aggregation, which takes a moment after the install.
		Eventually(func(g Gomega) {
			out, err := kubectl("", "get", "reports.cluster.vexplain.bedag.ch", "-n", "team-a", owner)
			g.Expect(err).NotTo(HaveOccurred(), out)
			g.Expect(out).To(ContainSubstring("deployment-shop"))
		}).Should(Succeed())
		out, err = kubectl("", "get", "reports.cluster.vexplain.bedag.ch", "-n", "team-b", owner)
		Expect(err).To(HaveOccurred())
		Expect(out).To(ContainSubstring("Forbidden"))
		out, err = kubectl("", "get", spokeServer.evidences, owner)
		Expect(err).To(HaveOccurred())
		Expect(out).To(ContainSubstring("Forbidden"))
	})

	It("deletes a namespace with its reports while the servers run", func() {
		out, err := kubectl("apiVersion: v1\nkind: Namespace\nmetadata:\n  name: e2e-deletion\n"+
			report("e2e-deletion"), "apply", "-f", "-")
		Expect(err).NotTo(HaveOccurred(), out)
		out, err = kubectl("", "delete", "namespace", "e2e-deletion", "--wait=false")
		Expect(err).NotTo(HaveOccurred(), out)
		Eventually(func() error {
			return k8s.Get(context.Background(), client.ObjectKey{Name: "e2e-deletion"}, &corev1.Namespace{})
		}).WithTimeout(2 * time.Minute).Should(Satisfy(apierrors.IsNotFound))
		// The namespace controller lets a namespace go once it has deleted what the namespace held, as discovery names
		// it: a report that discovery missed would outlive its namespace.
		Expect(k8s.Get(context.Background(), client.ObjectKey{Namespace: "e2e-deletion", Name: "deployment-shop"},
			&clusterv1alpha1.Report{})).To(Satisfy(apierrors.IsNotFound))
	})

	It("reports the largest Evidence each server admits to a metadata-only watch, and serves its body to a get", func() {
		// client-go decodes a watch event of at most 16 MiB, so a client of bulky evidence watches its metadata alone,
		// as client-go's metadata informer asks for it, and gets each body. Each server's memory follows the largest
		// request that it admits; the suite's end checks that neither restarted, out of memory or otherwise.
		for _, r := range []struct {
			server   apiServer
			name     string
			size     int
			evidence client.Object
		}{
			{spokeServer, "sbom-30mib", 30 << 20, &clusterv1alpha1.Evidence{}},
			{hubServer, "sbom-48mib", 48 << 20, &fleetv1alpha1.Evidence{}},
		} {
			By("storing " + r.name + " in " + r.server.deployment)
			events := watchEvidence(r.server.groupVersion, r.name, &metav1.PartialObjectMetadataList{})
			manifest, data := bigEvidence(r.server.groupVersion, r.name, r.size, r.server.fields)
			createEvidence(manifest)

			var event watch.Event
			Eventually(events).Should(Receive(&event))
			Expect(event.Type).To(Equal(watch.Added), "%v", errorOf(event))
			metadata, ok := event.Object.(*metav1.PartialObjectMetadata)
			Expect(ok).To(BeTrue(), "a metadata-only watch gives PartialObjectMetadata, not %T", event.Object)
			Expect(metadata.Name).To(Equal(r.name))

			// An informer relists as a list of metadata alone, which client-go takes only as PartialObjectMetadata: the
			// record is there, without its body.
			var listed metav1.PartialObjectMetadataList
			listed.SetGroupVersionKind(schema.FromAPIVersionAndKind(r.server.groupVersion, "EvidenceList"))
			Expect(k8s.List(context.Background(), &listed)).To(Succeed())
			Expect(listed.Items).To(ContainElement(HaveField("Name", r.name)))

			Expect(k8s.Get(context.Background(), client.ObjectKey{Name: r.name}, r.evidence)).To(Succeed())
			Expect(reflect.DeepEqual(dataOf(r.evidence), data)).To(BeTrue(),
				"the get gives other data than the %d bytes of JSON that were sent", len(manifest))
		}
	})

	It("refuses a server-side apply of Evidence, which writers create or update", func() {
		for _, s := range apiServers {
			By("applying an Evidence to " + s.deployment)
			manifest, _ := bigEvidence(s.groupVersion, applied, 0, s.fields)
			out, err := kubectl(manifest, "apply", "--server-side", "-f", "-")
			Expect(err).To(HaveOccurred(), out)
			Expect(out).To(ContainSubstring("Evidence takes create or update: server-side apply would track every " +
				"field of a record that can be tens of MiB"))
		}
	})
})

// report returns, as a YAML document, a hand-written Report deployment-shop in the namespace ns,
// about the Deployment shop there.
func report(ns string) string {
	return fmt.Sprintf(`---
apiVersion: cluster.vexplain.bedag.ch/v1alpha1
kind: Report
metadata:
  name: deployment-shop
  namespace: %[1]s
scope: {apiVersion: apps/v1, kind: Deployment, namespace: %[1]s, name: shop}
summary: {pass: 0, fail: 0, warn: 0, error: 0, skip: 0}
`, ns)
}

// dataOf returns the data of a typed Evidence of either group, as a JSON decoder gives it.
func dataOf(obj runtime.Object) any {
	var raw []byte
	switch e := obj.(type) {
	case *clusterv1alpha1.Evidence:
		raw = e.Data.Raw
	case *fleetv1alpha1.Evidence:
		raw = e.Data.Raw
	default:
		Fail(fmt.Sprintf("%T is no typed Evidence", obj))
	}
	var data any
	Expect(json.Unmarshal(raw, &data)).To(Succeed())
	return data
}
