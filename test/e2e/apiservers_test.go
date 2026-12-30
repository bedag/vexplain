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
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	clusterv1alpha1 "github.com/bedag/vexplain/api/cluster/v1alpha1"
	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/fleetclient"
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
	// deployment is the server's Deployment, in namespace, its part's.
	deployment, namespace string
	// pods are the labels of its pods.
	pods client.MatchingLabels
	// apiServices are its APIServices, one for each version of its group.
	apiServices  []string
	groupVersion string
	// evidences is the resource of its Evidence, as kubectl names it.
	evidences string
	// listKind is the kind of a list of its Evidence.
	listKind string
	// list is a typed list of its Evidence, for a watch.
	list client.ObjectList
	// fields are what its Evidence sets besides what every group's Evidence does.
	fields map[string]any
}

// componentLabel tells the pods of the install's servers apart.
const componentLabel = "app.kubernetes.io/component"

var (
	spokeServer = apiServer{
		deployment: "vexplain-spoke-apiserver",
		namespace:  spokeNamespace,
		pods:       client.MatchingLabels{componentLabel: "spoke-apiserver"},
		apiServices: []string{"apiservice/v1alpha1.cluster.vexplain.bedag.ch",
			"apiservice/v1beta1.cluster.vexplain.bedag.ch"},
		groupVersion: clusterv1alpha1.SchemeGroupVersion.String(),
		evidences:    "spokeevidences.cluster.vexplain.bedag.ch",
		listKind:     "SpokeEvidenceList",
		list:         &clusterv1alpha1.SpokeEvidenceList{},
	}
	hubServer = apiServer{
		deployment: "vexplain-hub-apiserver",
		namespace:  hubNamespace,
		pods:       client.MatchingLabels{componentLabel: "hub-apiserver"},
		apiServices: []string{"apiservice/v1alpha1.fleet.vexplain.bedag.ch",
			"apiservice/v1beta1.fleet.vexplain.bedag.ch"},
		groupVersion: fleetv1alpha1.SchemeGroupVersion.String(),
		evidences:    "hubevidences.fleet.vexplain.bedag.ch",
		listKind:     "HubEvidenceList",
		list:         &fleetv1alpha1.HubEvidenceList{},
		// Records that the hub produces, which name no cluster but may name a cluster's resources, as a hub collector's
		// do: here a Deployment that runs the image. A record of a cluster is its copier's, which deletes one that copies
		// no record of the cluster.
		fields: map[string]any{"resources": []any{deployment(shop)}},
	}
	// apiServers are both servers, which the suite installs, as the default install does.
	apiServers = []apiServer{spokeServer, hubServer}
)

// Phase 2 runs vexplain's API servers from their installs: behind the aggregation layer, with the certificates that
// the manager issues, authentication and authorization delegated to the cluster, and a store of their own. Its specs
// run in the order written: the second reads back what the first stored.
var _ = Describe("Phase 2: the API servers", Label("storage"), Ordered, func() {
	// sbom is the data of the Evidence sbom that the first spec stores on each server.
	var sbom any
	// applied is the Evidence that the last spec applies, which each server refuses.
	const applied = "e2e-applied"
	// nameOf is the name of the Evidence about the image called subject that a spec stores in s.
	nameOf := func(s apiServer, subject string) string { return evidenceNameOf(s.groupVersion, subject, s.fields) }

	BeforeAll(func() {
		// The servers outlast these specs, so what the specs store goes once the last of them has run.
		DeferCleanup(kubectl, "", "delete", "--ignore-not-found", spokeServer.evidences, nameOf(spokeServer, "sbom"),
			nameOf(spokeServer, "sbom-30mib"), nameOf(spokeServer, "sbom-32mib-gzipped"), nameOf(spokeServer, applied))
		DeferCleanup(kubectl, "", "delete", "--ignore-not-found", hubServer.evidences, nameOf(hubServer, "sbom"),
			nameOf(hubServer, "sbom-48mib"), nameOf(hubServer, "sbom-50mib-gzipped"), nameOf(hubServer, applied))
	})

	AfterEach(func() {
		if CurrentSpecReport().Failed() {
			for _, s := range apiServers {
				logs, _ := kubectl("", "logs", "-n", s.namespace, "deployment/"+s.deployment, "--tail=200")
				AddReportEntry(s.deployment+" logs", logs)
			}
		}
	})

	It("an SBOM larger than etcd allows is stored and served", func() {
		for _, s := range apiServers {
			By("storing it in " + s.deployment)
			events := watchEvidence(s.groupVersion, nameOf(s, "sbom"), s.list)
			manifest, data := bigEvidence(s.groupVersion, "sbom", 5<<20, s.fields)
			createEvidence(manifest)
			Expect(reflect.DeepEqual(getData(s.evidences, nameOf(s, "sbom")), data)).To(BeTrue(),
				"kubectl get gives other data than the %d bytes of JSON that were sent", len(manifest))

			var event watch.Event
			Eventually(events).Should(Receive(&event))
			Expect(event.Type).To(Equal(watch.Added), "%v", errorOf(event))
			evidence, ok := event.Object.(client.Object)
			Expect(ok).To(BeTrue(), "the watch gives %T", event.Object)
			Expect(evidence.GetName()).To(Equal(nameOf(s, "sbom")))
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
			out, err := kubectl("", "rollout", "restart", "deployment/"+s.deployment, "-n", s.namespace)
			Expect(err).NotTo(HaveOccurred(), out)
			out, err = kubectl("", "rollout", "status", "deployment/"+s.deployment, "-n", s.namespace, "--timeout=180s")
			Expect(err).NotTo(HaveOccurred(), out)
			waitForTheAPIServices(s.apiServices, s.evidences)
			Expect(reflect.DeepEqual(getData(s.evidences, nameOf(s, "sbom")), sbom)).To(BeTrue(),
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
			out, err := kubectl("", "get", "resourcereports.cluster.vexplain.bedag.ch", "-n", "team-a", owner)
			g.Expect(err).NotTo(HaveOccurred(), out)
			g.Expect(out).To(ContainSubstring("deployment-shop"))
		}).Should(Succeed())
		out, err = kubectl("", "get", "resourcereports.cluster.vexplain.bedag.ch", "-n", "team-b", owner)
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
			&clusterv1alpha1.ResourceReport{})).To(Satisfy(apierrors.IsNotFound))
	})

	It("reports the largest Evidence each server admits to a metadata-only watch, and serves its body to a get", func() {
		// client-go decodes a watch event of at most 16 MiB, so a client of bulky evidence watches its metadata alone,
		// as client-go's metadata informer asks for it, and gets each body. Each server's memory follows the largest
		// request that it admits: the largest record that vexplain writes there, of the server's record limit after
		// gzip, whose request carries the gzipped data in base64, a third larger; and plain data of the size that a
		// request took before records were gzipped, which only an admin writes now. The suite's end checks that neither
		// server restarted, out of memory or otherwise. The spoke's records come first, so that the copier brings them into
		// the hub while the hub's own large records are written: the hub's budget of write bytes takes them in turn. It
		// copies them while the hub holds a heartbeat of their collector, which the suite plays.
		DeferCleanup(standInGone, e2eSource, hubCluster)
		standIn(e2eSource, hubCluster, configv1alpha1.CollectorCapabilities{
			Kinds: []configv1alpha1.IntroducedKind{reportsImageKind}})
		for _, r := range []struct {
			server   apiServer
			name     string
			size     int
			gzipped  bool
			evidence client.Object
		}{
			{spokeServer, "sbom-30mib", 30 << 20, false, &clusterv1alpha1.SpokeEvidence{}},
			{spokeServer, "sbom-32mib-gzipped", 32 << 20, true, &clusterv1alpha1.SpokeEvidence{}},
			{hubServer, "sbom-48mib", 48 << 20, false, &fleetv1alpha1.HubEvidence{}},
			{hubServer, "sbom-50mib-gzipped", 50 << 20, true, &fleetv1alpha1.HubEvidence{}},
		} {
			By("storing " + r.name + " in " + r.server.deployment)
			name := nameOf(r.server, r.name)
			events := watchEvidence(r.server.groupVersion, name, &metav1.PartialObjectMetadataList{})
			manifest, data := bigEvidence(r.server.groupVersion, r.name, r.size, r.server.fields)
			if r.gzipped {
				manifest, data = gzippedEvidence(r.server.groupVersion, r.name, r.size, r.server.fields)
			}
			createEvidence(manifest)

			var event watch.Event
			Eventually(events).Should(Receive(&event))
			Expect(event.Type).To(Equal(watch.Added), "%v", errorOf(event))
			metadata, ok := event.Object.(*metav1.PartialObjectMetadata)
			Expect(ok).To(BeTrue(), "a metadata-only watch gives PartialObjectMetadata, not %T", event.Object)
			Expect(metadata.Name).To(Equal(name))

			// An informer relists as a list of metadata alone, which client-go takes only as PartialObjectMetadata: the
			// record is there, without its body. It reads in pages, since the server counts the records' stored bytes
			// against its bound on an answer, and these records alone hold more than one answer.
			var listed metav1.PartialObjectMetadataList
			listed.SetGroupVersionKind(schema.FromAPIVersionAndKind(r.server.groupVersion, r.server.listKind))
			Expect(fleetclient.List(context.Background(), k8s, &listed)).To(Succeed())
			Expect(listed.Items).To(ContainElement(HaveField("Name", name)))

			Expect(k8s.Get(context.Background(), client.ObjectKey{Name: name}, r.evidence)).To(Succeed())
			Expect(reflect.DeepEqual(dataOf(r.evidence), data)).To(BeTrue(),
				"the get gives other data than the %d bytes of JSON that were sent", len(manifest))
		}
	})

	It("shows each record's type, subject, source, coverage and age, and on the hub its cluster", func() {
		// One record, written into the spoke API server of the hub's own cluster, which the copier copies into the hub
		// under that cluster: the hub's record of a cluster is a copy, as the copier deletes any other. The cleanups run
		// in reverse, so that the record goes before its copy, and both before the heartbeat of the collector that the
		// suite plays, without which the copier copies nothing of it.
		DeferCleanup(standInGone, e2eSource, hubCluster)
		standIn(e2eSource, hubCluster, configv1alpha1.CollectorCapabilities{
			Kinds: []configv1alpha1.IntroducedKind{reportsImageKind}})
		copied := map[string]any{"cluster": hubCluster}
		DeferCleanup(kubectl, "", "delete", "--ignore-not-found", hubServer.evidences,
			evidenceNameOf(hubServer.groupVersion, "e2e-shown", copied))
		DeferCleanup(kubectl, "", "delete", "--ignore-not-found", spokeServer.evidences, nameOf(spokeServer, "e2e-shown"))
		By("writing a record that covers its subject into " + spokeServer.deployment)
		manifest, _ := bigEvidence(spokeServer.groupVersion, "e2e-shown", 0, spokeServer.fields)
		var record map[string]any
		Expect(json.Unmarshal([]byte(manifest), &record)).To(Succeed())
		record["coveragePercent"] = 100
		covered, err := json.Marshal(record)
		Expect(err).NotTo(HaveOccurred())
		createEvidence(string(covered))

		for _, tc := range []struct {
			server  apiServer
			fields  map[string]any
			columns []string
			cells   []string // the cells after the name, but the age
		}{
			{spokeServer, spokeServer.fields, []string{"NAME", "TYPE", "SUBJECT", "SOURCE", "COVERAGE", "AGE"},
				[]string{sbomType, "Image.vexplain.bedag.ch/e2e-shown", e2eSource, "100%"}},
			{hubServer, copied, []string{"NAME", "TYPE", "SUBJECT", "SOURCE", "CLUSTER", "COVERAGE", "AGE"},
				[]string{sbomType, "Image.vexplain.bedag.ch/e2e-shown", e2eSource, hubCluster, "100%"}},
		} {
			By("reading the record in " + tc.server.deployment + " with kubectl get")
			name := evidenceNameOf(tc.server.groupVersion, "e2e-shown", tc.fields)
			// The copy is there once the copier has read the heartbeat, which declares the image as a kind that
			// belongs to no cluster.
			Eventually(func(g Gomega) {
				out, err := kubectl("", "get", tc.server.evidences, name)
				g.Expect(err).NotTo(HaveOccurred(), out)
				lines := strings.Split(strings.TrimSpace(out), "\n")
				g.Expect(lines).To(HaveLen(2), out)
				g.Expect(strings.Fields(lines[0])).To(Equal(tc.columns))
				cells := strings.Fields(lines[1])
				g.Expect(cells).To(HaveLen(len(tc.columns)), out)
				g.Expect(cells[:len(cells)-1]).To(Equal(append([]string{name}, tc.cells...)), out)
				g.Expect(cells[len(cells)-1]).To(MatchRegexp(`^[0-9]+[smhdy]`), "the age")
			}).WithTimeout(collectTimeout).Should(Succeed())
		}
	})

	It("finds the entry of a collector that the hub knows nothing of by a value, and lists its fields", func() {
		const (
			certificates = "com.example.certificates.v1alpha1"
			source       = "e2e-certificates"
			schemaText   = `{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","properties":{` +
				`"certificates":{"type":"array","items":{"type":"object","properties":{"commonName":{"type":"string"},` +
				`"notAfter":{"type":"string"}}}}}}`
		)
		By("playing a collector of certificates, whose type the hub has never heard of, with its schema and one record")
		standIn(source, hubCluster, configv1alpha1.CollectorCapabilities{Produces: []configv1alpha1.ProducedType{
			{Type: certificates, Subjects: []configv1alpha1.GroupKind{groupKind("vexplain.bedag.ch", "Image")},
				Schema: ptr.To(schemaText)}}})
		DeferCleanup(standInGone, source, hubCluster)
		raw, err := json.Marshal(map[string]any{"certificates": []any{
			map[string]any{"commonName": "shop.example", "notAfter": "2027-01-01T00:00:00Z"}}})
		Expect(err).NotTo(HaveOccurred())
		e := &fleetv1alpha1.HubEvidence{Type: certificates, Source: source, Time: metav1.Now(), Subject: image,
			Data: runtime.RawExtension{Raw: raw}}
		e.Identify()
		DeferCleanup(kubectl, "", "delete", "--ignore-not-found", hubServer.evidences, e.Name)
		Expect(k8s.Create(context.Background(), e)).To(Succeed())

		By("searching for one of its values")
		Eventually(func(g Gomega) {
			out, err := kubectl("", "get", "evidencerows", "--field-selector",
				"type="+certificates+",each=certificates,data.certificates.commonName=shop.example", "-o", "yaml")
			g.Expect(err).NotTo(HaveOccurred(), out)
			g.Expect(out).To(ContainSubstring("commonName: shop.example"))
		}).WithTimeout(collectTimeout).Should(Succeed())

		By("reading its fields")
		out, err := kubectl("", "get", "evidencerow", certificates, "-o", "yaml")
		Expect(err).NotTo(HaveOccurred(), out)
		Expect(out).To(ContainSubstring("path: certificates.commonName"))
		Expect(out).To(ContainSubstring("path: certificates.notAfter"))
	})

	It("refuses a record whose fields don't give its name", func() {
		for _, s := range apiServers {
			By("creating one in " + s.deployment)
			manifest, _ := bigEvidence(s.groupVersion, "e2e-misnamed", 0, s.fields)
			var record map[string]any
			Expect(json.Unmarshal([]byte(manifest), &record)).To(Succeed())
			record["metadata"].(map[string]any)["name"] = "e2e-misnamed"
			misnamed, err := json.Marshal(record)
			Expect(err).NotTo(HaveOccurred())
			out, err := kubectl(string(misnamed), "create", "-f", "-")
			Expect(err).To(HaveOccurred(), out)
			Expect(out).To(ContainSubstring("metadata.name: Invalid value"))
			Expect(out).To(ContainSubstring("as the record's type, subject, source and cluster give it"))
		}
	})

	It("refuses a server-side apply of an evidence resource, which writers create or update", func() {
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

// report returns, as a YAML document, a hand-written ResourceReport deployment-shop in the namespace ns,
// about the Deployment shop there.
func report(ns string) string {
	return fmt.Sprintf(`---
apiVersion: cluster.vexplain.bedag.ch/v1alpha1
kind: ResourceReport
metadata:
  name: deployment-shop
  namespace: %[1]s
scope: {apiVersion: apps/v1, kind: Deployment, namespace: %[1]s, name: shop}
summary: {pass: 0, fail: 0, warn: 0, error: 0, skip: 0}
`, ns)
}

// dataOf returns the data of a typed Evidence of either group: its gzipped bytes when it holds them in binaryData, and
// else its data, as a JSON decoder gives it.
func dataOf(obj runtime.Object) any {
	var raw, binary []byte
	switch e := obj.(type) {
	case *clusterv1alpha1.SpokeEvidence:
		raw, binary = e.Data.Raw, e.BinaryData
	case *fleetv1alpha1.HubEvidence:
		raw, binary = e.Data.Raw, e.BinaryData
	default:
		Fail(fmt.Sprintf("%T is no typed Evidence", obj))
	}
	if len(binary) > 0 {
		return binary
	}
	var data any
	Expect(json.Unmarshal(raw, &data)).To(Succeed())
	return data
}

// gzippedEvidence returns an Evidence as bigEvidence does, but with its data gzipped in binaryData, as vexplain stores
// data above 64 KiB, and that gzipped data. The data is random base64 text, which gzips to about three quarters of
// itself, sized so that it takes at most size bytes once gzipped, and within a MiB of it: the largest record of a
// record limit of size, whose envelope takes the rest.
func gzippedEvidence(groupVersion, subject string, size int, fields map[string]any) (string, []byte) {
	random := make([]byte, size)
	_, err := rand.Read(random)
	Expect(err).NotTo(HaveOccurred())
	text := base64.StdEncoding.EncodeToString(random)
	zipped := gzipBlob(text)
	// The gzipped size follows the text's length closely: one cut in proportion takes it below size.
	text = text[:int(float64(len(text))*float64(size-(512<<10))/float64(len(zipped)))]
	zipped = gzipBlob(text)
	Expect(len(zipped)).To(And(BeNumerically("<=", size), BeNumerically(">", size-(1<<20))))
	manifest, _ := bigEvidence(groupVersion, subject, 0, fields)
	var evidence map[string]any
	Expect(json.Unmarshal([]byte(manifest), &evidence)).To(Succeed())
	delete(evidence, "data")
	evidence["binaryData"], evidence["dataContentEncoding"] = zipped, "gzip"
	gzipped, err := json.Marshal(evidence)
	Expect(err).NotTo(HaveOccurred())
	return string(gzipped), zipped
}

// gzipBlob returns the gzip of the JSON object that holds text as its blob.
func gzipBlob(text string) []byte {
	var zipped bytes.Buffer
	zw := gzip.NewWriter(&zipped)
	_, err := zw.Write([]byte(`{"blob":"` + text + `"}`))
	Expect(err).NotTo(HaveOccurred())
	Expect(zw.Close()).To(Succeed())
	return zipped.Bytes()
}
