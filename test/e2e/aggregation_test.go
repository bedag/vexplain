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
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os/exec"
	"reflect"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/runtime/serializer/streaming"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/util/cert"
	"sigs.k8s.io/controller-runtime/pkg/client"

	clusterv1alpha1 "github.com/bedag/vexplain/api/cluster/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/test/utils"
)

const (
	aggregationImage        = "example.com/vexplain-aggregation-apiserver:e2e"
	aggregationNamespace    = "vexplain-aggregation-test"
	aggregationGroupVersion = "aggregation.vexplain.bedag.ch/v1alpha1"
	aggregationAPIService   = "apiservice/v1alpha1.aggregation.vexplain.bedag.ch"
	aggregationEvidences    = "bigevidences.aggregation.vexplain.bedag.ch"
	aggregationDeployment   = "deployment/aggregation-apiserver"
	aggregationInstall      = "test/aggregation/install.yaml"
	// maxRequestBytes is the request limit of vexplain's API servers: the SBOM of a large image passes tens of MiB as
	// JSON.
	maxRequestBytes = 64 << 20
	// e2eSource is the source of the fixtures' records, and of the rows of the reports that a spec writes by hand.
	e2eSource = "e2e"
	// clusterA is the cluster that the hub's fixtures come from.
	clusterA = "cluster-a"
	// sbomType is the type of the Evidence that bigEvidence makes.
	sbomType = "example.sbom.v1alpha1"
)

// The aggregation layer proves, with a server of the suite's own, that kube-apiserver proxies objects far larger than
// etcd allows to a server on k8s.io/apiserver: that server's request limit is the only one. It also pins what
// client-go can't do with them: decode a watch event above 16 MiB. So a client of bulky evidence watches metadata
// only, and reads a body with a get. Its specs run in the order written: the second raises the server's limit to
// 64 MiB, which the two after it need.
var _ = Describe("The aggregation layer", Ordered, func() {
	BeforeAll(func() {
		By("building and loading the image of the suite's aggregated API server")
		_, err := utils.Run(exec.Command("docker", "build", "--target", "aggregation-apiserver",
			"-t", aggregationImage, "."))
		Expect(err).NotTo(HaveOccurred())
		Expect(utils.LoadImageToKindClusterWithName(aggregationImage)).To(Succeed())

		By("installing it, with a serving certificate that its APIService trusts")
		// Cleanups run last in, first out: the APIService goes first, so that discovery never names a server that is
		// gone. The cleanup doesn't wait for the namespace to go: that hangs while any API server fails to delete what a
		// namespace holds, which the API servers' spec of a namespace's deletion pins within a bound.
		DeferCleanup(kubectl, "", "delete", "--ignore-not-found", "--wait=false", "-f", aggregationInstall)
		DeferCleanup(kubectl, "", "delete", "--ignore-not-found", aggregationAPIService)
		out, err := kubectl("", "apply", "-f", aggregationInstall)
		Expect(err).NotTo(HaveOccurred(), out)
		certPEM, keyPEM, err := cert.GenerateSelfSignedCertKey(
			"aggregation-apiserver."+aggregationNamespace+".svc", nil, nil)
		Expect(err).NotTo(HaveOccurred())
		Expect(k8s.Create(context.Background(), &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "aggregation-apiserver-tls", Namespace: aggregationNamespace},
			Type:       corev1.SecretTypeTLS,
			Data:       map[string][]byte{corev1.TLSCertKey: certPEM, corev1.TLSPrivateKeyKey: keyPEM},
		})).To(Succeed())
		// JSON gives a []byte as base64, which is what caBundle holds.
		bundle, err := json.Marshal(map[string]any{"spec": map[string]any{"caBundle": certPEM}})
		Expect(err).NotTo(HaveOccurred())
		out, err = kubectl("", "patch", aggregationAPIService, "--type=merge", "-p", string(bundle))
		Expect(err).NotTo(HaveOccurred(), out)
		waitForTheAPIService(aggregationAPIService, aggregationEvidences)
	})

	AfterEach(func() {
		if CurrentSpecReport().Failed() {
			logs, _ := kubectl("", "logs", "-n", aggregationNamespace, aggregationDeployment, "--tail=200")
			AddReportEntry("aggregation-apiserver logs", logs)
		}
	})

	It("refuses a 5 MiB object at the API server's default request limit of 3 MiB", func() {
		manifest, _ := bigEvidence(aggregationGroupVersion, "big-5mib", 5<<20, nil)
		out, err := kubectl(manifest, "create", "-f", "-")
		Expect(err).To(HaveOccurred())
		Expect(out).To(ContainSubstring("Request entity too large: limit is 3145728"))
	})

	It("passes a 5 MiB object to an API server whose limit is 64 MiB: create, get and watch", func() {
		By("raising the server's limit to 64 MiB")
		out, err := kubectl("", "patch", aggregationDeployment, "-n", aggregationNamespace, "--type=json", "-p",
			fmt.Sprintf(`[{"op":"add","path":"/spec/template/spec/containers/0/args/-",`+
				`"value":"--max-request-bytes=%d"}]`, maxRequestBytes))
		Expect(err).NotTo(HaveOccurred(), out)
		out, err = kubectl("", "rollout", "status", aggregationDeployment, "-n", aggregationNamespace,
			"--timeout=180s")
		Expect(err).NotTo(HaveOccurred(), out)
		waitForTheAPIService(aggregationAPIService, aggregationEvidences)

		events := watchEvidence(aggregationGroupVersion, "big-5mib", &unstructured.UnstructuredList{})
		manifest, data := bigEvidence(aggregationGroupVersion, "big-5mib", 5<<20, nil)
		createEvidence(manifest)
		Expect(reflect.DeepEqual(getData(aggregationEvidences, "big-5mib"), data)).To(BeTrue(),
			"kubectl get gives other data than the %d bytes of JSON that were sent", len(manifest))

		var event watch.Event
		Eventually(events).Should(Receive(&event))
		Expect(event.Type).To(Equal(watch.Added), "%v", errorOf(event))
		evidence, ok := event.Object.(*unstructured.Unstructured)
		Expect(ok).To(BeTrue(), "an unstructured watch gives Unstructured, not %T", event.Object)
		Expect(evidence.GetName()).To(Equal("big-5mib"))
		Expect(reflect.DeepEqual(evidence.Object["data"], data)).To(BeTrue(),
			"the watch gives other data than the %d bytes of JSON that were sent", len(manifest))
	})

	It("passes a 48 MiB object, which kubectl creates and gets, and which a metadata-only watch reports", func() {
		// The request that client-go's metadata informer makes: it asks for PartialObjectMetadata, which the server
		// gives by content negotiation, so each event carries the object's metadata alone.
		events := watchEvidence(aggregationGroupVersion, "big-48mib", &metav1.PartialObjectMetadataList{})
		manifest, data := bigEvidence(aggregationGroupVersion, "big-48mib", 48<<20, nil)
		createEvidence(manifest)
		Expect(reflect.DeepEqual(getData(aggregationEvidences, "big-48mib"), data)).To(BeTrue(),
			"kubectl get gives other data than the %d bytes of JSON that were sent", len(manifest))

		var event watch.Event
		Eventually(events).Should(Receive(&event))
		Expect(event.Type).To(Equal(watch.Added), "%v", errorOf(event))
		evidence, ok := event.Object.(*metav1.PartialObjectMetadata)
		Expect(ok).To(BeTrue(), "a metadata-only watch gives PartialObjectMetadata, not %T", event.Object)
		Expect(evidence.Name).To(Equal("big-48mib"))
	})

	It("passes a 20 MiB object that a full-object watch can't decode in client-go", func() {
		events := watchEvidence(aggregationGroupVersion, "big-20mib", &unstructured.UnstructuredList{})
		manifest, _ := bigEvidence(aggregationGroupVersion, "big-20mib", 20<<20, nil)
		createEvidence(manifest)

		var event watch.Event
		Eventually(events).Should(Receive(&event))
		Expect(event.Type).To(Equal(watch.Error))
		// client-go's error: it decodes a watch event of at most 16 MiB, and ends the watch.
		Expect(errorOf(event)).To(MatchError(ContainSubstring(streaming.ErrObjectTooLarge.Error())))
	})
})

// waitForTheAPIService waits until kube-apiserver finds the aggregated API server of apiService available, and then
// until its discovery names resource, which it learns a moment later, and the server answers.
func waitForTheAPIService(apiService, resource string) {
	out, err := kubectl("", "wait", "--for=condition=Available", apiService, "--timeout=180s")
	Expect(err).NotTo(HaveOccurred(), out)
	Eventually(func() error {
		_, err := kubectl("", "get", resource)
		return err
	}).Should(Succeed())
}

// evidenceIdentity returns the name and the labels of the Evidence that bigEvidence makes for groupVersion, about the
// image called subject, with fields: those that vexplain's API servers require of it, since they check that the fields
// give them. The aggregation test server checks none, so its Evidence is named subject, and has no labels.
func evidenceIdentity(groupVersion, subject string, fields map[string]any) (string, map[string]string) {
	about := image
	about.Name = subject
	switch groupVersion {
	case clusterv1alpha1.SchemeGroupVersion.String():
		e := clusterv1alpha1.SpokeEvidence{
			Type:    sbomType,
			Source:  e2eSource,
			Subject: clusterv1alpha1.ObjectRef{Group: about.Group, Kind: about.Kind, Name: about.Name},
		}
		e.Identify()
		return e.Name, e.Labels
	case fleetv1alpha1.SchemeGroupVersion.String():
		cluster, _ := fields["cluster"].(string)
		e := fleetv1alpha1.HubEvidence{Cluster: &cluster, Type: sbomType, Source: e2eSource, Subject: about}
		e.Identify()
		return e.Name, e.Labels
	}
	return subject, nil
}

// evidenceNameOf returns the name of the Evidence that bigEvidence makes for the same arguments.
func evidenceNameOf(groupVersion, subject string, fields map[string]any) string {
	name, _ := evidenceIdentity(groupVersion, subject, fields)
	return name
}

// evidenceKind returns the kind of the Evidence of groupVersion: the hub's own, or the spoke's, which the aggregation
// test server serves too.
func evidenceKind(groupVersion string) string {
	if groupVersion == fleetv1alpha1.SchemeGroupVersion.String() {
		return "HubEvidence"
	}
	return "SpokeEvidence"
}

// bigEvidence returns an Evidence of groupVersion about the image called subject, with fields besides those of every
// group's Evidence, as JSON, whose data passes size bytes as JSON, and that data as a JSON decoder gives it. The data
// has the shape of an SBOM: a list of packages. Its name is evidenceNameOf the same arguments.
func bigEvidence(groupVersion, subject string, size int, fields map[string]any) (string, any) {
	var data bytes.Buffer
	data.WriteString(`{"packages":[`)
	for i := 0; data.Len() <= size; i++ {
		if i > 0 {
			data.WriteByte(',')
		}
		_, _ = fmt.Fprintf(&data, `{"name":"pkg-%06d","version":"1.0.%d"}`, i, i)
	}
	data.WriteString(`]}`)
	var decoded any
	Expect(json.Unmarshal(data.Bytes(), &decoded)).To(Succeed())
	name, labels := evidenceIdentity(groupVersion, subject, fields)
	about := image
	about.Name = subject
	metadata := map[string]any{"name": name}
	if labels != nil {
		metadata["labels"] = labels
	}
	evidence := map[string]any{
		"apiVersion": groupVersion,
		"kind":       evidenceKind(groupVersion),
		"metadata":   metadata,
		"type":       sbomType,
		"source":     e2eSource,
		"time":       "2026-11-28T00:00:00Z",
		"subject":    about,
		"data":       json.RawMessage(data.Bytes()),
	}
	maps.Copy(evidence, fields)
	manifest, err := json.Marshal(evidence)
	Expect(err).NotTo(HaveOccurred())
	return string(manifest), decoded
}

// watchEvidence starts a watch of the Evidence of groupVersion named name through k8s, in the form of list, and stops
// it after the spec. Started before the create, it gives the create's event first.
func watchEvidence(groupVersion, name string, list client.ObjectList) <-chan watch.Event {
	list.GetObjectKind().SetGroupVersionKind(schema.FromAPIVersionAndKind(groupVersion, evidenceKind(groupVersion)+"List"))
	w, err := k8s.Watch(context.Background(), list, client.MatchingFields{"metadata.name": name})
	Expect(err).NotTo(HaveOccurred())
	DeferCleanup(w.Stop)
	return w.ResultChan()
}

// createEvidence creates the Evidence of manifest with kubectl, through the aggregation layer.
func createEvidence(manifest string) {
	By(fmt.Sprintf("creating an Evidence of %d bytes as JSON", len(manifest)))
	out, err := kubectl(manifest, "create", "-f", "-")
	Expect(err).NotTo(HaveOccurred(), out)
}

// getData gets the Evidence named name, of resource, with kubectl, through the aggregation layer, and returns its data.
func getData(resource, name string) any {
	out, err := utils.RunStdout(exec.Command("kubectl", "get", resource, name, "-o", "json"))
	Expect(err).NotTo(HaveOccurred())
	var evidence struct {
		Data any `json:"data"`
	}
	Expect(json.Unmarshal([]byte(out), &evidence)).To(Succeed())
	return evidence.Data
}

// errorOf returns the error that an Error event carries, and nil for any other event: its object can be megabytes,
// which a failure message must not print.
func errorOf(event watch.Event) error {
	if event.Type != watch.Error {
		return nil
	}
	return apierrors.FromObject(event.Object)
}
