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

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/watch"
	"sigs.k8s.io/controller-runtime/pkg/client"

	clusterv1alpha1 "github.com/bedag/vexplain/api/cluster/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/test/utils"
)

const (
	// e2eSource is the source of the fixtures' records, and of the rows of the reports that a spec writes by hand.
	e2eSource = "e2e"
	// sbomType is the type of the Evidence that bigEvidence makes.
	sbomType = "example.sbom.v1alpha1"
)

// waitForTheAPIServices waits until kube-apiserver finds the aggregated API server available under each of its
// apiServices, and then until its discovery names resource, which it learns a moment later, and the server answers.
func waitForTheAPIServices(apiServices []string, resource string) {
	for _, apiService := range apiServices {
		out, err := kubectl("", "wait", "--for=condition=Available", apiService, "--timeout=180s")
		Expect(err).NotTo(HaveOccurred(), out)
	}
	Eventually(func() error {
		_, err := kubectl("", "get", resource)
		return err
	}).Should(Succeed())
}

// evidenceIdentity returns the name and the labels of the Evidence that bigEvidence makes for groupVersion, about the
// image called subject, with fields: those that vexplain's API servers require of it, since they check that the fields
// give them.
func evidenceIdentity(groupVersion, subject string, fields map[string]any) (string, map[string]string) {
	about := image
	about.Name = subject
	if groupVersion == fleetv1alpha1.SchemeGroupVersion.String() {
		e := fleetv1alpha1.HubEvidence{Type: sbomType, Source: e2eSource, Subject: about}
		if cluster, ok := fields["cluster"].(string); ok {
			e.Cluster = &cluster
		}
		e.Identify()
		return e.Name, e.Labels
	}
	e := clusterv1alpha1.SpokeEvidence{
		Type:    sbomType,
		Source:  e2eSource,
		Subject: clusterv1alpha1.ObjectRef{Group: about.Group, Kind: about.Kind, Name: about.Name},
	}
	e.Identify()
	return e.Name, e.Labels
}

// evidenceNameOf returns the name of the Evidence that bigEvidence makes for the same arguments.
func evidenceNameOf(groupVersion, subject string, fields map[string]any) string {
	name, _ := evidenceIdentity(groupVersion, subject, fields)
	return name
}

// evidenceKind returns the kind of the Evidence of groupVersion: the hub's own, or the spoke's.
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
	evidence := map[string]any{
		"apiVersion": groupVersion,
		"kind":       evidenceKind(groupVersion),
		"metadata":   map[string]any{"name": name, "labels": labels},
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
