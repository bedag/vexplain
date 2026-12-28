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

package apitest

import (
	"context"
	"encoding/json"
	"fmt"
	"runtime"
	"runtime/metrics"
	"strconv"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
)

// Fleet is a hub's results at scale, of one vulnerability playbook over images: each workload of a cluster runs one of
// Images images, and each image has FindingsPerImage findings, so a workload has that many results. Its results are
// made as they are read, never held.
type Fleet struct {
	Playbook         string
	Clusters         []FleetCluster
	Images           int
	FindingsPerImage int
}

// FleetCluster is a cluster of a Fleet and how many workloads it has.
type FleetCluster struct {
	Name      string
	Workloads int
}

// Results counts the fleet's results.
func (f Fleet) Results() int {
	n := 0
	for _, c := range f.Clusters {
		n += c.Workloads * f.FindingsPerImage
	}
	return n
}

// image names the image of index i.
func (f Fleet) image(i int) string {
	return fmt.Sprintf("registry.example/team-%02d/app-%03d@sha256:%064x", i%20, i, i)
}

// Result returns result i of cluster c: the finding i modulo FindingsPerImage of workload i divided by it.
func (f Fleet) Result(c, i int) fleetv1alpha1.Result {
	cluster := f.Clusters[c].Name
	workload, finding := i/f.FindingsPerImage, i%f.FindingsPerImage
	image := workload % f.Images
	subject := fleetv1alpha1.ObjectRef{Group: ptr.To("vexplain.bedag.ch"), Kind: "Image", Name: f.image(image)}
	resource := fleetv1alpha1.ObjectRef{Cluster: ptr.To(cluster), Group: ptr.To("apps"), Kind: "Deployment",
		Namespace: ptr.To(fmt.Sprintf("team-%02d", workload%40)), Name: fmt.Sprintf("workload-%04d", workload)}
	pkg := fmt.Sprintf("libpkg%03d", finding%180)
	key := map[string]string{
		"vulnerabilityID": fmt.Sprintf("CVE-20%02d-%05d", 18+finding%8, (image*7919+finding*104729)%100000),
		"packageID":       fmt.Sprintf("pkg:deb/ubuntu/%s@2.%d.%d-0ubuntu%d?arch=amd64&distro=ubuntu-22.04", pkg, finding%9, image%13, finding%5),
	}
	props := map[string]string{
		"severity": []string{"Critical", "High", "Medium", "Low", "Negligible"}[finding%5], "epss-permille": strconv.Itoa(finding % 1000),
		"fix-state": "fixed", "known-exploited": "false",
	}
	r := fleetv1alpha1.Result{
		Playbook: f.Playbook, Subject: subject, Finding: key, Resource: resource, Properties: props,
		Time: metav1.NewTime(time.Date(2026, 12, 12, 18, 0, i%3600, 0, time.UTC)),
	}
	switch p := finding % 100; {
	case p < 58:
		r.Outcome, r.Rule = fleetv1alpha1.OutcomeFail, ptr.To("fix-available")
		action := fmt.Sprintf("update %s to 2.%d.%d-0ubuntu%d.1", pkg, finding%9, image%13, finding%5)
		r.Message = ptr.To("a fix exists: " + action)
		props["vex.status"], props["vex.action"] = "affected", action
	case p < 73:
		r.Outcome, r.Rule = fleetv1alpha1.OutcomeSkip, ptr.To("low-severity-no-fix")
		r.Message = ptr.To("Negligible, no fix (not-fixed): accepted by policy")
		props["fix-state"], props["policy"] = "not-fixed", "low-severity-no-fix"
	case p < 99:
		r.Outcome, r.Message = fleetv1alpha1.OutcomeWarn, ptr.To("no rule settled the finding")
		props["fix-state"] = "not-fixed"
	default:
		r.Outcome, r.Rule, r.Message = fleetv1alpha1.OutcomePass, ptr.To("not-affected"), ptr.To("the package is not installed")
	}
	r.Name = fleetv1alpha1.ResultName(f.Playbook, subject, key, resource)
	r.Labels = r.DerivedLabels()
	r.UID = types.UID(fmt.Sprintf("%08x-0000-4000-8000-%012x", c, i))
	r.ResourceVersion = strconv.Itoa(1_000_000 + c*1_000_000 + i)
	r.CreationTimestamp = r.Time
	r.OwnerReferences = []metav1.OwnerReference{{APIVersion: "config.vexplain.bedag.ch/v1alpha1", Kind: "Playbook",
		Name: f.Playbook, UID: "6f1f2a8e-0000-4000-8000-000000000001", BlockOwnerDeletion: ptr.To(true), Controller: ptr.To(true)}}
	return r
}

// FleetReader serves a Fleet's results as the hub API server does: by their playbook or cluster label, in pages of the
// limit asked for, each page decoded afresh from JSON as a client decodes it. It serves no other list.
type FleetReader struct {
	client.WithWatch
	Fleet Fleet
	// Live takes a sample before each page; nil: none does.
	Live *Live
}

// List lists a page of the fleet's results.
func (r *FleetReader) List(_ context.Context, list client.ObjectList, opts ...client.ListOption) error {
	results, ok := list.(*fleetv1alpha1.ResultList)
	if !ok {
		return fmt.Errorf("FleetReader lists only Results, not %T", list)
	}
	if r.Live != nil {
		r.Live.Sample()
	}
	o := (&client.ListOptions{}).ApplyOptions(opts)
	clusters := []int{}
	for c, cluster := range r.Fleet.Clusters {
		if o.LabelSelector == nil || o.LabelSelector.Matches(labels.Set{
			fleetv1alpha1.LabelCluster: cluster.Name, fleetv1alpha1.LabelPlaybook: r.Fleet.Playbook}) {
			clusters = append(clusters, c)
		}
	}
	// The continue token is the index of the next result over the clusters that the selector matches, in their order.
	from, _ := strconv.Atoi(o.Continue)
	limit := int(o.Limit)
	if limit <= 0 {
		limit = r.Fleet.Results()
	}
	page := fleetv1alpha1.ResultList{ListMeta: metav1.ListMeta{ResourceVersion: "1"}}
	at := 0
	for _, c := range clusters {
		n := r.Fleet.Clusters[c].Workloads * r.Fleet.FindingsPerImage
		for i := max(0, from-at); i < n && len(page.Items) < limit; i++ {
			page.Items = append(page.Items, r.Fleet.Result(c, i))
		}
		at += n
	}
	if next := from + len(page.Items); next < at {
		page.Continue = strconv.Itoa(next)
	}
	b, err := json.Marshal(page)
	if err != nil {
		return err
	}
	*results = fleetv1alpha1.ResultList{}
	return json.Unmarshal(b, results)
}

// Live measures the live heap that a test's work holds above what was live before it.
type Live struct{ base, peak uint64 }

// NewLive returns a Live that counts from now on.
func NewLive() *Live { return &Live{base: collected()} }

// Sample collects the garbage and notes what is live. The work that is measured stands still meanwhile, so that no
// garbage that it makes during a collection, more of it the busier the machine is, counts as held.
func (l *Live) Sample() {
	if live := collected(); live > l.base {
		l.peak = max(l.peak, live-l.base)
	}
}

// Peak returns the most that a sample found.
func (l *Live) Peak() uint64 { return l.peak }

// collected returns the live heap after a collection.
func collected() uint64 {
	runtime.GC()
	s := []metrics.Sample{{Name: "/gc/heap/live:bytes"}}
	metrics.Read(s)
	return s[0].Value.Uint64()
}
