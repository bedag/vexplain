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

package reports

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	clusterv1alpha1 "github.com/bedag/vexplain/api/cluster/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
)

// aa11Row names the row of the own result of cves about the image, as names does.
const aa11Row = "cves Image.vexplain.bedag.ch/sha256:aa11"

// shopTeamB is a StatefulSet of cluster-a in team-b, whose report comes after shop's in key order.
var shopTeamB = fleetv1alpha1.ObjectRef{
	Cluster: ptr.To(clusterA), Group: ptr.To(appsV1.Group), Kind: "StatefulSet", Namespace: ptr.To("team-b"), Name: shop.Name,
}

// reports is the resource of Reports, which the spoke names in its refusals.
var reports = schema.GroupResource{Group: clusterv1alpha1.SchemeGroupVersion.Group, Resource: "resourcereports"}

// widget is a Widget of example.com in team-a of cluster-a: a kind that mapper doesn't know.
func widget(name string) fleetv1alpha1.ObjectRef {
	return fleetv1alpha1.ObjectRef{
		Cluster: ptr.To(clusterA), Group: ptr.To(exampleV1.Group), Kind: "Widget", Namespace: ptr.To("team-a"), Name: name,
	}
}

func TestResultsBecomeReportsInTheirCluster(t *testing.T) {
	hub, spoke := servers(t)
	put(t, hub, fixtures()...)
	require.NoError(t, newBuilder(t, hub, spoke).compare(t.Context()))

	require.Equal(t, []client.ObjectKey{adminKey, shopKey, viewerKey}, keysOn(t, spoke))
	for key, scope := range map[client.ObjectKey]clusterv1alpha1.ReportScope{
		shopKey:   shopScope,
		viewerKey: {APIVersion: rbacV1.String(), Kind: viewer.Kind, Namespace: viewer.Namespace, Name: viewer.Name},
		adminKey:  {APIVersion: rbacV1.String(), Kind: admin.Kind, Name: admin.Name},
	} {
		metadata, c := reportAt(t, spoke, key)
		require.Equal(t, ManagedBy, metadata.Labels[ManagedByLabel], key)
		require.Equal(t, scope, c.Scope, key)
	}
	// shopB's report has the same name, in another cluster: its fail stays out of shop's.
	_, c := reportAt(t, spoke, shopKey)
	require.Equal(t, summary(1, 1, 0, 0, 0), c.Summary)
	require.Equal(t, []string{aa11Row, aa11Row + " " + cve1}, names(c.Results), "the own result's row first")
}

func TestAnUnchangedReportIsNotWrittenAgain(t *testing.T) {
	hub, spoke := servers(t)
	put(t, hub, fixtures()...)
	var writes int
	b := newBuilder(t, hub, counting(spoke, &writes))
	require.NoError(t, b.compare(t.Context()))
	require.Equal(t, 3, writes)
	held := versionsOn(t, spoke)

	writes = 0
	require.NoError(t, b.compare(t.Context()))
	require.Equal(t, held, versionsOn(t, spoke))
	require.Zero(t, writes)
}

func TestAReportIsRebuiltWholeFromEveryPlaybookAndSubject(t *testing.T) {
	hub, spoke := servers(t)
	put(t, hub, fixtures()...)
	b := newBuilder(t, hub, spoke)
	require.NoError(t, b.compare(t.Context()))

	put(t, hub, result(cves, otherImage, "", pass))
	change(t, hub, ruled(result(cves, image, cve1, pass), "mitigated-by-config"))
	require.NoError(t, b.compare(t.Context()))
	_, c := reportAt(t, spoke, shopKey)
	require.Equal(t, []string{aa11Row, aa11Row + " " + cve1, "cves Image.vexplain.bedag.ch/sha256:bb22"}, names(c.Results))
	require.Equal(t, summary(3, 0, 0, 0, 0), c.Summary)
}

// A paged list is no snapshot on these servers: a comparison that finds no result for a report may have read past a
// run's writes, so only a second look in a row deletes it.
func TestAReportIsDeletedOnlyOnTheSecondLook(t *testing.T) {
	hub, spoke := servers(t)
	put(t, hub, fixtures()...)
	b := newBuilder(t, hub, spoke)
	b.opts.Quiet = 10 * time.Millisecond
	require.NoError(t, b.compare(t.Context()))

	remove(t, hub, viewerPassed)
	require.NoError(t, b.compare(t.Context()))
	require.Contains(t, versionsOn(t, spoke), viewerKey, "after one look")
	require.False(t, b.drifted(t.Context()), "a remembered orphan is a report that the cluster keeps")
	require.Equal(t, clusterA, queued(t, b), "the second look comes once the results have been quiet")
	require.NoError(t, b.compare(t.Context()))
	require.NotContains(t, versionsOn(t, spoke), viewerKey, "after the second")

	remove(t, hub, adminWarned)
	require.NoError(t, b.compare(t.Context()))
	put(t, hub, adminWarned)
	require.NoError(t, b.compare(t.Context()))
	require.NoError(t, b.compare(t.Context()))
	require.Contains(t, versionsOn(t, spoke), adminKey, "the result came back between the looks")
}

// A failed comparison is no look: it marks no orphan, and of those marked it keeps only the ones that it finds without
// results again. A report whose results came back in it takes two more looks once they go again.
func TestAFailedComparisonKeepsOnlyTheOrphansItFindsAgain(t *testing.T) {
	hub, spoke := servers(t)
	put(t, hub, fixtures()...)
	b := newBuilder(t, hub, spoke)
	require.NoError(t, b.compare(t.Context()))
	remove(t, hub, viewerPassed)
	require.NoError(t, b.compare(t.Context())) // the first look at viewer's report

	// viewer's result comes back and admin's goes, in a comparison in which shop's update fails.
	put(t, hub, viewerPassed)
	remove(t, hub, adminWarned)
	change(t, hub, ruled(result(cves, image, cve1, pass), "mitigated-by-config"))
	failure := errors.New("the spoke API server is gone")
	b.opts.Client = failing(spoke, shopKey, failure)
	require.ErrorIs(t, b.compare(t.Context()), failure)

	b.opts.Client = spoke
	remove(t, hub, viewerPassed)
	require.NoError(t, b.compare(t.Context()))
	require.Contains(t, versionsOn(t, spoke), viewerKey, "found with its result after its first look")
	require.Contains(t, versionsOn(t, spoke), adminKey, "first found without its result in the failed comparison")
	require.Equal(t, map[client.ObjectKey]bool{viewerKey: true, adminKey: true}, b.orphans, "both marked now")
	require.NoError(t, b.compare(t.Context()))
	require.NotContains(t, versionsOn(t, spoke), viewerKey, "the second look")
	require.NotContains(t, versionsOn(t, spoke), adminKey)
}

func TestNothingIsWrittenWhenTheResultsCantBeRead(t *testing.T) {
	hub, spoke := servers(t)
	put(t, hub, fixtures()...)
	b := newBuilder(t, hub, spoke)
	require.NoError(t, b.compare(t.Context()))
	remove(t, hub, viewerPassed)
	require.NoError(t, b.compare(t.Context())) // the first look at viewer's report
	held := versionsOn(t, spoke)

	failure := errors.New("the hub API server is gone")
	b.opts.Results = interceptor.NewClient(hub, interceptor.Funcs{
		List: func(context.Context, client.WithWatch, client.ObjectList, ...client.ListOption) error { return failure },
	})
	require.ErrorIs(t, b.compare(t.Context()), failure)
	require.Equal(t, held, versionsOn(t, spoke), "a list that failed said nothing")
	require.True(t, b.drifted(t.Context()), "a failed comparison leaves the cluster to compare again")

	b.opts.Results = hub
	require.NoError(t, b.compare(t.Context()))
	require.NotContains(t, versionsOn(t, spoke), viewerKey, "the next comparison that reads is the second look")
}

// A comparison lists its cluster's results by their cluster label, in pages of 500, and reads no other cluster's.
func TestAComparisonReadsEveryPageOfItsClustersResults(t *testing.T) {
	hub, spoke := servers(t)
	statefulSet := *shopTeamB.DeepCopy()
	statefulSet.Namespace = shop.Namespace
	// The results of cves on shop and on the StatefulSet fill the first page of 500; viewer's one result, of role-review,
	// sorts after them, alone on the second. shopB's, of cves in cluster-b, sorts among them.
	results := make([]fleetv1alpha1.Result, 0, 502)
	for i := range 250 {
		r := result(cves, image, vulnerability(i), pass)
		results = append(results, r, on(statefulSet, r))
	}
	put(t, hub, append(results, viewerPassed, shopBFailed)...)
	var lists []string       // the selector and the limit of each list of results
	read := map[string]int{} // the results that the lists read, by their resource's cluster
	recorded := interceptor.NewClient(hub, interceptor.Funcs{
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			o := (&client.ListOptions{}).ApplyOptions(opts)
			lists = append(lists, fmt.Sprintf("%v, %d", o.LabelSelector, o.Limit))
			err := c.List(ctx, list, opts...)
			for _, r := range list.(*fleetv1alpha1.ResultList).Items {
				read[ptr.Deref(r.Resource.Cluster, "")]++
			}
			return err
		},
	})

	b := newBuilder(t, recorded, spoke)
	require.NoError(t, b.compare(t.Context()))
	require.NoError(t, b.compare(t.Context()))
	require.Equal(t, []client.ObjectKey{shopKey, viewerKey, keyOf(refOf(statefulSet))}, keysOn(t, spoke))
	page := fleetv1alpha1.LabelCluster + "=" + clusterA + ", 500"
	require.Equal(t, []string{page, page, page, page}, lists, "two pages in each comparison")
	require.Equal(t, map[string]int{clusterA: 2 * 501}, read, "no result of cluster-b")
}

// The cluster label filters in the hub's store: a result of another cluster that the store lets through all the same
// stays out of the cluster's reports, as shopB's fail stays out of shop's report, whose name it shares.
func TestAResultOfAnotherClusterStaysOutWhenTheStoreLetsItThrough(t *testing.T) {
	hub, spoke := servers(t)
	put(t, hub, fixtures()...)
	unfiltered := interceptor.NewClient(hub, interceptor.Funcs{
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			o := (&client.ListOptions{}).ApplyOptions(opts)
			o.LabelSelector = nil
			return c.List(ctx, list, o)
		},
	})

	require.NoError(t, newBuilder(t, unfiltered, spoke).compare(t.Context()))

	require.Equal(t, []client.ObjectKey{adminKey, shopKey, viewerKey}, keysOn(t, spoke))
	_, c := reportAt(t, spoke, shopKey)
	require.Equal(t, summary(1, 1, 0, 0, 0), c.Summary)
}

// The builder reads a cluster's reports in pages: whole in pages of 50, and by their metadata in pages of 500. An
// orphan past the first page goes on the second look, and a drift check finds every page as the comparison left it.
func TestAComparisonReadsEveryPageOfReports(t *testing.T) {
	hub, spoke := servers(t)
	// The reports of 501 Deployments fill the first page of either list, and those of 51 ClusterRoles the first page of
	// whole ClusterReports; shop-500's and admin-050's sort last.
	results := make([]fleetv1alpha1.Result, 0, metadataPage+reportPage+2)
	for i := range metadataPage + 1 {
		deployment := *shop.DeepCopy()
		deployment.Name = fmt.Sprintf("shop-%03d", i)
		results = append(results, on(deployment, shopPassed))
	}
	for i := range reportPage + 1 {
		clusterRole := *admin.DeepCopy()
		clusterRole.Name = fmt.Sprintf("admin-%03d", i)
		results = append(results, on(clusterRole, adminWarned))
	}
	put(t, hub, results...)
	b := newBuilder(t, hub, spoke)
	require.NoError(t, b.compare(t.Context()))
	require.Len(t, versionsOn(t, spoke), len(results))
	require.False(t, b.drifted(t.Context()), "right after a comparison")

	lastShop, lastAdmin := results[metadataPage], results[len(results)-1]
	remove(t, hub, lastShop)
	remove(t, hub, lastAdmin)
	orphans := []client.ObjectKey{keyOf(refOf(lastShop.Resource)), keyOf(refOf(lastAdmin.Resource))}
	require.NoError(t, b.compare(t.Context()))
	held := versionsOn(t, spoke)
	for _, key := range orphans {
		require.Contains(t, held, key, "after one look")
	}
	require.False(t, b.drifted(t.Context()), "right after a comparison that found orphans")
	require.NoError(t, b.compare(t.Context()))
	held = versionsOn(t, spoke)
	require.Len(t, held, len(results)-len(orphans))
	for _, key := range orphans {
		require.NotContains(t, held, key, "after the second look")
	}
}

func TestNothingIsWrittenWhenDiscoveryFails(t *testing.T) {
	hub, spoke := servers(t)
	put(t, hub, fixtures()...)
	b := newBuilder(t, hub, spoke)
	require.NoError(t, b.compare(t.Context()))
	remove(t, hub, viewerPassed)
	require.NoError(t, b.compare(t.Context())) // the first look at viewer's report
	// admin's report, of a kind that discovery places, comes before shop's in key order.
	change(t, hub, on(admin, result(roleReview, admin, "", fail)))
	change(t, hub, ruled(result(cves, image, cve1, pass), "mitigated-by-config"))
	held := versionsOn(t, spoke)

	for name, err := range map[string]error{
		"an error of its own": errors.New("the discovery of apps failed"),
		"a failed discovery that unwraps to a NoMatch": &apiutil.ErrResourceDiscoveryFailed{
			appsV1: &meta.NoResourceMatchError{PartialResource: appsV1.WithResource("")},
		},
	} {
		discovery := &asking{RESTMapper: mapper(), failing: map[string]error{appsV1.Group: err}}
		b.opts.Client = mapped{Client: spoke, mapper: discovery}
		require.ErrorIs(t, b.compare(t.Context()), err, name)
		require.Equal(t, held, versionsOn(t, spoke), name)
	}

	b.opts.Client = spoke
	require.NoError(t, b.compare(t.Context()))
	written := versionsOn(t, spoke)
	require.NotEqual(t, held[adminKey], written[adminKey], "what the failed comparisons held back")
	require.NotEqual(t, held[shopKey], written[shopKey])
	require.NotContains(t, written, viewerKey)
}

// The dynamic RESTMapper asks the server again on every miss, and keeps no miss.
func TestDiscoveryIsAskedOncePerKind(t *testing.T) {
	hub, spoke := servers(t)
	shopInTeamB := *shop.DeepCopy()
	shopInTeamB.Namespace = shopTeamB.Namespace
	put(t, hub, on(widget("w1"), shopPassed), on(widget("w2"), shopPassed), shopPassed, on(shopInTeamB, shopPassed))

	discovery := &asking{RESTMapper: mapper()}
	b := newBuilder(t, hub, mapped{Client: spoke, mapper: discovery})
	require.NoError(t, b.compare(t.Context()))
	require.Equal(t, map[schema.GroupKind]int{refOf(widget("w1")).GroupKind(): 1, refOf(shop).GroupKind(): 1},
		discovery.asked)
}

// A comparison's plan takes each resource's rows out of their grouping as it builds the resource's report, so that the
// comparison doesn't hold the rows and the reports built of them together.
func TestThePlanLetsGoOfEachResourcesRows(t *testing.T) {
	resources := map[resourceRef][]row{}
	for _, r := range append(fixtures(), on(widget("w1"), shopPassed)) {
		if ptr.Deref(r.Resource.Cluster, "") == clusterA {
			ref := refOf(r.Resource)
			resources[ref] = append(resources[ref], newRow(r))
		}
	}
	p, err := newPlan(mapper(), resources)
	require.NoError(t, err)
	require.Len(t, p.want, 3, "shop's, viewer's and admin's")
	require.Len(t, p.unplaced, 1, "widget's, of a kind that mapper doesn't know")
	require.Empty(t, resources)
}

func TestAResourceThatDiscoveryCantPlaceShowsAnError(t *testing.T) {
	w1, shopX, adminInTeamA := widget("w1"), *shop.DeepCopy(), *admin.DeepCopy()
	shopX.Namespace, shopX.Name = nil, "shop-x"
	adminInTeamA.Namespace = shop.Namespace
	w1Key, shopXKey, adminInTeamAKey := keyOf(refOf(w1)), keyOf(refOf(shopX)), keyOf(refOf(adminInTeamA))
	hub, spoke := servers(t)
	put(t, hub, append(fixtures(), on(w1, shopPassed), on(shopX, shopPassed), on(adminInTeamA, shopPassed))...)
	discovery := mapper()
	var writes int
	b := newBuilder(t, hub, mapped{Client: counting(spoke, &writes), mapper: discovery})
	require.NoError(t, b.compare(t.Context()))
	require.Equal(t, []client.ObjectKey{adminKey, shopKey, viewerKey}, keysOn(t, spoke), "no report of any of them")

	// Labelled reports of each, from before, with a fail and its urgency. Their results are passes, which give no step,
	// so the error row carries none.
	scopes := map[client.ObjectKey]clusterv1alpha1.ReportScope{
		w1Key:           {APIVersion: exampleV1.String(), Kind: w1.Kind, Namespace: w1.Namespace, Name: w1.Name},
		shopXKey:        {APIVersion: appsV1.String(), Kind: shopX.Kind, Name: shopX.Name},
		adminInTeamAKey: {APIVersion: rbacV1.String(), Kind: admin.Kind, Namespace: adminInTeamA.Namespace, Name: admin.Name},
	}
	for key, scope := range scopes {
		require.NoError(t, spoke.Create(t.Context(), newReport(metav1.ObjectMeta{Namespace: key.Namespace, Name: key.Name}, Content{
			Scope: scope, Summary: summary(0, 1, 0, 0, 0),
			Results: []clusterv1alpha1.ReportResult{{Source: Source, Policy: cves, Result: clusterv1alpha1.ResultFail}},
			Urgency: immediate,
		})))
	}
	require.NoError(t, b.compare(t.Context()))
	for key, reason := range map[client.ObjectKey]string{
		w1Key:           "the kind Widget.example.com isn't served by the cluster's API",
		shopXKey:        "the kind Deployment.apps is namespaced, and the resource names no namespace",
		adminInTeamAKey: "the kind ClusterRole.rbac.authorization.k8s.io is cluster-scoped, and the resource names a namespace",
	} {
		_, c := reportAt(t, spoke, key)
		require.Equal(t, Content{
			Scope: scopes[key], Summary: summary(0, 0, 0, 1, 0),
			Results: []clusterv1alpha1.ReportResult{{
				Source: Source, Policy: cves, Result: clusterv1alpha1.ResultError, Message: ptr.To(reason),
			}},
		}, c, key)
	}
	held := versionsOn(t, spoke)
	writes = 0
	require.NoError(t, b.compare(t.Context()))
	require.Equal(t, held, versionsOn(t, spoke), "the error row stays the same")
	require.Zero(t, writes)

	discovery.Add(exampleV1.WithKind(w1.Kind), meta.RESTScopeNamespace)
	require.NoError(t, b.compare(t.Context()))
	_, c := reportAt(t, spoke, w1Key)
	require.Equal(t, Build(w1, exampleV1.String(), []fleetv1alpha1.Result{on(w1, shopPassed)}), c)
}

// The error row of a resource that discovery can't place carries the most urgent step of its results that neither pass
// nor skip, and not that of a pass.
func TestAnUnplacedResourcesErrorRowCarriesTheStepOfItsResults(t *testing.T) {
	w1 := widget("w1")
	w1Key := keyOf(refOf(w1))
	scope := clusterv1alpha1.ReportScope{
		APIVersion: exampleV1.String(), Kind: w1.Kind, Namespace: w1.Namespace, Name: w1.Name,
	}
	hub, spoke := servers(t)
	put(t, hub, on(w1, urgent(shopPassed, immediate)), on(w1, urgent(shopFailed, outOfCycle)))
	require.NoError(t, spoke.Create(t.Context(), newReport(
		metav1.ObjectMeta{Namespace: w1Key.Namespace, Name: w1Key.Name}, Content{
			Scope: scope, Summary: summary(0, 1, 0, 0, 0),
			Results: []clusterv1alpha1.ReportResult{{Source: Source, Policy: cves, Result: clusterv1alpha1.ResultFail}},
			Urgency: immediate,
		})))
	var writes int
	b := newBuilder(t, hub, counting(spoke, &writes))
	require.NoError(t, b.compare(t.Context()))
	_, c := reportAt(t, spoke, w1Key)
	require.Equal(t, Content{Scope: scope, Summary: summary(0, 0, 0, 1, 0),
		Results: []clusterv1alpha1.ReportResult{{Source: Source, Policy: cves, Result: clusterv1alpha1.ResultError,
			Message: ptr.To("the kind Widget.example.com isn't served by the cluster's API")}},
		Urgency: outOfCycle, // the fail's step, not the pass's
	}, c)

	writes = 0
	require.NoError(t, b.compare(t.Context()))
	require.Zero(t, writes)
}

func TestTwoResourcesOfOneKindAndNameInTwoGroupsGetTwoReports(t *testing.T) {
	other := *shop.DeepCopy()
	other.Group = ptr.To(exampleV1.Group)
	hub, spoke := servers(t)
	put(t, hub, shopPassed, on(other, shopFailed))
	require.NoError(t, newBuilder(t, hub, spoke).compare(t.Context()))

	_, c := reportAt(t, spoke, shopKey)
	require.Equal(t, Build(shop, "apps/v1", []fleetv1alpha1.Result{shopPassed}), c)
	_, c = reportAt(t, spoke, client.ObjectKey{Namespace: shopKey.Namespace, Name: "deployment-shop-bc21bf4482"})
	require.Equal(t, Build(other, "example.com/v1", []fleetv1alpha1.Result{shopFailed}), c)
}

// A kind or a name may hold a slash, since a Result doesn't refuse one: two resources then share the name of a report,
// as a collision of 40 bits of SHA-256 would make them. Neither gets one, and a report of that name says why.
func TestTwoResourcesOfOneReportNameGetNone(t *testing.T) {
	sliced := widget("w/1")
	other := *sliced.DeepCopy()
	other.Kind, other.Name = "Widget/w", "1"
	key := keyOf(refOf(sliced))
	require.Equal(t, key, keyOf(refOf(other)), "the two share a report's name")
	hub, spoke := servers(t)
	put(t, hub, on(sliced, result(roleReview, image, "", pass)), on(other, shopPassed))
	b := newBuilder(t, hub, spoke)
	require.NoError(t, b.compare(t.Context()))
	require.Empty(t, keysOn(t, spoke), "never one report of both")

	scope := clusterv1alpha1.ReportScope{APIVersion: exampleV1.String(), Kind: sliced.Kind, Namespace: sliced.Namespace, Name: sliced.Name}
	require.NoError(t, spoke.Create(t.Context(), newReport(metav1.ObjectMeta{Namespace: key.Namespace, Name: key.Name}, Content{
		Scope: scope, Summary: summary(1, 0, 0, 0, 0),
		Results: []clusterv1alpha1.ReportResult{{Source: Source, Policy: roleReview, Result: clusterv1alpha1.ResultPass}},
	})))
	require.NoError(t, b.compare(t.Context()))
	_, c := reportAt(t, spoke, key)
	require.Equal(t, Content{
		Scope: scope, Summary: summary(0, 0, 0, 1, 0),
		Results: []clusterv1alpha1.ReportResult{{
			Source: Source, Policy: cves, Result: clusterv1alpha1.ResultError, Message: ptr.To("two resources share the name of this report"),
		}},
	}, c, "the first playbook of both in name order")
}

// A report that the hub didn't write, as one written by hand, is neither rewritten nor deleted.
func TestAReportWithoutTheLabelIsLeftAlone(t *testing.T) {
	hub, spoke := servers(t)
	put(t, hub, fixtures()...)
	handWritten := &clusterv1alpha1.ResourceReport{
		ObjectMeta: metav1.ObjectMeta{Namespace: shopKey.Namespace, Name: "deployment-shop"},
		Scope:      shopScope,
		Summary:    summary(0, 1, 0, 0, 0),
		Results:    []clusterv1alpha1.ReportResult{{Source: Source, Policy: cves, Result: clusterv1alpha1.ResultFail}},
	}
	require.NoError(t, spoke.Create(t.Context(), handWritten))

	b := newBuilder(t, hub, spoke)
	require.NoError(t, b.compare(t.Context()))
	require.NoError(t, b.compare(t.Context()))
	require.Equal(t, handWritten.ResourceVersion, versionsOn(t, spoke)[client.ObjectKeyFromObject(handWritten)])
}

// A deleted Spoke's clean-up deletes the reports that the builder wrote into its cluster, Reports and ClusterReports, and
// leaves a report without the label, which isn't the hub's.
func TestDeleteManagedDeletesOnlyTheLabelledReports(t *testing.T) {
	hub, spoke := servers(t)
	put(t, hub, fixtures()...)
	handWritten := &clusterv1alpha1.ResourceReport{
		ObjectMeta: metav1.ObjectMeta{Namespace: shopKey.Namespace, Name: "deployment-shop"},
		Scope:      shopScope,
		Summary:    summary(0, 1, 0, 0, 0),
		Results:    []clusterv1alpha1.ReportResult{{Source: Source, Policy: cves, Result: clusterv1alpha1.ResultFail}},
	}
	require.NoError(t, spoke.Create(t.Context(), handWritten))
	require.NoError(t, newBuilder(t, hub, spoke).compare(t.Context()))
	require.Equal(t, []client.ObjectKey{adminKey, client.ObjectKeyFromObject(handWritten), shopKey, viewerKey},
		keysOn(t, spoke))

	require.NoError(t, DeleteManaged(t.Context(), spoke))
	require.Equal(t, []client.ObjectKey{client.ObjectKeyFromObject(handWritten)}, keysOn(t, spoke))
	require.NoError(t, DeleteManaged(t.Context(), spoke), "nothing left to delete")
}

// A report without the label whose name the hub needs is adopted, so that its create doesn't fail for ever; one that
// holds the rows already gains the label too, since an unlabelled report is never listed again.
func TestAReportOfAWantedNameIsAdopted(t *testing.T) {
	built := Build(shop, "apps/v1", []fleetv1alpha1.Result{shopPassed, shopFailed})
	for name, held := range map[string]Content{
		"with no rows":           {Scope: built.Scope, Summary: summary(0, 0, 0, 0, 0)},
		"holding its rows again": built,
	} {
		t.Run(name, func(t *testing.T) {
			hub, spoke := servers(t)
			put(t, hub, fixtures()...)
			unlabelled := &clusterv1alpha1.ResourceReport{
				ObjectMeta: metav1.ObjectMeta{
					Namespace: shopKey.Namespace, Name: shopKey.Name, Labels: map[string]string{"example.com/owner": "team-a"},
					Annotations: map[string]string{"example.com/note": "written by hand"},
				},
				Scope: held.Scope, Summary: held.Summary, Results: held.Results,
			}
			require.NoError(t, spoke.Create(t.Context(), unlabelled.DeepCopy()))

			var writes int
			b := newBuilder(t, hub, counting(spoke, &writes))
			require.NoError(t, b.compare(t.Context()))
			metadata, c := reportAt(t, spoke, shopKey)
			require.Equal(t, map[string]string{ManagedByLabel: ManagedBy, "example.com/owner": "team-a"}, metadata.Labels)
			require.Equal(t, unlabelled.Annotations, metadata.Annotations)
			require.Equal(t, built, c)

			written := versionsOn(t, spoke)
			writes = 0
			require.NoError(t, b.compare(t.Context()))
			require.Equal(t, written, versionsOn(t, spoke))
			require.Zero(t, writes)
		})
	}
}

func TestAnEditedReportIsOverwritten(t *testing.T) {
	hub, spoke := servers(t)
	put(t, hub, fixtures()...)
	b := newBuilder(t, hub, spoke)
	require.NoError(t, b.compare(t.Context()))

	var edited clusterv1alpha1.ResourceReport
	require.NoError(t, spoke.Get(t.Context(), shopKey, &edited))
	edited.Results[1].Result = clusterv1alpha1.ResultPass // a stale pass
	edited.Labels["team"] = "a"
	edited.Annotations = map[string]string{"example.com/note": "edited by hand"}
	require.NoError(t, spoke.Update(t.Context(), &edited))

	require.NoError(t, b.compare(t.Context()))
	metadata, c := reportAt(t, spoke, shopKey)
	require.Equal(t, Build(shop, "apps/v1", []fleetv1alpha1.Result{shopPassed, shopFailed}), c)
	require.Equal(t, map[string]string{ManagedByLabel: ManagedBy, "team": "a"}, metadata.Labels)
	require.Equal(t, edited.Annotations, metadata.Annotations)
}

// A report carries the most urgent step of its results that neither pass nor skip as a label, and one without such a
// step carries none: shop's report the step of its fail and not that of its pass, viewer's none for its pass, and
// admin's none for a warn without a step. The next comparison reads the labels back, and writes nothing.
func TestAReportCarriesItsMostUrgentStepAsALabel(t *testing.T) {
	hub, spoke := servers(t)
	put(t, hub, urgent(shopPassed, immediate), urgent(shopFailed, outOfCycle), urgent(viewerPassed, immediate),
		adminWarned)
	var writes int
	b := newBuilder(t, hub, counting(spoke, &writes))
	require.NoError(t, b.compare(t.Context()))
	for key, want := range map[client.ObjectKey]map[string]string{
		shopKey:   {ManagedByLabel: ManagedBy, clusterv1alpha1.LabelUrgency: outOfCycle},
		viewerKey: {ManagedByLabel: ManagedBy},
		adminKey:  {ManagedByLabel: ManagedBy},
	} {
		metadata, c := reportAt(t, spoke, key)
		require.Equal(t, want, metadata.Labels, key)
		require.Equal(t, want[clusterv1alpha1.LabelUrgency], c.Urgency, "%s: read back", key)
	}

	writes = 0
	require.NoError(t, b.compare(t.Context()))
	require.Zero(t, writes)
}

// A report whose label of its urgency is missing, stale or there without a step is written again, and keeps its other
// labels.
func TestAReportWithAWrongUrgencyLabelIsWrittenAgain(t *testing.T) {
	hub, spoke := servers(t)
	put(t, hub, shopPassed, urgent(shopFailed, outOfCycle), viewerPassed)
	b := newBuilder(t, hub, spoke)
	require.NoError(t, b.compare(t.Context()))

	for _, tc := range []struct {
		name string
		key  client.ObjectKey
		edit func(labels map[string]string)
		want string // the step of the label that the report holds again; empty: no label
	}{
		{"missing", shopKey, func(l map[string]string) { delete(l, clusterv1alpha1.LabelUrgency) }, outOfCycle},
		{"stale", shopKey, func(l map[string]string) { l[clusterv1alpha1.LabelUrgency] = deferred }, outOfCycle},
		{"without a step", viewerKey, func(l map[string]string) { l[clusterv1alpha1.LabelUrgency] = immediate }, ""},
	} {
		var edited clusterv1alpha1.ResourceReport
		require.NoError(t, spoke.Get(t.Context(), tc.key, &edited))
		tc.edit(edited.Labels)
		edited.Labels["example.com/edited"] = "by-hand"
		require.NoError(t, spoke.Update(t.Context(), &edited))

		require.NoError(t, b.compare(t.Context()))
		want := map[string]string{ManagedByLabel: ManagedBy, "example.com/edited": "by-hand"}
		if tc.want != "" {
			want[clusterv1alpha1.LabelUrgency] = tc.want
		}
		metadata, _ := reportAt(t, spoke, tc.key)
		require.Equal(t, want, metadata.Labels, tc.name)
	}
}

// The label goes with the last result that gives a step, and the report keeps its other labels.
func TestTheUrgencyLabelGoesWithTheLastResultThatGivesAStep(t *testing.T) {
	hub, spoke := servers(t)
	failed := urgent(shopFailed, outOfCycle)
	put(t, hub, shopPassed, failed)
	b := newBuilder(t, hub, spoke)
	require.NoError(t, b.compare(t.Context()))
	var labelled clusterv1alpha1.ResourceReport
	require.NoError(t, spoke.Get(t.Context(), shopKey, &labelled))
	require.Equal(t, outOfCycle, labelled.Labels[clusterv1alpha1.LabelUrgency])
	labelled.Labels["team"] = "a"
	require.NoError(t, spoke.Update(t.Context(), &labelled))

	remove(t, hub, failed)
	require.NoError(t, b.compare(t.Context()))
	metadata, c := reportAt(t, spoke, shopKey)
	require.Equal(t, map[string]string{ManagedByLabel: ManagedBy, "team": "a"}, metadata.Labels)
	require.Equal(t, summary(1, 0, 0, 0, 0), c.Summary)
}

// A ClusterResourceReport with a step is written once: the builder reads its label back.
func TestAClusterResourceReportKeepsItsStepWithoutAWrite(t *testing.T) {
	hub, spoke := servers(t)
	put(t, hub, urgent(adminWarned, immediate))
	var writes int
	b := newBuilder(t, hub, counting(spoke, &writes))
	require.NoError(t, b.compare(t.Context()))
	metadata, _ := reportAt(t, spoke, adminKey)
	require.Equal(t, map[string]string{ManagedByLabel: ManagedBy, clusterv1alpha1.LabelUrgency: immediate},
		metadata.Labels)
	writes = 0
	require.NoError(t, b.compare(t.Context()))
	require.Zero(t, writes)
}

// On the spoke's server, the reports that need action are those of the resources with a result that needs action.
func TestTheReportsThatNeedActionAreThoseOfTheResultsThatNeedAction(t *testing.T) {
	results := []fleetv1alpha1.Result{
		urgent(shopFailed, immediate), urgent(adminWarned, outOfCycle),
		// None of these needs action: a pass and a skip with a step, and a fail that can wait.
		urgent(viewerPassed, immediate), urgent(on(viewer, result(roleReview, viewer, cve1, fail)), scheduled),
		urgent(on(shopTeamB, result(cves, image, cve1, skip)), immediate),
	}
	hub, spoke := servers(t)
	put(t, hub, results...)
	require.NoError(t, newBuilder(t, hub, spoke).compare(t.Context()))

	var wanted []client.ObjectKey
	for _, r := range results {
		if fleetv1alpha1.NeedsAction(r.Outcome, r.Properties[fleetv1alpha1.PropertyUrgency]) {
			wanted = append(wanted, keyOf(refOf(r.Resource)))
		}
	}
	needsAction, err := labels.Parse(clusterv1alpha1.LabelUrgency + " in (Immediate,OutOfCycle)")
	require.NoError(t, err)
	var namespaced clusterv1alpha1.ResourceReportList
	require.NoError(t, spoke.List(t.Context(), &namespaced, client.MatchingLabelsSelector{Selector: needsAction}))
	var clusterScoped clusterv1alpha1.ClusterResourceReportList
	require.NoError(t, spoke.List(t.Context(), &clusterScoped, client.MatchingLabelsSelector{Selector: needsAction}))
	got := make([]client.ObjectKey, 0, len(namespaced.Items)+len(clusterScoped.Items))
	for _, r := range namespaced.Items {
		got = append(got, client.ObjectKeyFromObject(&r))
	}
	for _, r := range clusterScoped.Items {
		got = append(got, client.ObjectKeyFromObject(&r))
	}
	require.ElementsMatch(t, wanted, got)
	require.ElementsMatch(t, []client.ObjectKey{shopKey, adminKey}, got)
}

// A report that the spoke refuses holds one error row in place of its rows, and the label of their most urgent step,
// whether it was to be updated, as shop's, labelled before, or created, as the report of shop in team-b. A second
// comparison finds it holding what the refusal leaves, and writes nothing; once the step of the results changes, the
// label follows it.
func TestARefusedReportsErrorRowCarriesTheStepOfItsResults(t *testing.T) {
	inTeamB := *shop.DeepCopy()
	inTeamB.Namespace = shopTeamB.Namespace
	hub, spoke := servers(t)
	put(t, hub, shopPassed, urgent(shopFailed, outOfCycle))
	b := newBuilder(t, hub, spoke)
	require.NoError(t, b.compare(t.Context()))

	change(t, hub, urgent(shopFailed, immediate))
	put(t, hub, on(inTeamB, shopPassed), on(inTeamB, urgent(shopFailed, immediate)))
	kind := clusterv1alpha1.SchemeGroupVersion.WithKind("ResourceReport").GroupKind()
	invalid := apierrors.NewInvalid(kind, shopKey.Name,
		field.ErrorList{field.TooMany(field.NewPath("results"), MaxResults+1, MaxResults)})
	// The spoke refuses a report of more than one row, and takes the error row.
	refuses := func(obj client.Object) bool {
		r, ok := obj.(*clusterv1alpha1.ResourceReport)
		return ok && len(r.Results) > 1
	}
	var writes int // that the spoke takes
	b.opts.Client = interceptor.NewClient(counting(spoke, &writes), interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if refuses(obj) {
				return invalid
			}
			return c.Create(ctx, obj, opts...)
		},
		Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			if refuses(obj) {
				return invalid
			}
			return c.Update(ctx, obj, opts...)
		},
	})
	err := b.compare(t.Context())
	require.True(t, apierrors.IsInvalid(err), "%v", err)
	requireErrorRows := func(step string) {
		t.Helper()
		for _, key := range []client.ObjectKey{shopKey, keyOf(refOf(inTeamB))} {
			metadata, c := reportAt(t, spoke, key)
			require.Equal(t, map[string]string{ManagedByLabel: ManagedBy, clusterv1alpha1.LabelUrgency: step},
				metadata.Labels, key)
			require.Equal(t, summary(0, 0, 0, 1, 0), c.Summary, key)
			require.Len(t, c.Results, 1, key)
			require.Equal(t, clusterv1alpha1.ResultError, c.Results[0].Result, key)
		}
	}
	requireErrorRows(immediate)

	writes = 0
	err = b.compare(t.Context())
	require.True(t, apierrors.IsInvalid(err), "%v", err)
	require.Zero(t, writes)

	change(t, hub, urgent(shopFailed, scheduled))
	change(t, hub, on(inTeamB, urgent(shopFailed, scheduled)))
	err = b.compare(t.Context())
	require.True(t, apierrors.IsInvalid(err), "%v", err)
	require.Equal(t, 2, writes, "each report once")
	requireErrorRows(scheduled)
}

// The namespace lifecycle refuses a create in a namespace that is gone or ending: that report waits for its namespace,
// and the comparison neither stops nor sends the cluster into a loop of retries.
func TestAGoneNamespaceSkipsOnlyItsReport(t *testing.T) {
	hub, spoke := servers(t)
	inGone, inEnding := *shop.DeepCopy(), *shop.DeepCopy()
	inGone.Namespace, inEnding.Namespace = ptr.To("team-gone"), ptr.To("team-ending")
	put(t, hub, append(fixtures(), on(inGone, shopPassed), on(inEnding, shopPassed))...)
	lifecycle := interceptor.NewClient(spoke, interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			switch obj.GetNamespace() {
			case "team-gone":
				return apierrors.NewNotFound(schema.GroupResource{Resource: "namespaces"}, "team-gone")
			case "team-ending":
				err := apierrors.NewForbidden(reports, obj.GetName(),
					errors.New("namespace team-ending is being terminated"))
				err.ErrStatus.Details.Causes = []metav1.StatusCause{{Type: corev1.NamespaceTerminatingCause, Field: "metadata.namespace"}}
				return err
			}
			return c.Create(ctx, obj, opts...)
		},
	})

	b := newBuilder(t, hub, lifecycle)
	b.opts.Quiet, b.opts.Drift = time.Hour, 10*time.Millisecond // only a drift can queue the cluster again in time
	require.NoError(t, b.compare(t.Context()))
	require.Equal(t, []client.ObjectKey{adminKey, shopKey, viewerKey}, keysOn(t, spoke))
	require.False(t, b.drifted(t.Context()), "the cluster holds what its comparison left")
	require.Equal(t, clusterA, queued(t, b), "compared again within a drift")
}

// A report that the spoke refuses must neither leave the cluster's other reports stale nor hold back a delete, nor keep
// a stale pass of its own: one found invalid or too large holds one error row that names the refusal, and one changed
// since it was read keeps what it holds until the next comparison writes it.
func TestOneRefusedReportDoesNotStopTheOthers(t *testing.T) {
	inTeamB := *shop.DeepCopy()
	inTeamB.Namespace = shopTeamB.Namespace
	inTeamBKey, shopTeamBKey := keyOf(refOf(inTeamB)), keyOf(refOf(shopTeamB))
	invalid := apierrors.NewInvalid(clusterv1alpha1.SchemeGroupVersion.WithKind("ResourceReport").GroupKind(), shopKey.Name,
		field.ErrorList{field.TooMany(field.NewPath("results"), MaxResults+1, MaxResults)})
	for _, tc := range []struct {
		name            string
		refusal         error
		refused         func(error) bool
		holds           string // the message of the error row that a refused report then holds; "": it keeps what it holds
		refusesErrorRow bool   // the spoke refuses the error row too
	}{{
		name: "invalid", refusal: invalid, refused: apierrors.IsInvalid,
		holds: "the cluster's API refused the report (Invalid)",
	}, {
		name: "too large", refusal: apierrors.NewRequestEntityTooLargeError("limit is 46137344"),
		refused: apierrors.IsRequestEntityTooLargeError, holds: "the cluster's API refused the report (RequestEntityTooLarge)",
	}, {
		name:    "changed since it was read",
		refusal: apierrors.NewConflict(reports, shopKey.Name, errors.New("the object has been modified")),
		refused: apierrors.IsConflict,
	}, {
		name: "invalid, and its error row too", refusal: invalid, refused: apierrors.IsInvalid, refusesErrorRow: true,
	}} {
		t.Run(tc.name, func(t *testing.T) {
			hub, spoke := servers(t)
			put(t, hub, shopPassed, viewerPassed, adminWarned)
			b := newBuilder(t, hub, spoke)
			require.NoError(t, b.compare(t.Context()))
			remove(t, hub, viewerPassed)
			require.NoError(t, b.compare(t.Context())) // the first look at viewer's report

			// shop's report holds a pass, under the scope of an older version of its kind, and is to hold a fail: its
			// update is refused, and admin's comes after it. The report of shop in team-b is to be created and is
			// refused, and shopTeamB's create comes after it.
			var older clusterv1alpha1.ResourceReport
			require.NoError(t, spoke.Get(t.Context(), shopKey, &older))
			older.Scope.APIVersion = "apps/v1beta1"
			require.NoError(t, spoke.Update(t.Context(), &older))
			shopFails, adminFails := result(cves, image, "", fail), on(admin, result(roleReview, admin, "", fail))
			change(t, hub, shopFails)
			change(t, hub, adminFails)
			put(t, hub, on(inTeamB, shopFailed), on(shopTeamB, shopPassed))
			held := versionsOn(t, spoke)

			refuses := func(obj client.Object) bool {
				key := client.ObjectKeyFromObject(obj)
				r, ok := obj.(*clusterv1alpha1.ResourceReport)
				errorRow := ok && len(r.Results) == 1 && r.Results[0].Result == clusterv1alpha1.ResultError
				return (key == shopKey || key == inTeamBKey) && (tc.refusesErrorRow || !errorRow)
			}
			var writes int // that the spoke takes
			b.opts.Client = interceptor.NewClient(counting(spoke, &writes), interceptor.Funcs{
				Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
					if refuses(obj) {
						return tc.refusal
					}
					return c.Create(ctx, obj, opts...)
				},
				Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
					if refuses(obj) {
						return tc.refusal
					}
					return c.Update(ctx, obj, opts...)
				},
			})
			err := b.compare(t.Context())
			require.True(t, tc.refused(err), "%v", err)
			_, c := reportAt(t, spoke, adminKey)
			require.Equal(t, Build(admin, rbacV1.String(), []fleetv1alpha1.Result{adminFails}), c, "the update after the refused one")
			_, c = reportAt(t, spoke, shopTeamBKey)
			require.Equal(t, Build(shopTeamB, appsV1.String(), []fleetv1alpha1.Result{on(shopTeamB, shopPassed)}), c,
				"the create after the refused one")
			require.NotContains(t, versionsOn(t, spoke), viewerKey, "the second look deletes, since the lists were whole")
			if tc.holds == "" {
				require.Equal(t, held[shopKey], versionsOn(t, spoke)[shopKey], "it keeps what it holds")
				require.NotContains(t, versionsOn(t, spoke), inTeamBKey)
			} else {
				refusal := func(scope clusterv1alpha1.ReportScope) Content {
					return Content{Scope: scope, Summary: summary(0, 0, 0, 1, 0), Results: []clusterv1alpha1.ReportResult{{
						Source: Source, Policy: cves, Result: clusterv1alpha1.ResultError, Message: ptr.To(tc.holds),
					}}}
				}
				_, c = reportAt(t, spoke, shopKey)
				require.Equal(t, refusal(older.Scope), c, "under the scope that the spoke holds")
				_, c = reportAt(t, spoke, inTeamBKey)
				require.Equal(t, refusal(clusterv1alpha1.ReportScope{
					APIVersion: appsV1.String(), Kind: inTeamB.Kind, Namespace: inTeamB.Namespace, Name: inTeamB.Name,
				}), c, "under the scope it should have")
			}

			writes = 0
			err = b.compare(t.Context())
			require.True(t, tc.refused(err), "%v", err)
			require.Zero(t, writes, "a report that holds what its refusal leaves is written no more")

			b.opts.Client = spoke
			require.NoError(t, b.compare(t.Context()))
			_, c = reportAt(t, spoke, shopKey)
			require.Equal(t, Build(shop, appsV1.String(), []fleetv1alpha1.Result{shopFails}), c)
			_, c = reportAt(t, spoke, inTeamBKey)
			require.Equal(t, Build(inTeamB, appsV1.String(), []fleetv1alpha1.Result{on(inTeamB, shopFailed)}), c)
		})
	}
}

// A comparison in which the spoke refuses a report read every list whole before it wrote, so it is a look all the same:
// while the spoke refuses shop's report for good, viewer's goes after two comparisons, and shop's, which the plan wants,
// stays, though a look found it without results before they came back. A report changed since it was read counts as
// refused, since each delete is made at its listed version.
func TestAnOrphanGoesAfterTwoLooksThoughTheSpokeRefusesAReport(t *testing.T) {
	for name, refusal := range map[string]error{
		"too large":                 apierrors.NewRequestEntityTooLargeError("limit is 46137344"),
		"changed since it was read": apierrors.NewConflict(reports, shopKey.Name, errors.New("the object has been modified")),
	} {
		t.Run(name, func(t *testing.T) {
			hub, spoke := servers(t)
			put(t, hub, fixtures()...)
			b := newBuilder(t, hub, spoke)
			require.NoError(t, b.compare(t.Context()))
			remove(t, hub, shopPassed)
			remove(t, hub, shopFailed)
			require.NoError(t, b.compare(t.Context())) // the first look at shop's report

			// shop's own pass comes back, which its report is to hold alone; viewer's result goes.
			put(t, hub, shopPassed)
			remove(t, hub, viewerPassed)
			b.opts.Client = failing(spoke, shopKey, refusal)
			require.ErrorIs(t, b.compare(t.Context()), refusal)
			require.Equal(t, []client.ObjectKey{adminKey, shopKey, viewerKey}, keysOn(t, spoke), "after one look at viewer's")
			require.Equal(t, map[client.ObjectKey]bool{viewerKey: true}, b.orphans,
				"its own orphans alone: shop's mark goes with its results' return")
			require.Nil(t, b.seen, "the cluster is left to compare again")
			require.ErrorIs(t, b.compare(t.Context()), refusal)
			require.Equal(t, []client.ObjectKey{adminKey, shopKey}, keysOn(t, spoke), "after the second")
		})
	}
}

// A report that the cluster refuses for good, as one too large for it, would never let the cluster's reports catch up:
// a comparison in which it is refused tells its start all the same. One changed since it was read is written by the
// next comparison, and holds the time until then.
func TestARefusedReportHoldsNothingUp(t *testing.T) {
	hub, spoke := servers(t)
	put(t, hub, fixtures()...)
	b := newBuilder(t, hub, spoke)
	compare := func(refusal error) (before, at, after time.Time) {
		t.Helper()
		b.opts.Client = failing(spoke, shopKey, refusal)
		before = time.Now()
		require.ErrorIs(t, b.compare(t.Context()), refusal)
		return before, b.UpToDate(), time.Now()
	}
	before, at, after := compare(apierrors.NewRequestEntityTooLargeError("limit is 46137344"))
	require.True(t, !at.Before(before) && !at.After(after), "the start of the comparison: %v", at)

	_, held, _ := compare(apierrors.NewConflict(reports, shopKey.Name, errors.New("the object has been modified")))
	require.Equal(t, at, held, "a report changed since it was read holds the time")
}

// A comparison whose write fails otherwise than by a refusal is no look, though the spoke refused another report in it:
// it deletes nothing, and keeps the marks of only the orphans that it finds without results again.
func TestAFailedWriteDeletesNothingThoughTheSpokeRefusedAReport(t *testing.T) {
	hub, spoke := servers(t)
	put(t, hub, fixtures()...)
	b := newBuilder(t, hub, spoke)
	require.NoError(t, b.compare(t.Context()))
	remove(t, hub, viewerPassed)
	require.NoError(t, b.compare(t.Context())) // the first look at viewer's report

	// shop's update, which the spoke refuses, comes before admin's, which fails.
	change(t, hub, ruled(result(cves, image, cve1, pass), "mitigated-by-config"))
	change(t, hub, on(admin, result(roleReview, admin, "", fail)))
	refusal := apierrors.NewConflict(reports, shopKey.Name, errors.New("the object has been modified"))
	failure := errors.New("the spoke API server is gone")
	b.opts.Client = failing(failing(spoke, shopKey, refusal), adminKey, failure)
	require.ErrorIs(t, b.compare(t.Context()), failure)
	require.Contains(t, versionsOn(t, spoke), viewerKey)

	b.opts.Client = spoke
	require.NoError(t, b.compare(t.Context()))
	require.NotContains(t, versionsOn(t, spoke), viewerKey, "the next comparison is the second look")
}

// A report that changes between the list and its delete, as one that someone takes over by removing the label, stays:
// the delete is made at the listed version.
func TestAReportChangedBeforeItsDeleteStays(t *testing.T) {
	hub, spoke := servers(t)
	put(t, hub, fixtures()...)
	b := newBuilder(t, hub, spoke)
	require.NoError(t, b.compare(t.Context()))
	remove(t, hub, viewerPassed)
	require.NoError(t, b.compare(t.Context())) // the first look at viewer's report

	b.opts.Client = interceptor.NewClient(spoke, interceptor.Funcs{
		Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			var taken clusterv1alpha1.ResourceReport
			require.NoError(t, c.Get(ctx, client.ObjectKeyFromObject(obj), &taken))
			delete(taken.Labels, ManagedByLabel)
			require.NoError(t, c.Update(ctx, &taken))
			return c.Delete(ctx, obj, opts...)
		},
	})
	err := b.compare(t.Context())
	require.True(t, apierrors.IsConflict(err), "%v", err)
	b.opts.Client = spoke
	require.NoError(t, b.compare(t.Context()))
	require.Contains(t, versionsOn(t, spoke), viewerKey, "a report without the label is left alone")
}

func TestAClusterThatCantBeReadKeepsItsReports(t *testing.T) {
	hub, spoke := servers(t)
	put(t, hub, fixtures()...)
	b := newBuilder(t, hub, spoke)
	require.NoError(t, b.compare(t.Context()))
	remove(t, hub, viewerPassed)
	require.NoError(t, b.compare(t.Context())) // the first look at viewer's report
	change(t, hub, ruled(result(cves, image, cve1, pass), "mitigated-by-config"))
	change(t, hub, on(admin, result(roleReview, admin, "", fail)))
	put(t, hub, on(shopTeamB, shopPassed))
	held := versionsOn(t, spoke)

	// The Reports come first, and the ClusterReports after them: a list of either that fails writes
	// nothing, whatever the other held.
	failure := errors.New("the spoke API server is gone")
	for _, failed := range []client.ObjectList{&clusterv1alpha1.ResourceReportList{}, &clusterv1alpha1.ClusterResourceReportList{}} {
		b.opts.Client = interceptor.NewClient(spoke, interceptor.Funcs{
			List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
				if reflect.TypeOf(list) == reflect.TypeOf(failed) {
					return failure
				}
				return c.List(ctx, list, opts...)
			},
		})
		require.ErrorIs(t, b.compare(t.Context()), failure, "%T", failed)
		require.Equal(t, held, versionsOn(t, spoke), "nothing created, updated or deleted when %T fails", failed)
	}
	b.opts.Client = spoke
	require.NoError(t, b.compare(t.Context()))
	require.NotContains(t, versionsOn(t, spoke), viewerKey, "the next comparison that reads them is the second look")
}

// The spoke allows a request 44 MiB, and the builder writes a report of at most 10000 rows and 8 MiB of them.
func TestTheSpokeTakesTheLargestReportTheBuilderWrites(t *testing.T) {
	_, spoke := servers(t)
	many := make([]fleetv1alpha1.Result, 0, MaxResults+1)
	for i := range MaxResults + 1 {
		many = append(many, result(cves, image, vulnerability(i), pass))
	}
	long := make([]fleetv1alpha1.Result, 0, 7000)
	for i := range 7000 {
		r := result(cves, image, vulnerability(i), fail)
		r.Message = ptr.To(strings.Repeat("m", 1024))
		long = append(long, r)
	}
	wide := result(cves, image, "", fail)
	wide.Properties, wide.Finding = map[string]string{}, map[string]string{}
	for i := range 512 {
		wide.Properties[fmt.Sprintf("p%062d", i)] = strings.Repeat("v", 1024)
	}
	for i := range 8 {
		wide.Finding[fmt.Sprintf("f%062d", i)] = strings.Repeat("f", 1024)
	}

	for _, tc := range []struct {
		resource   fleetv1alpha1.ObjectRef
		apiVersion string
		results    []fleetv1alpha1.Result
		check      func(Content)
	}{{
		resource: shop, apiVersion: appsV1.String(), results: many,
		check: func(c Content) { require.Len(t, c.Results, MaxResults) },
	}, {
		resource: shopTeamB, apiVersion: appsV1.String(), results: long,
		check: func(c Content) { require.Less(t, len(c.Results), len(long), "cut by the bytes of its rows") },
	}, {
		resource: admin, apiVersion: rbacV1.String(), results: []fleetv1alpha1.Result{wide},
		check: func(c Content) { require.Len(t, c.Results[0].Properties, 521) },
	}} {
		c := Build(tc.resource, tc.apiVersion, tc.results)
		tc.check(c)
		key := keyOf(refOf(tc.resource))
		require.NoError(t, spoke.Create(t.Context(), newReport(metav1.ObjectMeta{Namespace: key.Namespace, Name: key.Name}, c)), key)
	}
}

func TestADriftCheckQueuesAClusterWhoseReportsChanged(t *testing.T) {
	hub, spoke := servers(t)
	put(t, hub, fixtures()...)
	b := newBuilder(t, hub, spoke)
	require.True(t, b.drifted(t.Context()), "before any comparison")
	require.NoError(t, b.compare(t.Context()))
	require.False(t, b.drifted(t.Context()), "after one")

	require.NoError(t, spoke.Delete(t.Context(), &clusterv1alpha1.ResourceReport{
		ObjectMeta: metav1.ObjectMeta{Namespace: viewerKey.Namespace, Name: viewerKey.Name},
	}))
	require.True(t, b.drifted(t.Context()), "a managed report deleted")
	require.NoError(t, b.compare(t.Context()))
	require.Contains(t, versionsOn(t, spoke), viewerKey, "the next comparison writes it again")
	require.False(t, b.drifted(t.Context()))

	var relabelled clusterv1alpha1.ClusterResourceReport
	require.NoError(t, spoke.Get(t.Context(), adminKey, &relabelled))
	relabelled.Labels["example.com/reviewed"] = "yes"
	require.NoError(t, spoke.Update(t.Context(), &relabelled))
	require.True(t, b.drifted(t.Context()), "a managed report given another label")

	b.opts.Client = interceptor.NewClient(spoke, interceptor.Funcs{
		List: func(context.Context, client.WithWatch, client.ObjectList, ...client.ListOption) error {
			return errors.New("the spoke API server is gone")
		},
	})
	require.True(t, b.drifted(t.Context()), "a list that fails")
}

// failing returns a client of c whose creates and updates of the report of key fail with err.
func failing(c client.WithWatch, key client.ObjectKey, err error) client.WithWatch {
	return interceptor.NewClient(c, interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if client.ObjectKeyFromObject(obj) == key {
				return err
			}
			return c.Create(ctx, obj, opts...)
		},
		Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			if client.ObjectKeyFromObject(obj) == key {
				return err
			}
			return c.Update(ctx, obj, opts...)
		},
	})
}

// reportAt returns the metadata and the content of the report of key that c holds.
func reportAt(t *testing.T, c client.Reader, key client.ObjectKey) (metav1.ObjectMeta, Content) {
	t.Helper()
	metadata, content, err := get(t.Context(), c, key)
	require.NoError(t, err, key)
	return metadata, content
}
