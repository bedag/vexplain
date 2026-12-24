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

package storage_test

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/runtime/serializer"
	"k8s.io/apimachinery/pkg/types"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/apimachinery/pkg/watch"
	apistorage "k8s.io/apiserver/pkg/storage"
	"k8s.io/utils/ptr"

	clusterv1alpha1 "github.com/bedag/vexplain/api/cluster/v1alpha1"
	"github.com/bedag/vexplain/internal/apiserver/storage"
	"github.com/bedag/vexplain/internal/apiserver/store"
)

const (
	group           = "cluster.vexplain.bedag.ch"
	reportsPrefix   = "/" + group + "/resourcereports"
	evidencesPrefix = "/" + group + "/spokeevidences"
	teamA, teamB    = "team-a", "team-b"
	appLabel        = "app"
	shop, cart      = "shop", "cart"
	workloads       = "workloads"
	// wait is how long a test waits for an event, or for a watch to end; quiet is how long it watches to see that
	// nothing comes.
	wait  = 5 * time.Second
	quiet = 200 * time.Millisecond
)

var (
	opts      = store.Options{History: 100, Buffer: 100}
	reports   = schema.GroupResource{Group: group, Resource: "resourcereports"}
	evidences = schema.GroupResource{Group: group, Resource: "spokeevidences"}
	codec     = newCodec()
	// everything is the registry's predicate of a list or watch without selectors, and withBookmarks that of a watch
	// that allows bookmarks.
	everything = apistorage.SelectionPredicate{
		Label: labels.Everything(), Field: fields.Everything(), GetAttrs: apistorage.DefaultNamespaceScopedAttr,
	}
	withBookmarks = apistorage.SelectionPredicate{
		Label: labels.Everything(), Field: fields.Everything(), GetAttrs: apistorage.DefaultNamespaceScopedAttr,
		AllowWatchBookmarks: true,
	}
)

// newCodec returns the codec of the cluster group as an API server has it: its scheme holds the group at v1alpha1
// and at the internal version, with the same Go types, and the codec stores objects at v1alpha1.
func newCodec() runtime.Codec {
	scheme := runtime.NewScheme()
	utilruntime.Must(clusterv1alpha1.AddToScheme(scheme))
	scheme.AddKnownTypes(schema.GroupVersion{Group: group, Version: runtime.APIVersionInternal},
		&clusterv1alpha1.SpokeEvidence{}, &clusterv1alpha1.SpokeEvidenceList{},
		&clusterv1alpha1.ResourceReport{}, &clusterv1alpha1.ResourceReportList{})
	return serializer.NewCodecFactory(scheme).LegacyCodec(clusterv1alpha1.SchemeGroupVersion)
}

func newReports(s store.Store) *storage.Storage {
	return storage.New(s, reports, reportsPrefix, codec, 0, 4<<20,
		func() runtime.Object { return &clusterv1alpha1.ResourceReport{} },
		func() runtime.Object { return &clusterv1alpha1.ResourceReportList{} })
}

// newEvidences returns the storage of Evidence in s, which stores objects of at most maxObjectBytes; 0 sets no bound.
// An answer to a list holds 4 MiB.
func newEvidences(s store.Store, maxObjectBytes int64) *storage.Storage {
	return newBoundedEvidences(s, maxObjectBytes, 4<<20)
}

// newBoundedEvidences is newEvidences with an answer to a list of at most maxListBytes.
func newBoundedEvidences(s store.Store, maxObjectBytes, maxListBytes int64) *storage.Storage {
	return storage.New(s, evidences, evidencesPrefix, codec, maxObjectBytes, maxListBytes,
		func() runtime.Object { return &clusterv1alpha1.SpokeEvidence{} },
		func() runtime.Object { return &clusterv1alpha1.SpokeEvidenceList{} })
}

// report returns a report about the Deployment name in namespace, labelled with app.
func report(namespace, name, app string) *clusterv1alpha1.ResourceReport {
	return &clusterv1alpha1.ResourceReport{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: namespace, Name: name, UID: types.UID(namespace + "." + name), Labels: map[string]string{appLabel: app},
		},
		Scope: clusterv1alpha1.ReportScope{APIVersion: "apps/v1", Kind: "Deployment", Namespace: ptr.To(namespace), Name: name},
	}
}

// evidence returns a record of source about the Deployment shop in team-a.
func evidence(name, source string) *clusterv1alpha1.SpokeEvidence {
	return &clusterv1alpha1.SpokeEvidence{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Type:       "example.sbom.v1alpha1",
		Source:     source,
		Time:       metav1.NewTime(time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)),
		Subject:    clusterv1alpha1.ObjectRef{Kind: "Deployment", Namespace: ptr.To(teamA), Name: shop},
		Data:       runtime.RawExtension{Raw: []byte(`{"packages":[]}`)},
	}
}

func reportKey(namespace, name string) string { return reportsPrefix + "/" + namespace + "/" + name }

// create creates r through s, and returns it as stored.
func create(t *testing.T, s *storage.Storage, r *clusterv1alpha1.ResourceReport) *clusterv1alpha1.ResourceReport {
	t.Helper()
	out := &clusterv1alpha1.ResourceReport{}
	require.NoError(t, s.Create(t.Context(), reportKey(r.Namespace, r.Name), r, out, 0))
	return out
}

// get returns the report at key in s.
func get(t *testing.T, s *storage.Storage, key string) *clusterv1alpha1.ResourceReport {
	t.Helper()
	out := &clusterv1alpha1.ResourceReport{}
	require.NoError(t, s.Get(t.Context(), key, apistorage.GetOptions{}, out))
	return out
}

// relabel sets the label key of a report to value through s.
func relabel(t *testing.T, s *storage.Storage, namespace, name, key, value string) {
	t.Helper()
	require.NoError(t, s.GuaranteedUpdate(t.Context(), reportKey(namespace, name), &clusterv1alpha1.ResourceReport{}, false,
		nil, setLabel(key, value), nil))
}

// setLabel is an update of a report that sets the label key to value.
func setLabel(key, value string) apistorage.UpdateFunc {
	return apistorage.SimpleUpdate(func(in runtime.Object) (runtime.Object, error) {
		in.(*clusterv1alpha1.ResourceReport).Labels[key] = value
		return in, nil
	})
}

// list lists the reports of s at key.
func list(t *testing.T, s *storage.Storage, key string, o apistorage.ListOptions) (*clusterv1alpha1.ResourceReportList, error) {
	t.Helper()
	l := &clusterv1alpha1.ResourceReportList{}
	return l, s.GetList(t.Context(), key, o, l)
}

// names returns the namespace and name of each report of l.
func names(l *clusterv1alpha1.ResourceReportList) []string {
	n := make([]string, 0, len(l.Items))
	for _, r := range l.Items {
		n = append(n, r.Namespace+"/"+r.Name)
	}
	return n
}

// watchAt opens a watch of s at key, which ends with the test.
func watchAt(t *testing.T, s *storage.Storage, key string, o apistorage.ListOptions) watch.Interface {
	t.Helper()
	w, err := s.Watch(t.Context(), key, o)
	require.NoError(t, err)
	t.Cleanup(w.Stop)
	return w
}

// next returns the next event of w, and fails when none comes within wait or the watch ends.
func next(t *testing.T, w watch.Interface) watch.Event {
	t.Helper()
	select {
	case e, ok := <-w.ResultChan():
		require.True(t, ok, "the watch ended")
		return e
	case <-time.After(wait):
		require.FailNow(t, "no event came")
		return watch.Event{}
	}
}

// nothing fails when w sends an event within quiet.
func nothing(t *testing.T, w watch.Interface) {
	t.Helper()
	select {
	case e, ok := <-w.ResultChan():
		require.False(t, ok, "an event came: %s", describe(e))
		require.FailNow(t, "the watch ended")
	case <-time.After(quiet):
	}
}

// rest returns the events of w until it ends, and fails when it doesn't end within wait.
func rest(t *testing.T, w watch.Interface) []watch.Event {
	t.Helper()
	var events []watch.Event
	timeout := time.After(wait)
	for {
		select {
		case e, ok := <-w.ResultChan():
			if !ok {
				return events
			}
			events = append(events, e)
		case <-timeout:
			require.FailNow(t, "the watch didn't end")
		}
	}
}

// describe names an event as the tests compare it: its type and its object's namespace and name, or a bookmark's
// version.
func describe(e watch.Event) string {
	if e.Type == watch.Error {
		return fmt.Sprintf("ERROR %v", apierrors.FromObject(e.Object))
	}
	m, err := meta.Accessor(e.Object)
	switch {
	case err != nil:
		return fmt.Sprintf("%s %T", e.Type, e.Object)
	case e.Type == watch.Bookmark:
		return "BOOKMARK " + m.GetResourceVersion()
	case m.GetNamespace() == "":
		return string(e.Type) + " " + m.GetName()
	}
	return string(e.Type) + " " + m.GetNamespace() + "/" + m.GetName()
}

// versionOf returns the resource version of obj as a number.
func versionOf(t *testing.T, obj runtime.Object) uint64 {
	t.Helper()
	m, err := meta.Accessor(obj)
	require.NoError(t, err)
	return parse(t, m.GetResourceVersion())
}

// parse returns the resource version rv as a number.
func parse(t *testing.T, rv string) uint64 {
	t.Helper()
	v, err := strconv.ParseUint(rv, 10, 64)
	require.NoError(t, err)
	return v
}

// errorOf returns the error that an ERROR event reports.
func errorOf(t *testing.T, e watch.Event) error {
	t.Helper()
	require.Equal(t, watch.Error, e.Type, describe(e))
	return apierrors.FromObject(e.Object)
}

func TestCreateAndGet(t *testing.T) {
	s := newReports(store.NewMemory(opts))
	out := create(t, s, report(teamA, shop, shop))
	require.NotEmpty(t, out.ResourceVersion)
	require.Equal(t, shop, out.Scope.Name)
	require.Equal(t, out, get(t, s, reportKey(teamA, shop)))

	err := s.Create(t.Context(), reportKey(teamA, shop), report(teamA, shop, shop), &clusterv1alpha1.ResourceReport{}, 0)
	require.True(t, apistorage.IsExist(err), err)
	withVersion := report(teamA, cart, cart)
	withVersion.ResourceVersion = out.ResourceVersion
	err = s.Create(t.Context(), reportKey(teamA, cart), withVersion, &clusterv1alpha1.ResourceReport{}, 0)
	require.ErrorIs(t, err, apistorage.ErrResourceVersionSetOnCreate)
	require.Error(t, s.Create(t.Context(), reportKey(teamA, cart), report(teamA, cart, cart), nil, 60),
		"a store keeps no object for a time only")

	err = s.Get(t.Context(), reportKey(teamA, cart), apistorage.GetOptions{}, &clusterv1alpha1.ResourceReport{})
	require.True(t, apistorage.IsNotFound(err), err)
	zeroed := report(teamA, cart, cart)
	require.NoError(t, s.Get(t.Context(), reportKey(teamA, cart), apistorage.GetOptions{IgnoreNotFound: true}, zeroed))
	require.Equal(t, &clusterv1alpha1.ResourceReport{}, zeroed)

	require.Error(t, s.Get(t.Context(), "/"+group+"/clusterresourcereports/"+shop, apistorage.GetOptions{},
		&clusterv1alpha1.ResourceReport{}), "a key of another resource")
}

func TestGetListSelectsAndPages(t *testing.T) {
	s := newReports(store.NewMemory(opts))
	var last *clusterv1alpha1.ResourceReport
	for _, r := range []*clusterv1alpha1.ResourceReport{
		report(teamA, shop, shop), report(teamA, cart, cart),
		report(teamB, shop, shop), report(teamB, cart, cart), report(teamB, "web", shop),
	} {
		last = create(t, s, r)
	}
	listed := func(key string, p apistorage.SelectionPredicate, recursive bool) *clusterv1alpha1.ResourceReportList {
		t.Helper()
		l, err := list(t, s, key, apistorage.ListOptions{Predicate: p, Recursive: recursive})
		require.NoError(t, err)
		return l
	}

	aCart, aShop, bCart, bShop, bWeb := teamA+"/"+cart, teamA+"/"+shop, teamB+"/"+cart, teamB+"/"+shop, teamB+"/web"
	all := listed(reportsPrefix, everything, true)
	require.Equal(t, []string{aCart, aShop, bCart, bShop, bWeb}, names(all))
	require.GreaterOrEqual(t, parse(t, all.ResourceVersion), versionOf(t, last), "a list's version is at least the last write's")
	require.Equal(t, []string{aCart, aShop}, names(listed(reportsPrefix+"/"+teamA, everything, true)))
	shops := everything
	shops.Label = labels.SelectorFromSet(labels.Set{appLabel: shop})
	require.Equal(t, []string{aShop, bShop, bWeb}, names(listed(reportsPrefix, shops, true)))
	named := everything
	named.Field = fields.OneTermEqualSelector("metadata.name", shop)
	require.Equal(t, []string{aShop, bShop}, names(listed(reportsPrefix, named, true)))

	one := listed(reportKey(teamA, shop), everything, false)
	require.Equal(t, []string{aShop}, names(one))
	require.GreaterOrEqual(t, parse(t, one.ResourceVersion), versionOf(t, last))
	require.Empty(t, listed(reportKey(teamA, "web"), everything, false).Items)

	paged := everything
	paged.Limit = 2
	var pages [][]string
	var versions []string
	for {
		l := listed(reportsPrefix, paged, true)
		pages = append(pages, names(l))
		versions = append(versions, l.ResourceVersion)
		if l.Continue == "" {
			break
		}
		paged.Continue = l.Continue
	}
	require.Equal(t, [][]string{{aCart, aShop}, {bCart, bShop}, {bWeb}}, pages)
	require.Equal(t, []string{versions[0], versions[0], versions[0]}, versions, "the pages of a list share its version")
}

func TestReadsCheckTheVersionAsked(t *testing.T) {
	mem := store.NewMemory(opts)
	s := newReports(mem)
	first := create(t, s, report(teamA, shop, shop))
	create(t, s, report(teamA, cart, cart))
	current, err := mem.CurrentVersion(t.Context())
	require.NoError(t, err)
	now, ahead := strconv.FormatUint(current, 10), strconv.FormatUint(current+1000, 10)

	err = s.Get(t.Context(), reportKey(teamA, shop), apistorage.GetOptions{ResourceVersion: ahead}, &clusterv1alpha1.ResourceReport{})
	require.True(t, apistorage.IsTooLargeResourceVersion(err), err)
	require.NoError(t, s.Get(t.Context(), reportKey(teamA, shop), apistorage.GetOptions{ResourceVersion: first.ResourceVersion},
		&clusterv1alpha1.ResourceReport{}), "not older than an earlier version")

	_, err = list(t, s, reportsPrefix, apistorage.ListOptions{ResourceVersion: ahead, Predicate: everything, Recursive: true})
	require.True(t, apistorage.IsTooLargeResourceVersion(err), err)
	_, err = list(t, s, reportKey(teamA, shop), apistorage.ListOptions{ResourceVersion: ahead, Predicate: everything})
	require.True(t, apistorage.IsTooLargeResourceVersion(err), err)
	l, err := list(t, s, reportsPrefix, apistorage.ListOptions{ResourceVersion: first.ResourceVersion, Predicate: everything, Recursive: true})
	require.NoError(t, err)
	require.Equal(t, now, l.ResourceVersion, "not older than an earlier version: the newest")

	exactly := func(rv string) apistorage.ListOptions {
		return apistorage.ListOptions{
			ResourceVersion: rv, ResourceVersionMatch: metav1.ResourceVersionMatchExact, Predicate: everything, Recursive: true,
		}
	}
	l, err = list(t, s, reportsPrefix, exactly(now))
	require.NoError(t, err)
	require.Equal(t, now, l.ResourceVersion)
	_, err = list(t, s, reportsPrefix, exactly(first.ResourceVersion))
	require.True(t, apierrors.IsResourceExpired(err), err)
	paged := everything
	paged.Limit = 1
	_, err = list(t, s, reportsPrefix, apistorage.ListOptions{ResourceVersion: first.ResourceVersion, Predicate: paged, Recursive: true})
	require.True(t, apierrors.IsResourceExpired(err), "a page at a version is a list at exactly that version: %v", err)

	l, err = list(t, s, reportsPrefix, apistorage.ListOptions{Predicate: paged, Recursive: true})
	require.NoError(t, err)
	paged.Continue = l.Continue
	_, err = list(t, s, reportsPrefix, apistorage.ListOptions{ResourceVersion: now, Predicate: paged, Recursive: true})
	require.True(t, apierrors.IsBadRequest(err), "a version beside a continue token: %v", err)

	w := watchAt(t, s, reportsPrefix, apistorage.ListOptions{
		ResourceVersion: ahead, Predicate: withBookmarks, Recursive: true, SendInitialEvents: ptr.To(true),
	})
	require.True(t, apistorage.IsTooLargeResourceVersion(errorOf(t, next(t, w))))
	require.Empty(t, rest(t, w))
}

func TestGuaranteedUpdateRetriesOnConflict(t *testing.T) {
	s := newReports(store.NewMemory(opts))
	create(t, s, report(teamA, shop, shop))
	calls := 0
	out := &clusterv1alpha1.ResourceReport{}
	require.NoError(t, s.GuaranteedUpdate(t.Context(), reportKey(teamA, shop), out, false, nil,
		apistorage.SimpleUpdate(func(in runtime.Object) (runtime.Object, error) {
			calls++
			r := in.(*clusterv1alpha1.ResourceReport)
			if calls == 1 {
				// Another writer updates the report between this call's read and its write.
				relabel(t, s, teamA, shop, "by", "another")
			} else {
				require.Equal(t, "another", r.Labels["by"], "the second call sees the other writer's update")
			}
			r.Labels["and"] = "this"
			return r, nil
		}), nil))
	require.Equal(t, 2, calls)
	require.Equal(t, map[string]string{appLabel: shop, "by": "another", "and": "this"}, out.Labels)
	require.Equal(t, out, get(t, s, reportKey(teamA, shop)))
}

func TestAnUpdateThatChangesNothingWritesNothing(t *testing.T) {
	mem := store.NewMemory(opts)
	s := newReports(mem)
	created := create(t, s, report(teamA, shop, shop))
	before, err := mem.CurrentVersion(t.Context())
	require.NoError(t, err)
	w := watchAt(t, s, reportsPrefix, apistorage.ListOptions{ResourceVersion: created.ResourceVersion, Predicate: everything, Recursive: true})

	out := &clusterv1alpha1.ResourceReport{}
	require.NoError(t, s.GuaranteedUpdate(t.Context(), reportKey(teamA, shop), out, false, nil,
		apistorage.SimpleUpdate(func(in runtime.Object) (runtime.Object, error) { return in, nil }), nil))
	require.Equal(t, created, out)
	after, err := mem.CurrentVersion(t.Context())
	require.NoError(t, err)
	require.Equal(t, before, after, "the store wrote")
	nothing(t, w)
}

func TestGuaranteedUpdateCreatesWhenTheRegistryAllows(t *testing.T) {
	s := newReports(store.NewMemory(opts))
	out := &clusterv1alpha1.ResourceReport{}
	require.NoError(t, s.GuaranteedUpdate(t.Context(), reportKey(teamB, shop), out, true, nil,
		func(in runtime.Object, res apistorage.ResponseMeta) (runtime.Object, *uint64, error) {
			require.Equal(t, &clusterv1alpha1.ResourceReport{}, in, "an empty object")
			require.Zero(t, res.ResourceVersion)
			return report(teamB, shop, shop), nil, nil
		}, nil))
	require.NotEmpty(t, out.ResourceVersion)
	require.Equal(t, out, get(t, s, reportKey(teamB, shop)))

	err := s.GuaranteedUpdate(t.Context(), reportKey(teamA, cart), &clusterv1alpha1.ResourceReport{}, false, nil,
		apistorage.SimpleUpdate(func(in runtime.Object) (runtime.Object, error) {
			require.FailNow(t, "an update of a missing object")
			return in, nil
		}), nil)
	require.True(t, apistorage.IsNotFound(err), err)
}

func TestAnObjectPastTheLimitIsNotStored(t *testing.T) {
	const limit = 1 << 10
	s := newEvidences(store.NewMemory(opts), limit)
	large := evidence("large", workloads)
	large.Data.Raw = []byte(`{"blob":"` + strings.Repeat("x", limit) + `"}`)
	err := s.Create(t.Context(), evidencesPrefix+"/large", large, &clusterv1alpha1.SpokeEvidence{}, 0)
	require.True(t, apierrors.IsRequestEntityTooLargeError(err), "%v", err)
	require.ErrorContains(t, err, "limit is 1024")
	err = s.Get(t.Context(), evidencesPrefix+"/large", apistorage.GetOptions{}, &clusterv1alpha1.SpokeEvidence{})
	require.True(t, apistorage.IsNotFound(err), err)

	small := &clusterv1alpha1.SpokeEvidence{}
	require.NoError(t, s.Create(t.Context(), evidencesPrefix+"/small", evidence("small", workloads), small, 0))
	err = s.GuaranteedUpdate(t.Context(), evidencesPrefix+"/small", &clusterv1alpha1.SpokeEvidence{}, false, nil,
		apistorage.SimpleUpdate(func(in runtime.Object) (runtime.Object, error) {
			in.(*clusterv1alpha1.SpokeEvidence).Data = large.Data
			return in, nil
		}), nil)
	require.True(t, apierrors.IsRequestEntityTooLargeError(err), "%v", err)
	require.ErrorContains(t, err, "limit is 1024")
	got := &clusterv1alpha1.SpokeEvidence{}
	require.NoError(t, s.Get(t.Context(), evidencesPrefix+"/small", apistorage.GetOptions{}, got))
	require.Equal(t, small, got)
}

func TestPreconditionsGuardUpdateAndDelete(t *testing.T) {
	mem := store.NewMemory(opts)
	s := newReports(mem)
	created := create(t, s, report(teamA, shop, shop))
	key := reportKey(teamA, shop)
	for _, p := range []*apistorage.Preconditions{
		apistorage.NewUIDPreconditions("another"), {ResourceVersion: ptr.To("1")},
	} {
		err := s.GuaranteedUpdate(t.Context(), key, &clusterv1alpha1.ResourceReport{}, false, p, setLabel("changed", "yes"), nil)
		require.True(t, apistorage.IsInvalidObj(err), err)
		err = s.Delete(t.Context(), key, &clusterv1alpha1.ResourceReport{}, p, apistorage.ValidateAllObjectFunc, nil,
			apistorage.DeleteOptions{})
		require.True(t, apistorage.IsInvalidObj(err), err)
	}
	refused := errors.New("refused")
	err := s.Delete(t.Context(), key, &clusterv1alpha1.ResourceReport{}, nil,
		func(context.Context, runtime.Object) error { return refused }, nil, apistorage.DeleteOptions{})
	require.ErrorIs(t, err, refused)
	require.Equal(t, created, get(t, s, reportKey(teamA, shop)), "nothing changed")

	out := &clusterv1alpha1.ResourceReport{}
	require.NoError(t, s.Delete(t.Context(), key, out, apistorage.NewUIDPreconditions(string(created.UID)),
		apistorage.ValidateAllObjectFunc, nil, apistorage.DeleteOptions{}))
	deleted, err := mem.CurrentVersion(t.Context())
	require.NoError(t, err)
	require.Equal(t, deleted, versionOf(t, out), "the object at the deletion's version")
	require.Greater(t, deleted, versionOf(t, created))
	require.Equal(t, created.Labels, out.Labels)
	err = s.Get(t.Context(), key, apistorage.GetOptions{}, &clusterv1alpha1.ResourceReport{})
	require.True(t, apistorage.IsNotFound(err), err)
}

func TestACorruptObjectFailsReadsAndIsDeletedOnlyUnsafely(t *testing.T) {
	mem := store.NewMemory(opts)
	s := newReports(mem)
	create(t, s, report(teamA, shop, shop))
	broken := store.Key{Resource: reports, Namespace: teamA, Name: cart}
	_, err := mem.Create(t.Context(), store.Object{Key: broken, Data: []byte("{not json")})
	require.NoError(t, err)

	err = s.Get(t.Context(), reportKey(teamA, cart), apistorage.GetOptions{}, &clusterv1alpha1.ResourceReport{})
	require.True(t, apistorage.IsCorruptObject(err), err)
	_, err = list(t, s, reportsPrefix, apistorage.ListOptions{Predicate: everything, Recursive: true})
	require.True(t, apistorage.IsCorruptObject(err), err)
	err = s.Delete(t.Context(), reportKey(teamA, cart), &clusterv1alpha1.ResourceReport{}, nil,
		apistorage.ValidateAllObjectFunc, nil, apistorage.DeleteOptions{})
	require.True(t, apistorage.IsCorruptObject(err), err)

	unsafe := apistorage.DeleteOptions{ExpectTransformOrDecodeError: true}
	err = s.Delete(t.Context(), reportKey(teamA, shop), &clusterv1alpha1.ResourceReport{}, nil,
		apistorage.ValidateAllObjectFunc, nil, unsafe)
	require.True(t, apistorage.IsInvalidObj(err), "an object that decodes is no case for an unsafe deletion: %v", err)
	get(t, s, reportKey(teamA, shop))
	refused := errors.New("a dry run")
	err = s.Delete(t.Context(), reportKey(teamA, cart), &clusterv1alpha1.ResourceReport{}, nil,
		func(context.Context, runtime.Object) error { return refused }, nil, unsafe)
	require.ErrorIs(t, err, refused, "an unsafe deletion is validated too")
	require.NoError(t, s.Delete(t.Context(), reportKey(teamA, cart), &clusterv1alpha1.ResourceReport{}, nil,
		apistorage.ValidateAllObjectFunc, nil, unsafe))
	_, err = mem.Get(t.Context(), broken)
	require.ErrorIs(t, err, store.ErrNotFound)
}

func TestWatchSendsTheStateFirstForVersionZeroOrNone(t *testing.T) {
	for _, rv := range []string{"", "0"} {
		t.Run(fmt.Sprintf("resource version %q", rv), func(t *testing.T) {
			s := newReports(store.NewMemory(opts))
			create(t, s, report(teamA, shop, shop))
			create(t, s, report(teamA, cart, cart))
			relabel(t, s, teamA, shop, "changed", "yes")
			w := watchAt(t, s, reportsPrefix, apistorage.ListOptions{ResourceVersion: rv, Predicate: withBookmarks, Recursive: true})

			require.Equal(t, "ADDED team-a/cart", describe(next(t, w)))
			e := next(t, w)
			require.Equal(t, "ADDED team-a/shop", describe(e), "the state, not the changes that made it")
			require.Equal(t, "yes", e.Object.(*clusterv1alpha1.ResourceReport).Labels["changed"])
			create(t, s, report(teamB, shop, shop))
			require.Equal(t, "ADDED team-b/shop", describe(next(t, w)))
			nothing(t, w)
		})
	}
}

func TestWatchWithSendInitialEventsEndsTheStateWithABookmark(t *testing.T) {
	mem := store.NewMemory(opts)
	s := newReports(mem)
	create(t, s, report(teamA, shop, shop))
	create(t, s, report(teamA, cart, cart))
	listed, err := mem.CurrentVersion(t.Context())
	require.NoError(t, err)
	w := watchAt(t, s, reportsPrefix, apistorage.ListOptions{Predicate: withBookmarks, Recursive: true, SendInitialEvents: ptr.To(true)})

	require.Equal(t, "ADDED team-a/cart", describe(next(t, w)))
	require.Equal(t, "ADDED team-a/shop", describe(next(t, w)))
	e := next(t, w)
	require.Equal(t, fmt.Sprintf("BOOKMARK %d", listed), describe(e))
	m, err := meta.Accessor(e.Object)
	require.NoError(t, err)
	require.Equal(t, map[string]string{metav1.InitialEventsAnnotationKey: "true"}, m.GetAnnotations())
	create(t, s, report(teamB, shop, shop))
	require.Equal(t, "ADDED team-b/shop", describe(next(t, w)))

	without := watchAt(t, s, reportsPrefix, apistorage.ListOptions{Predicate: withBookmarks, Recursive: true, SendInitialEvents: ptr.To(false)})
	create(t, s, report(teamB, cart, cart))
	require.Equal(t, "ADDED team-b/cart", describe(next(t, without)), "only the later changes")
}

func TestWatchFromAVersionSendsWhatCameAfter(t *testing.T) {
	s := newReports(store.NewMemory(opts))
	create(t, s, report(teamA, shop, shop))
	second := create(t, s, report(teamA, cart, cart))
	create(t, s, report(teamB, shop, shop))
	fromSecond := watchAt(t, s, reportsPrefix, apistorage.ListOptions{ResourceVersion: second.ResourceVersion, Predicate: everything, Recursive: true})
	fromZero := watchAt(t, s, reportsPrefix, apistorage.ListOptions{
		ResourceVersion: "0", Predicate: everything, Recursive: true, SendInitialEvents: ptr.To(false),
	})

	require.Equal(t, "ADDED team-b/shop", describe(next(t, fromSecond)))
	create(t, s, report(teamB, cart, cart))
	require.Equal(t, "ADDED team-b/cart", describe(next(t, fromSecond)), "the third alone came before")
	require.Equal(t, "ADDED team-b/cart", describe(next(t, fromZero)), "none of the earlier changes came before")
}

func TestAWatchOfOneObjectSendsOnlyItsChanges(t *testing.T) {
	s := newReports(store.NewMemory(opts))
	create(t, s, report(teamA, shop, shop))
	create(t, s, report(teamA, cart, cart))
	// The registry's predicate would name the object too: this one doesn't, so that the key alone selects.
	w := watchAt(t, s, reportKey(teamA, shop), apistorage.ListOptions{Predicate: everything})

	require.Equal(t, "ADDED team-a/shop", describe(next(t, w)))
	relabel(t, s, teamA, cart, "changed", "yes")
	relabel(t, s, teamA, shop, "changed", "yes")
	require.Equal(t, "MODIFIED team-a/shop", describe(next(t, w)))
	create(t, s, report(teamB, shop, shop))
	nothing(t, w)
}

func TestWatchFollowsAFieldSelectorAcrossChanges(t *testing.T) {
	s := newEvidences(store.NewMemory(opts), 0)
	fromWorkloads := apistorage.SelectionPredicate{
		Label: labels.Everything(),
		Field: fields.OneTermEqualSelector("source", workloads),
		GetAttrs: func(obj runtime.Object) (labels.Set, fields.Set, error) {
			l, f, err := apistorage.DefaultClusterScopedAttr(obj)
			if err == nil {
				f["source"] = obj.(*clusterv1alpha1.SpokeEvidence).Source
			}
			return l, f, err
		},
	}
	w := watchAt(t, s, evidencesPrefix, apistorage.ListOptions{Predicate: fromWorkloads, Recursive: true, SendInitialEvents: ptr.To(false)})
	key := evidencesPrefix + "/" + shop
	// update changes the record with change, and returns it as stored.
	update := func(change func(*clusterv1alpha1.SpokeEvidence)) *clusterv1alpha1.SpokeEvidence {
		t.Helper()
		out := &clusterv1alpha1.SpokeEvidence{}
		require.NoError(t, s.GuaranteedUpdate(t.Context(), key, out, false, nil,
			apistorage.SimpleUpdate(func(in runtime.Object) (runtime.Object, error) {
				change(in.(*clusterv1alpha1.SpokeEvidence))
				return in, nil
			}), nil))
		return out
	}
	setSource := func(source string) func(*clusterv1alpha1.SpokeEvidence) {
		return func(e *clusterv1alpha1.SpokeEvidence) { e.Source = source }
	}

	require.NoError(t, s.Create(t.Context(), key, evidence(shop, workloads), nil, 0))
	require.Equal(t, "ADDED shop", describe(next(t, w)))
	update(func(e *clusterv1alpha1.SpokeEvidence) { e.Data.Raw = []byte(`{"packages":["openssl"]}`) })
	require.Equal(t, "MODIFIED shop", describe(next(t, w)))

	moved := update(setSource("scanner"))
	e := next(t, w)
	require.Equal(t, "DELETED shop", describe(e))
	require.Equal(t, workloads, e.Object.(*clusterv1alpha1.SpokeEvidence).Source, "the object before the change")
	require.Equal(t, moved.ResourceVersion, e.Object.(*clusterv1alpha1.SpokeEvidence).ResourceVersion, "at the change's version")

	update(setSource("other")) // out of the selection before and after: nothing
	update(setSource(workloads))
	e = next(t, w)
	require.Equal(t, "ADDED shop", describe(e))
	require.Equal(t, workloads, e.Object.(*clusterv1alpha1.SpokeEvidence).Source)
	require.NoError(t, s.Delete(t.Context(), key, &clusterv1alpha1.SpokeEvidence{}, nil, apistorage.ValidateAllObjectFunc, nil,
		apistorage.DeleteOptions{}))
	require.Equal(t, "DELETED shop", describe(next(t, w)))

	require.NoError(t, s.Create(t.Context(), evidencesPrefix+"/"+cart, evidence(cart, "scanner"), nil, 0))
	require.NoError(t, s.Create(t.Context(), key, evidence(shop, workloads), nil, 0))
	withState := fromWorkloads
	withState.AllowWatchBookmarks = true
	state := watchAt(t, s, evidencesPrefix, apistorage.ListOptions{Predicate: withState, Recursive: true, SendInitialEvents: ptr.To(true)})
	require.Equal(t, "ADDED shop", describe(next(t, state)), "the state goes through the predicate too")
	require.Equal(t, watch.Bookmark, next(t, state).Type)
}

func TestAnExpiredVersionIsGone(t *testing.T) {
	earlier := newReports(store.NewMemory(opts))
	create(t, earlier, report(teamA, shop, shop))
	create(t, earlier, report(teamA, cart, cart))
	paged := everything
	paged.Limit = 1
	page, err := list(t, earlier, reportsPrefix, apistorage.ListOptions{Predicate: paged, Recursive: true})
	require.NoError(t, err)
	require.NotEmpty(t, page.Continue)
	// Versions follow the clock: the store below starts past every version of the earlier one, as a store does that
	// starts again on wiped data.
	time.Sleep(time.Millisecond)

	s := newReports(store.NewMemory(opts))
	first := create(t, s, report(teamB, shop, shop))
	for i := range 149 {
		relabel(t, s, teamB, shop, "write", strconv.Itoa(i))
	}
	w := watchAt(t, s, reportsPrefix, apistorage.ListOptions{ResourceVersion: first.ResourceVersion, Predicate: everything, Recursive: true})
	require.True(t, apierrors.IsResourceExpired(errorOf(t, next(t, w))))
	require.Empty(t, rest(t, w))

	paged.Continue = page.Continue
	_, err = list(t, s, reportsPrefix, apistorage.ListOptions{Predicate: paged, Recursive: true})
	require.True(t, apierrors.IsResourceExpired(err), err)
}

func TestABookmarkNeverPassesAnUnsentEvent(t *testing.T) {
	storage.SetBookmarkInterval(t, time.Millisecond)
	// A buffer above the 500 writes: the watch takes them all however far behind it falls, so that bookmarks come
	// while events wait in it, and no closed watch cuts the test short.
	s := newReports(store.NewMemory(store.Options{History: 100, Buffer: 1000}))
	w := watchAt(t, s, reportsPrefix, apistorage.ListOptions{Predicate: withBookmarks, Recursive: true, SendInitialEvents: ptr.To(false)})
	// The writes come in bursts, and the reader pauses now and then: events wait in the store's channel while ticks
	// fall due, and the watch catches up between bursts.
	written := make(chan error, 1)
	go func() {
		for i := range 500 {
			r := report(teamA, fmt.Sprintf("shop-%03d", i), shop)
			if err := s.Create(t.Context(), reportKey(r.Namespace, r.Name), r, nil, 0); err != nil {
				written <- err
				return
			}
			if i%50 == 49 {
				time.Sleep(2 * time.Millisecond)
			}
		}
		written <- nil
	}()

	var event, bookmark uint64 // the versions of the last event and of the last bookmark
	bookmarks := 0
	for added := 0; added < 500; {
		e := next(t, w)
		v := versionOf(t, e.Object)
		switch e.Type {
		case watch.Bookmark:
			require.GreaterOrEqual(t, v, event, "a bookmark behind the event before it")
			bookmark = v
			bookmarks++
		case watch.Added:
			require.Greater(t, v, bookmark, "an event at or below the bookmark before it: a client that resumed there would miss it")
			event = v
			if added++; added%50 == 0 {
				time.Sleep(2 * time.Millisecond)
			}
		default:
			require.FailNow(t, "an unexpected event", describe(e))
		}
	}
	require.NoError(t, <-written)
	require.Positive(t, bookmarks, "no bookmark came among the events")
	t.Logf("%d bookmarks among 500 events", bookmarks)
}

func TestAWatchThatTheStoreClosedGetsNoBookmark(t *testing.T) {
	storage.SetBookmarkInterval(t, time.Millisecond)
	// Once the test reads again, the watch takes a due tick or a waiting event at random: the runs catch nearly always
	// a watch that sends a bookmark after the store closed it.
	for range 20 {
		s := newReports(store.NewMemory(store.Options{History: 100, Buffer: 1}))
		w := watchAt(t, s, reportsPrefix, apistorage.ListOptions{Predicate: withBookmarks, Recursive: true, SendInitialEvents: ptr.To(false)})
		versions := make([]uint64, 0, 5)
		for i := range cap(versions) {
			versions = append(versions, versionOf(t, create(t, s, report(teamA, fmt.Sprintf("shop-%d", i), shop))))
		}
		// Unread, the watch holds an event or a bookmark, and its buffer one event: the store closed it and dropped
		// the rest. A tick is due when the test reads.
		time.Sleep(10 * time.Millisecond)

		events := rest(t, w)
		added := 0
		for _, e := range events {
			switch e.Type {
			case watch.Added:
				added++
			case watch.Bookmark:
				require.Less(t, added, len(versions), "a bookmark after every event")
				require.Less(t, versionOf(t, e.Object), versions[added], "a bookmark at or past a change that the watch didn't send")
			default:
				require.FailNow(t, "an unexpected event", describe(e))
			}
		}
		require.Less(t, added, len(versions), "the store closed the watch")
	}
}

func TestStopAndTheContextEndTheWatch(t *testing.T) {
	s := newReports(store.NewMemory(opts))
	create(t, s, report(teamA, shop, shop))
	create(t, s, report(teamA, cart, cart))
	// Each watch starts with the state, which nobody reads: it waits to send it when it is told to end, and must end
	// without the reader's help, its channel closed and empty when the test reads it.
	o := apistorage.ListOptions{Predicate: everything, Recursive: true}
	ended := func(w watch.Interface) {
		t.Helper()
		time.Sleep(quiet)
		select {
		case e, ok := <-w.ResultChan():
			require.False(t, ok, "an event after the watch was told to end: %s", describe(e))
		default:
			require.FailNow(t, "the watch didn't end")
		}
	}

	w, err := s.Watch(t.Context(), reportsPrefix, o)
	require.NoError(t, err)
	w.Stop()
	ended(w)

	ctx, cancel := context.WithCancel(t.Context())
	w, err = s.Watch(ctx, reportsPrefix, o)
	require.NoError(t, err)
	cancel()
	ended(w)
}

// budgetedStore records the byte budget of each list that reaches it, and lists the store in it under that budget
// divided by scale, so that small objects come in the pages that bulky ones would.
type budgetedStore struct {
	store.Store
	scale   int64
	mu      sync.Mutex
	budgets []int64
}

func (b *budgetedStore) List(ctx context.Context, resource schema.GroupResource, o store.ListOptions) (store.ListResult, error) {
	b.mu.Lock()
	b.budgets = append(b.budgets, o.MaxBytes)
	b.mu.Unlock()
	o.MaxBytes /= b.scale
	return b.Store.List(ctx, resource, o)
}

// lists returns the byte budgets of the lists since it was last called.
func (b *budgetedStore) lists() []int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	budgets := b.budgets
	b.budgets = nil
	return budgets
}

func TestBulkyObjectsAreReadInPagesBoundedInBytes(t *testing.T) {
	mem := store.NewMemory(opts)
	bs := &budgetedStore{Store: mem, scale: 1}
	s := newEvidences(bs, 0)
	for _, name := range []string{"a", "b", "c"} {
		require.NoError(t, s.Create(t.Context(), evidencesPrefix+"/"+name, evidence(name, workloads), nil, 0))
	}
	// The three records are of one size. The store sees the storage's budget scaled down to two and a half of them, as
	// if they were records of 1.6 MiB under 4 MiB: a page holds two.
	stored, err := mem.Get(t.Context(), store.Key{Resource: evidences, Name: "a"})
	require.NoError(t, err)
	const budget = 4 << 20
	bs.scale = budget / (int64(len(stored.Data)) * 5 / 2)
	onePage, twoPages := []int64{budget}, []int64{budget, budget}
	namesOf := func(l *clusterv1alpha1.SpokeEvidenceList) []string {
		n := make([]string, 0, len(l.Items))
		for _, e := range l.Items {
			n = append(n, e.Name)
		}
		return n
	}

	whole := &clusterv1alpha1.SpokeEvidenceList{}
	err = s.GetList(t.Context(), evidencesPrefix, apistorage.ListOptions{Predicate: everything, Recursive: true}, whole)
	require.True(t, apierrors.IsResourceExpired(err), "a list without a limit that one page doesn't hold: %v", err)
	require.Contains(t, err.Error(), "ask for pages with limit")
	require.Equal(t, onePage, bs.lists(), "refused after the first page, before the rest is read")

	paged := everything
	paged.Limit = 10
	first := &clusterv1alpha1.SpokeEvidenceList{}
	require.NoError(t, s.GetList(t.Context(), evidencesPrefix, apistorage.ListOptions{Predicate: paged, Recursive: true}, first))
	require.Equal(t, []string{"a", "b"}, namesOf(first), "a page ends at the budget, before its limit")
	require.NotEmpty(t, first.Continue)
	paged.Continue = first.Continue
	second := &clusterv1alpha1.SpokeEvidenceList{}
	require.NoError(t, s.GetList(t.Context(), evidencesPrefix, apistorage.ListOptions{Predicate: paged, Recursive: true}, second))
	require.Equal(t, []string{"c"}, namesOf(second))
	require.Empty(t, second.Continue)
	require.Equal(t, twoPages, bs.lists())

	listed, err := bs.CurrentVersion(t.Context())
	require.NoError(t, err)
	w := watchAt(t, s, evidencesPrefix, apistorage.ListOptions{Predicate: withBookmarks, Recursive: true, SendInitialEvents: ptr.To(true)})
	for _, name := range []string{"a", "b", "c"} {
		require.Equal(t, "ADDED "+name, describe(next(t, w)), "each object of the state once, in order")
	}
	e := next(t, w)
	require.Equal(t, fmt.Sprintf("BOOKMARK %d", listed), describe(e), "the end of the state, at the first page's version")
	end, err := apistorage.HasInitialEventsEndBookmarkAnnotation(e.Object)
	require.NoError(t, err)
	require.True(t, end)
	require.Equal(t, twoPages, bs.lists(), "the state, read in two pages")

	require.NoError(t, s.Delete(t.Context(), evidencesPrefix+"/c", &clusterv1alpha1.SpokeEvidence{}, nil,
		apistorage.ValidateAllObjectFunc, nil, apistorage.DeleteOptions{}))
	require.NoError(t, s.GetList(t.Context(), evidencesPrefix, apistorage.ListOptions{Predicate: everything, Recursive: true}, whole))
	require.Equal(t, []string{"a", "b"}, namesOf(whole), "a list without a limit that one page holds comes whole")
	require.Empty(t, whole.Continue)
	require.Equal(t, onePage, bs.lists())
}

// A watch's state is read page by page while writes go on: an object that a later page shows at a version above the
// state's is left out of the state, and the store's watch from the state's version sends its changes, in order.
func TestAWatchsStateLeavesOutWhatChangedAfterItsVersion(t *testing.T) {
	mem := store.NewMemory(opts)
	bs := &budgetedStore{Store: mem, scale: 1}
	s := newEvidences(bs, 0)
	for _, name := range []string{"a", "b", "c"} {
		require.NoError(t, s.Create(t.Context(), evidencesPrefix+"/"+name, evidence(name, workloads), nil, 0))
	}
	// One record a page: the store sees the storage's budget scaled down to one and a half of them.
	stored, err := mem.Get(t.Context(), store.Key{Resource: evidences, Name: "a"})
	require.NoError(t, err)
	bs.scale = (32 << 20) / (int64(len(stored.Data)) * 3 / 2)
	listed, err := mem.CurrentVersion(t.Context())
	require.NoError(t, err)
	// setSource changes c's source, and returns c as stored.
	setSource := func(source string) *clusterv1alpha1.SpokeEvidence {
		t.Helper()
		out := &clusterv1alpha1.SpokeEvidence{}
		require.NoError(t, s.GuaranteedUpdate(t.Context(), evidencesPrefix+"/c", out, false, nil,
			apistorage.SimpleUpdate(func(in runtime.Object) (runtime.Object, error) {
				in.(*clusterv1alpha1.SpokeEvidence).Source = source
				return in, nil
			}), nil))
		return out
	}

	w := watchAt(t, s, evidencesPrefix, apistorage.ListOptions{Predicate: withBookmarks, Recursive: true, SendInitialEvents: ptr.To(true)})
	// The watch has read its first page, and waits to send it: c changes twice before its page is read.
	changes := []*clusterv1alpha1.SpokeEvidence{setSource("first"), setSource("second")}
	for _, want := range []string{"ADDED a", "ADDED b", fmt.Sprintf("BOOKMARK %d", listed)} {
		require.Equal(t, want, describe(next(t, w)))
	}
	for _, want := range changes {
		e := next(t, w)
		require.Equal(t, "MODIFIED c", describe(e))
		require.Equal(t, want.ResourceVersion, e.Object.(*clusterv1alpha1.SpokeEvidence).ResourceVersion)
	}
	nothing(t, w)
}

// writeBeforeGet makes write once, at the first Get after it is set: a write that comes between a read of the store's
// version and a read of an object.
type writeBeforeGet struct {
	store.Store
	write func()
}

func (w *writeBeforeGet) Get(ctx context.Context, key store.Key) (store.Object, error) {
	if write := w.write; write != nil {
		w.write = nil
		write()
	}
	return w.Store.Get(ctx, key)
}

// A watch of one object reads the store's version, then the object: a write between the two reads is left out of its
// state, and the store's watch from that version sends it.
func TestAWatchOfOneObjectLeavesOutAWriteAfterItsVersion(t *testing.T) {
	mem := store.NewMemory(opts)
	wg := &writeBeforeGet{Store: mem}
	s := newEvidences(wg, 0)
	require.NoError(t, s.Create(t.Context(), evidencesPrefix+"/"+shop, evidence(shop, workloads), nil, 0))
	listed, err := mem.CurrentVersion(t.Context())
	require.NoError(t, err)
	var written store.Object
	wg.write = func() {
		o, err := mem.Get(t.Context(), store.Key{Resource: evidences, Name: shop})
		require.NoError(t, err)
		o.ResourceVersion = 0
		written, err = mem.Update(t.Context(), o)
		require.NoError(t, err)
	}

	w := watchAt(t, s, evidencesPrefix+"/"+shop, apistorage.ListOptions{Predicate: withBookmarks, SendInitialEvents: ptr.To(true)})
	require.Equal(t, fmt.Sprintf("BOOKMARK %d", listed), describe(next(t, w)))
	e := next(t, w)
	require.Equal(t, "MODIFIED "+shop, describe(e))
	require.Equal(t, written.ResourceVersion, versionOf(t, e.Object))
	nothing(t, w)
}

func TestRESTOptionsGetterGivesEachResourceItsStorage(t *testing.T) {
	g := storage.RESTOptionsGetter{Store: store.NewMemory(opts), Codec: codec}
	o, err := g.GetRESTOptions(reports, &clusterv1alpha1.ResourceReport{})
	require.NoError(t, err)
	require.Equal(t, group+"/resourcereports", o.ResourcePrefix)
	require.Equal(t, reports, o.StorageConfig.GroupResource)
	require.Zero(t, o.CountMetricPollPeriod, "the registry would ask the storage for its Stats")

	// The registry calls the decorator with its prefix, which starts with a slash.
	si, _, err := o.Decorator(o.StorageConfig, "/"+o.ResourcePrefix, nil,
		func() runtime.Object { return &clusterv1alpha1.ResourceReport{} },
		func() runtime.Object { return &clusterv1alpha1.ResourceReportList{} }, nil, nil, nil)
	require.NoError(t, err)
	require.NoError(t, si.Create(t.Context(), reportKey(teamA, shop), report(teamA, shop, shop), nil, 0))
	got := &clusterv1alpha1.ResourceReport{}
	require.NoError(t, si.Get(t.Context(), reportKey(teamA, shop), apistorage.GetOptions{}, got))
	require.Equal(t, shop, got.Scope.Name)
}

func TestAKeptResourceGoesToTheKeptStore(t *testing.T) {
	first, kept := store.NewMemory(opts), store.NewMemory(opts)
	g := storage.RESTOptionsGetter{Store: first, Kept: kept, KeptResources: map[schema.GroupResource]bool{reports: true},
		Codec: codec}
	storageOf := func(resource schema.GroupResource, newFunc, newListFunc func() runtime.Object) apistorage.Interface {
		o, err := g.GetRESTOptions(resource, newFunc())
		require.NoError(t, err)
		si, _, err := o.Decorator(o.StorageConfig, "/"+o.ResourcePrefix, nil, newFunc, newListFunc, nil, nil, nil)
		require.NoError(t, err)
		return si
	}
	require.NoError(t, storageOf(reports, func() runtime.Object { return &clusterv1alpha1.ResourceReport{} },
		func() runtime.Object { return &clusterv1alpha1.ResourceReportList{} }).
		Create(t.Context(), reportKey(teamA, shop), report(teamA, shop, shop), nil, 0))
	require.NoError(t, storageOf(evidences, func() runtime.Object { return &clusterv1alpha1.SpokeEvidence{} },
		func() runtime.Object { return &clusterv1alpha1.SpokeEvidenceList{} }).
		Create(t.Context(), evidencesPrefix+"/"+shop, evidence(shop, workloads), nil, 0))

	for _, tc := range []struct {
		key        store.Key
		in, absent store.Store
	}{
		{store.Key{Resource: reports, Namespace: teamA, Name: shop}, kept, first},
		{store.Key{Resource: evidences, Name: shop}, first, kept},
	} {
		_, err := tc.in.Get(t.Context(), tc.key)
		require.NoError(t, err, tc.key)
		_, err = tc.absent.Get(t.Context(), tc.key)
		require.ErrorIs(t, err, store.ErrNotFound, tc.key)
	}

	g.Kept = nil
	_, err := g.GetRESTOptions(reports, &clusterv1alpha1.ResourceReport{})
	require.ErrorContains(t, err, "no kept store", "a kept resource never falls back to the first store")
}

// bulkyEvidence returns evidence labelled with group whose data takes about size bytes.
func bulkyEvidence(name, group string, size int) *clusterv1alpha1.SpokeEvidence {
	e := evidence(name, workloads)
	e.Labels = map[string]string{appLabel: group}
	e.Data = runtime.RawExtension{Raw: []byte(`{"filler":"` + strings.Repeat("x", size) + `"}`)}
	return e
}

// createBulky stores a record of each name, of about size bytes, labelled with group.
func createBulky(t *testing.T, s *storage.Storage, group string, size int, names ...string) {
	t.Helper()
	for _, name := range names {
		require.NoError(t, s.Create(t.Context(), evidencesPrefix+"/"+name, bulkyEvidence(name, group, size), nil, 0))
	}
}

// listWithoutLimit lists the records of s that selector selects, as a client that sends no limit does.
func listWithoutLimit(s *storage.Storage, selector string) (*clusterv1alpha1.SpokeEvidenceList, error) {
	p := everything
	p.Label = labels.Everything()
	if selector != "" {
		p.Label = labels.SelectorFromSet(labels.Set{appLabel: selector})
	}
	l := &clusterv1alpha1.SpokeEvidenceList{}
	return l, s.GetList(context.Background(), evidencesPrefix, apistorage.ListOptions{Predicate: p, Recursive: true}, l)
}

func TestTheRefusalNamesTheBoundAsSet(t *testing.T) {
	for _, tc := range []struct {
		bound int64
		want  string
	}{
		{3_000_000, "3000000 bytes"},
		{2 << 20, "2 MiB"},
	} {
		s := newBoundedEvidences(store.NewMemory(opts), 0, tc.bound)
		createBulky(t, s, "a", 1<<20, "one", "two", "three")
		_, err := listWithoutLimit(s, "")
		require.True(t, apierrors.IsResourceExpired(err), "%v", err)
		require.Contains(t, err.Error(), tc.want)
	}
}

func TestASelectionThatFitsComesWholeAmongMore(t *testing.T) {
	s := newBoundedEvidences(store.NewMemory(opts), 0, 4<<20)
	createBulky(t, s, "a", 1<<20, "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "a8", "a9")
	createBulky(t, s, "b", 1<<10, "b0", "b1")
	l, err := listWithoutLimit(s, "b")
	require.NoError(t, err)
	require.Len(t, l.Items, 2)
	_, err = listWithoutLimit(s, "")
	require.True(t, apierrors.IsResourceExpired(err), "%v", err)
}

func TestAnObjectLargerThanTheBoundComesAlone(t *testing.T) {
	s := newBoundedEvidences(store.NewMemory(opts), 0, 1<<20)
	createBulky(t, s, "a", 2<<20, "big")
	l, err := listWithoutLimit(s, "")
	require.NoError(t, err)
	require.Len(t, l.Items, 1)

	createBulky(t, s, "a", 2<<20, "bigger")
	_, err = listWithoutLimit(s, "")
	require.True(t, apierrors.IsResourceExpired(err), "%v", err)

	p := everything
	p.Limit = 10
	var names []string
	for {
		l := &clusterv1alpha1.SpokeEvidenceList{}
		require.NoError(t, s.GetList(t.Context(), evidencesPrefix, apistorage.ListOptions{Predicate: p, Recursive: true}, l))
		require.Len(t, l.Items, 1, "one record a page")
		names = append(names, l.Items[0].Name)
		if l.Continue == "" {
			break
		}
		p.Continue = l.Continue
	}
	require.Equal(t, []string{"big", "bigger"}, names)
}

func TestAWatchsStateOfMoreThanTheBoundComesWhole(t *testing.T) {
	s := newBoundedEvidences(store.NewMemory(opts), 0, 4<<20)
	createBulky(t, s, "a", 2<<20, "a", "b", "c")
	w := watchAt(t, s, evidencesPrefix, apistorage.ListOptions{Predicate: withBookmarks, Recursive: true, SendInitialEvents: ptr.To(true)})
	for _, name := range []string{"a", "b", "c"} {
		require.Equal(t, "ADDED "+name, describe(next(t, w)))
	}
	e := next(t, w)
	require.Equal(t, watch.Bookmark, e.Type)
	end, err := apistorage.HasInitialEventsEndBookmarkAnnotation(e.Object)
	require.NoError(t, err)
	require.True(t, end)
}
