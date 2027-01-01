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

package registry_test

import (
	"bytes"
	"reflect"
	goruntime "runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metainternalversion "k8s.io/apimachinery/pkg/apis/meta/internalversion"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/runtime/serializer"
	"k8s.io/apimachinery/pkg/util/validation/field"
	genericapirequest "k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/apiserver/pkg/registry/rest"
	"k8s.io/utils/ptr"

	clusterv1alpha1 "github.com/bedag/vexplain/api/cluster/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/apiserver/cluster"
	"github.com/bedag/vexplain/internal/apiserver/fleet"
	"github.com/bedag/vexplain/internal/apiserver/registry"
	"github.com/bedag/vexplain/internal/apiserver/storage"
	"github.com/bedag/vexplain/internal/apiserver/store"
)

const (
	teamA, shop = "team-a", "shop"
	sbomType    = "example.sbom.v1alpha1"
	workloads   = "workloads"
	nameColumn  = "Name"
	appLabel    = "app"
)

// groups are the two groups that the servers serve, each with its kinds and the scope of each of their resources.
var groups = []struct {
	gv      schema.GroupVersion
	install func(*runtime.Scheme) error
	kinds   []registry.Kind
	scopes  map[string]bool // resource: namespaced
}{
	{clusterv1alpha1.SchemeGroupVersion, cluster.Install, cluster.Kinds(),
		map[string]bool{"spokeevidences": false, "resourcereports": true, "clusterresourcereports": false}},
	{fleetv1alpha1.SchemeGroupVersion, fleet.Install, fleet.Kinds(),
		map[string]bool{"hubevidences": false, "results": false, "ledgerentries": false, "collectorheartbeats": false}},
}

// kindOf returns the kind, of either group, that obj is.
func kindOf(t *testing.T, obj runtime.Object) registry.Kind {
	t.Helper()
	for _, g := range groups {
		for _, k := range g.kinds {
			if reflect.TypeOf(k.New()) == reflect.TypeOf(obj) {
				return k
			}
		}
	}
	t.Fatalf("no group has a kind %T", obj)
	return registry.Kind{}
}

// evidence returns a valid Evidence of the cluster group.
func evidence() *clusterv1alpha1.SpokeEvidence {
	deployment := clusterv1alpha1.ObjectRef{Group: ptr.To("apps"), Kind: "Deployment", Namespace: ptr.To(teamA), Name: shop}
	e := &clusterv1alpha1.SpokeEvidence{
		Type:            sbomType,
		Source:          workloads,
		Time:            metav1.NewTime(time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)),
		CoveragePercent: ptr.To[int32](100),
		Subject:         deployment,
		Resources:       []clusterv1alpha1.ObjectRef{deployment},
		Data:            runtime.RawExtension{Raw: []byte(`{"packages":[]}`)},
	}
	e.Identify()
	return e
}

// record is an Evidence of either group, beside a pointer to its data.
type record struct {
	obj  runtime.Object
	data *runtime.RawExtension
}

// evidenceOfEachGroup returns a valid Evidence of each group, whose data is raw.
func evidenceOfEachGroup(raw []byte) []record {
	c := evidence()
	f := &fleetv1alpha1.HubEvidence{
		Cluster: ptr.To("cluster-a"),
		Type:    c.Type,
		Source:  c.Source,
		Time:    c.Time,
		Subject: fleetv1alpha1.ObjectRef{
			Cluster: ptr.To("cluster-a"), Group: c.Subject.Group, Kind: c.Subject.Kind, Namespace: c.Subject.Namespace, Name: c.Subject.Name,
		},
	}
	c.Data.Raw, f.Data.Raw = raw, raw
	f.Identify()
	return []record{{c, &c.Data}, {f, &f.Data}}
}

// report returns a valid report in team-a about the Deployment shop there.
func report() *clusterv1alpha1.ResourceReport {
	return &clusterv1alpha1.ResourceReport{
		ObjectMeta: metav1.ObjectMeta{Name: "deployment-shop", Namespace: teamA},
		Scope:      clusterv1alpha1.ReportScope{APIVersion: "apps/v1", Kind: "Deployment", Namespace: ptr.To(teamA), Name: shop},
		Summary: clusterv1alpha1.ReportSummary{
			Pass: ptr.To[int32](1), Fail: ptr.To[int32](0), Warn: ptr.To[int32](0), Error: ptr.To[int32](0), Skip: ptr.To[int32](0),
		},
		Results: []clusterv1alpha1.ReportResult{{Source: "vexplain", Policy: "container-cves", Result: clusterv1alpha1.ResultPass}},
	}
}

func TestValidateRefusesWhatTheOpenAPIRefuses(t *testing.T) {
	for _, tc := range []struct {
		change  string
		mutate  func(*clusterv1alpha1.SpokeEvidence)
		errType field.ErrorType
		field   string
	}{
		{"none", func(*clusterv1alpha1.SpokeEvidence) {}, "", ""},
		{"source of 64 characters", func(e *clusterv1alpha1.SpokeEvidence) { e.Source = strings.Repeat("s", 64) },
			field.ErrorTypeTooLong, "source"},
		{"no type", func(e *clusterv1alpha1.SpokeEvidence) { e.Type = "" }, field.ErrorTypeRequired, "type"},
		{"type Not.A.Type", func(e *clusterv1alpha1.SpokeEvidence) { e.Type = "Not.A.Type" }, field.ErrorTypeInvalid, "type"},
		{"coveragePercent 101", func(e *clusterv1alpha1.SpokeEvidence) { e.CoveragePercent = ptr.To[int32](101) },
			field.ErrorTypeInvalid, "coveragePercent"},
		{"4097 resources", func(e *clusterv1alpha1.SpokeEvidence) { e.Resources = slices.Repeat(e.Resources, 4097) },
			field.ErrorTypeTooMany, "resources"},
		{"a zero time", func(e *clusterv1alpha1.SpokeEvidence) { e.Time = metav1.Time{} }, field.ErrorTypeRequired, "time"},
		{"no data", func(e *clusterv1alpha1.SpokeEvidence) { e.Data = runtime.RawExtension{} }, field.ErrorTypeRequired, "data"},
		{"data text", func(e *clusterv1alpha1.SpokeEvidence) { e.Data.Raw = []byte(`"text"`) }, field.ErrorTypeTypeInvalid, "data"},
		{"subject.kind empty", func(e *clusterv1alpha1.SpokeEvidence) { e.Subject.Kind = "" },
			field.ErrorTypeRequired, "subject.kind"},
		{"name Shop_1", func(e *clusterv1alpha1.SpokeEvidence) { e.Name = "Shop_1" }, field.ErrorTypeInvalid, "metadata.name"},
	} {
		t.Run(tc.change, func(t *testing.T) {
			e := evidence()
			tc.mutate(e)
			if e.Name != "Shop_1" { // the name and the labels follow the fields, but for a name that the fields don't give
				e.Identify()
			}
			errs := registry.Validate(kindOf(t, e), e)
			if tc.errType == "" {
				require.Empty(t, errs)
				return
			}
			if tc.change == "name Shop_1" { // neither a DNS subdomain nor the name that the fields give
				require.Len(t, errs, 2, errs)
			} else {
				require.Len(t, errs, 1, errs)
			}
			require.Equal(t, tc.errType, errs[0].Type, errs[0].Error())
			require.Equal(t, tc.field, errs[0].Field, errs[0].Error())
		})
	}
}

func TestAReportResultSpeaksOpenReportsResults(t *testing.T) {
	r := report()
	r.Results[0].Result = "affected"
	errs := registry.Validate(kindOf(t, r), r)
	require.Len(t, errs, 1, errs)
	require.Equal(t, field.ErrorTypeNotSupported, errs[0].Type, errs[0].Error())
	require.True(t, strings.HasPrefix(errs[0].Field, "results"), errs[0].Field)
	require.True(t, strings.HasSuffix(errs[0].Field, "result"), errs[0].Field)
}

// An Evidence's own check refuses data that isn't a JSON object, in place of the OpenAPI, which sees a stand-in.
func TestEvidenceDataMustBeAJSONObject(t *testing.T) {
	const notAnObject = "must be of type object"
	for _, tc := range []struct {
		data    []byte
		errType field.ErrorType // empty when the data passes
		detail  string
	}{
		{[]byte(`{"packages":[]}`), "", ""},
		{[]byte(" \n{}"), "", ""},
		{nil, field.ErrorTypeRequired, "a record holds data or binaryData"},
		{[]byte(`"text"`), field.ErrorTypeTypeInvalid, notAnObject},
		{[]byte(`[{}]`), field.ErrorTypeTypeInvalid, notAnObject},
		{[]byte(`1`), field.ErrorTypeTypeInvalid, notAnObject},
		{[]byte(`null`), field.ErrorTypeTypeInvalid, notAnObject},
	} {
		for _, e := range evidenceOfEachGroup(tc.data) {
			errs := registry.Validate(kindOf(t, e.obj), e.obj)
			if tc.errType == "" {
				require.Empty(t, errs, "%T %q", e.obj, tc.data)
				continue
			}
			require.Len(t, errs, 1, "%T %q: %v", e.obj, tc.data, errs)
			require.Equal(t, tc.errType, errs[0].Type, errs[0].Error())
			require.Equal(t, "data", errs[0].Field, errs[0].Error())
			require.Equal(t, tc.detail, errs[0].Detail, errs[0].Error())
		}
	}
}

// The OpenAPI sees a stand-in for an Evidence's data, so validating a large one parses none of it, and leaves it as
// it was.
func TestValidatingALargeEvidenceAllocatesFarLessThanItsSize(t *testing.T) {
	entry := []byte(`{"name":"pkg","version":"1.2.3"},`)
	data := slices.Concat([]byte(`{"packages":[`), bytes.Repeat(entry, (8<<20)/len(entry)), []byte(`{}]}`))
	want := bytes.Clone(data)
	small := evidenceOfEachGroup([]byte(`{}`))
	for i, e := range evidenceOfEachGroup(data) {
		k := kindOf(t, e.obj)
		require.Empty(t, registry.Validate(k, small[i].obj), "a small one first, which expands the schema")
		var before, after goruntime.MemStats
		goruntime.ReadMemStats(&before)
		errs := registry.Validate(k, e.obj)
		goruntime.ReadMemStats(&after)
		require.Empty(t, errs, "%T", e.obj)
		require.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(len(data)/8), "%T allocated", e.obj)
		require.True(t, bytes.Equal(want, e.data.Raw), "%T: Validate changed the object's data", e.obj)
	}
}

func TestInstallRegistersTheExternalAndTheInternalKinds(t *testing.T) {
	for _, g := range groups {
		scheme := runtime.NewScheme()
		require.NoError(t, g.install(scheme))
		internal := schema.GroupVersion{Group: g.gv.Group, Version: runtime.APIVersionInternal}
		for _, k := range g.kinds {
			for _, obj := range []runtime.Object{k.New(), k.NewList()} {
				name := reflect.TypeOf(obj).Elem().Name()
				want := []schema.GroupVersionKind{g.gv.WithKind(name), internal.WithKind(name)}
				if k.Beta {
					want = append(want, schema.GroupVersionKind{Group: g.gv.Group, Version: registry.BetaVersion, Kind: name})
				}
				gvks, _, err := scheme.ObjectKinds(obj)
				require.NoError(t, err, name)
				require.ElementsMatch(t, want, gvks, name)
			}
		}
	}
}

func TestAPIGroupInfoServesEachKindAtItsVersions(t *testing.T) {
	for _, g := range groups {
		scheme := runtime.NewScheme()
		require.NoError(t, g.install(scheme))
		codecs := serializer.NewCodecFactory(scheme)
		options := storage.RESTOptionsGetter{Store: store.NewMemory(store.Options{History: 100, Buffer: 100}),
			Codec: codecs.LegacyCodec(g.gv)}
		info, err := registry.APIGroupInfo(g.gv, g.kinds, nil, scheme, codecs, options)
		require.NoError(t, err)
		scopes := map[string]bool{}
		for resource, s := range info.VersionedResourcesStorageMap[g.gv.Version] {
			scopes[resource] = s.(rest.Scoper).NamespaceScoped()
		}
		require.Equal(t, g.scopes, scopes, g.gv.String())
		// Both versions share a kind's one storage, with its watches and its bounds. DeepEqual never takes two for the
		// same, since they hold functions.
		for _, k := range g.kinds {
			var want rest.Storage
			if k.Beta {
				want = info.VersionedResourcesStorageMap[g.gv.Version][k.Resource.Resource]
			}
			got := info.VersionedResourcesStorageMap[registry.BetaVersion][k.Resource.Resource]
			require.True(t, reflect.DeepEqual(want, got), k.Resource)
		}

		// Another storage under a kind's resource would hide one of the two.
		_, err = registry.APIGroupInfo(g.gv, g.kinds, map[string]rest.Storage{g.kinds[0].Resource.Resource: nil}, scheme,
			codecs, options)
		require.ErrorContains(t, err, "served twice")
	}
}

// The registry runs over the memory store as a server runs it over its own: its strategy refuses an invalid object
// on create and on update, an update needs no resource version, and an update never creates.
func TestNewStoreValidatesOnCreateAndUpdate(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, cluster.Install(scheme))
	options := storage.RESTOptionsGetter{Store: store.NewMemory(store.Options{History: 100, Buffer: 100}),
		Codec: serializer.NewCodecFactory(scheme).LegacyCodec(clusterv1alpha1.SchemeGroupVersion)}
	reports, err := registry.NewStore(kindOf(t, report()), scheme, options)
	require.NoError(t, err)
	ctx := genericapirequest.WithNamespace(t.Context(), teamA)
	requireInvalidScope := func(err error) {
		t.Helper()
		require.True(t, apierrors.IsInvalid(err), err)
		require.ErrorContains(t, err, "scope.namespace: Invalid value")
	}

	_, err = reports.Create(ctx, report(), rest.ValidateAllObjectFunc, &metav1.CreateOptions{})
	require.NoError(t, err)
	elsewhere := report()
	elsewhere.Name = "deployment-cart"
	elsewhere.Scope.Namespace = ptr.To("team-b")
	_, err = reports.Create(ctx, elsewhere, rest.ValidateAllObjectFunc, &metav1.CreateOptions{})
	requireInvalidScope(err)

	moved := report()
	moved.Scope.Namespace = ptr.To("team-b")
	_, _, err = reports.Update(ctx, moved.Name, rest.DefaultUpdatedObjectInfo(moved),
		rest.ValidateAllObjectFunc, rest.ValidateAllObjectUpdateFunc, false, &metav1.UpdateOptions{})
	requireInvalidScope(err)
	labelled := report()
	labelled.Labels = map[string]string{appLabel: shop}
	_, _, err = reports.Update(ctx, labelled.Name, rest.DefaultUpdatedObjectInfo(labelled),
		rest.ValidateAllObjectFunc, rest.ValidateAllObjectUpdateFunc, false, &metav1.UpdateOptions{})
	require.NoError(t, err, "an update without a resource version")
	_, _, err = reports.Update(ctx, elsewhere.Name, rest.DefaultUpdatedObjectInfo(report()),
		rest.ValidateAllObjectFunc, rest.ValidateAllObjectUpdateFunc, false, &metav1.UpdateOptions{})
	require.True(t, apierrors.IsNotFound(err), err)

	listed, err := reports.List(genericapirequest.WithNamespace(t.Context(), metav1.NamespaceAll),
		&metainternalversion.ListOptions{FieldSelector: fields.OneTermEqualSelector("metadata.namespace", teamA)})
	require.NoError(t, err)
	items := listed.(*clusterv1alpha1.ResourceReportList).Items
	require.Len(t, items, 1)
	require.Equal(t, map[string]string{appLabel: shop}, items[0].Labels)
}

func TestTheEvidenceTableShowsItsColumns(t *testing.T) {
	image := clusterv1alpha1.ObjectRef{Group: ptr.To("vexplain.bedag.ch"), Kind: "Image", Name: "sha256:aa11"}
	fresh := metav1.NewTime(time.Now().Add(-5 * time.Minute))
	clusterEvidence := func(coverage *int32) *clusterv1alpha1.SpokeEvidence {
		e := evidence()
		e.Subject, e.Time, e.CoveragePercent = image, fresh, coverage
		e.Identify()
		return e
	}
	fleetEvidence := func(coverage *int32) *fleetv1alpha1.HubEvidence {
		e := &fleetv1alpha1.HubEvidence{
			Cluster: ptr.To("local"), Type: sbomType, Source: workloads, Time: fresh, CoveragePercent: coverage,
			Subject: fleetv1alpha1.ObjectRef{Group: image.Group, Kind: image.Kind, Name: image.Name},
		}
		e.Identify()
		return e
	}
	for _, tc := range []struct {
		name    string
		install func(*runtime.Scheme) error
		gv      schema.GroupVersion
		whole   runtime.Object
		other   runtime.Object // the same with no coverage
		list    runtime.Object
		headers []string
		cells   []any
	}{
		{"cluster", cluster.Install, clusterv1alpha1.SchemeGroupVersion, clusterEvidence(ptr.To[int32](100)), clusterEvidence(nil),
			&clusterv1alpha1.SpokeEvidenceList{Items: []clusterv1alpha1.SpokeEvidence{*clusterEvidence(nil), *clusterEvidence(nil)}},
			[]string{nameColumn, "Type", "Subject", "Source", "Coverage", "Age"},
			[]any{sbomType, "Image.vexplain.bedag.ch/sha256:aa11", workloads, "100%", "5m"}},
		{"fleet", fleet.Install, fleetv1alpha1.SchemeGroupVersion, fleetEvidence(ptr.To[int32](100)), fleetEvidence(nil),
			&fleetv1alpha1.HubEvidenceList{Items: []fleetv1alpha1.HubEvidence{*fleetEvidence(nil), *fleetEvidence(nil)}},
			[]string{nameColumn, "Type", "Subject", "Source", "Cluster", "Coverage", "Age"},
			[]any{sbomType, "Image.vexplain.bedag.ch/sha256:aa11", workloads, "local", "100%", "5m"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scheme := runtime.NewScheme()
			require.NoError(t, tc.install(scheme))
			options := storage.RESTOptionsGetter{Store: store.NewMemory(store.Options{History: 100, Buffer: 100}),
				Codec: serializer.NewCodecFactory(scheme).LegacyCodec(tc.gv)}
			s, err := registry.NewStore(kindOf(t, tc.whole), scheme, options)
			require.NoError(t, err)
			headers := func(table *metav1.Table) (names []string) {
				for _, c := range table.ColumnDefinitions {
					names = append(names, c.Name)
				}
				return names
			}

			table, err := s.TableConvertor.ConvertToTable(t.Context(), tc.whole, &metav1.TableOptions{})
			require.NoError(t, err)
			require.Equal(t, tc.headers, headers(table))
			require.Len(t, table.Rows, 1)
			name := table.Rows[0].Cells[0]
			require.Equal(t, tc.cells, table.Rows[0].Cells[1:])
			require.Contains(t, name, "workloads-")

			table, err = s.TableConvertor.ConvertToTable(t.Context(), tc.other, &metav1.TableOptions{NoHeaders: true})
			require.NoError(t, err)
			require.Empty(t, table.ColumnDefinitions)
			require.Nil(t, table.Rows[0].Cells[len(tc.cells)-1], "no coverage") // Coverage is the last but one cell
			table, err = s.TableConvertor.ConvertToTable(t.Context(), tc.list, &metav1.TableOptions{})
			require.NoError(t, err)
			require.Len(t, table.Rows, 2)
		})
	}

	// a kind without columns keeps the default table
	scheme := runtime.NewScheme()
	require.NoError(t, cluster.Install(scheme))
	options := storage.RESTOptionsGetter{Store: store.NewMemory(store.Options{History: 100, Buffer: 100}),
		Codec: serializer.NewCodecFactory(scheme).LegacyCodec(clusterv1alpha1.SchemeGroupVersion)}
	k := kindOf(t, report())
	k.Columns = nil
	reports, err := registry.NewStore(k, scheme, options)
	require.NoError(t, err)
	table, err := reports.TableConvertor.ConvertToTable(t.Context(), report(), &metav1.TableOptions{})
	require.NoError(t, err)
	require.Equal(t, []string{nameColumn, "Created At"}, []string{table.ColumnDefinitions[0].Name, table.ColumnDefinitions[1].Name})
}

// A kind that is written once refuses every update, whatever it changes, at the strategy that every path that writes
// an object passes: an update, a patch and a server-side apply. A create and a delete still pass.
func TestACreateOnlyKindRefusesAnUpdate(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, cluster.Install(scheme))
	ctx := genericapirequest.WithNamespace(t.Context(), teamA)
	for _, createOnly := range []bool{true, false} {
		options := storage.RESTOptionsGetter{Store: store.NewMemory(store.Options{History: 100, Buffer: 100}),
			Codec: serializer.NewCodecFactory(scheme).LegacyCodec(clusterv1alpha1.SchemeGroupVersion)}
		k := kindOf(t, report())
		k.CreateOnly = createOnly
		reports, err := registry.NewStore(k, scheme, options)
		require.NoError(t, err)
		_, err = reports.Create(ctx, report(), rest.ValidateAllObjectFunc, &metav1.CreateOptions{})
		require.NoError(t, err)

		labelled := report()
		labelled.Labels = map[string]string{appLabel: shop}
		_, _, err = reports.Update(ctx, labelled.Name, rest.DefaultUpdatedObjectInfo(labelled),
			rest.ValidateAllObjectFunc, rest.ValidateAllObjectUpdateFunc, false, &metav1.UpdateOptions{})
		if !createOnly {
			require.NoError(t, err, "a kind that isn't written once updates")
			continue
		}
		require.True(t, apierrors.IsInvalid(err), err)
		require.ErrorContains(t, err, "is written once")
		for _, changed := range []*clusterv1alpha1.ResourceReport{report(), labelled} {
			require.Equal(t, field.ErrorList{field.Forbidden(nil, "is written once")},
				reports.UpdateStrategy.ValidateUpdate(ctx, changed, report()))
		}
		_, deleted, err := reports.Delete(ctx, labelled.Name, rest.ValidateAllObjectFunc, &metav1.DeleteOptions{})
		require.NoError(t, err)
		require.True(t, deleted)
	}
}

// A write-once object always finishes deleting, since removing a finalizer would be an update: it takes none on its
// create, and a delete adds none, whatever propagation it asks for. That holds with the garbage collector's
// finalizers on too, as kube-apiserver runs its stores; the servers' stores run without them, and there a delete of
// any kind adds none, as before.
func TestAWriteOnceObjectAlwaysFinishesDeleting(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, cluster.Install(scheme))
	ctx := genericapirequest.WithNamespace(t.Context(), teamA)
	for _, createOnly := range []bool{true, false} {
		for _, collected := range []bool{false, true} {
			options := storage.RESTOptionsGetter{Store: store.NewMemory(store.Options{History: 100, Buffer: 100}),
				Codec: serializer.NewCodecFactory(scheme).LegacyCodec(clusterv1alpha1.SchemeGroupVersion)}
			k := kindOf(t, report())
			k.CreateOnly = createOnly
			reports, err := registry.NewStore(k, scheme, options)
			require.NoError(t, err)
			reports.EnableGarbageCollection = collected

			held := report()
			held.Name, held.Finalizers = "deployment-held", []string{"example.com/hold"}
			_, err = reports.Create(ctx, held, rest.ValidateAllObjectFunc, &metav1.CreateOptions{})
			if createOnly {
				require.True(t, apierrors.IsInvalid(err), err)
				require.ErrorContains(t, err, "metadata.finalizers: Forbidden: a write-once object takes no finalizers")
			} else {
				require.NoError(t, err, "a kind that isn't written once takes finalizers")
			}
			// The garbage collector patches an orphaned owner's reference out of its dependents, a patch that a
			// write-once object refuses, and the owner would hang in its deletion.
			owned := report()
			owned.Name = "deployment-owned"
			owned.OwnerReferences = []metav1.OwnerReference{{APIVersion: "v1", Kind: "ConfigMap", Name: "owner", UID: "uid-1"}}
			_, err = reports.Create(ctx, owned, rest.ValidateAllObjectFunc, &metav1.CreateOptions{})
			if createOnly {
				require.True(t, apierrors.IsInvalid(err), err)
				require.ErrorContains(t, err,
					"metadata.ownerReferences: Forbidden: a write-once object takes no owner references")
			} else {
				require.NoError(t, err, "a kind that isn't written once takes owner references")
			}

			for _, policy := range []metav1.DeletionPropagation{metav1.DeletePropagationOrphan, metav1.DeletePropagationForeground} {
				r := report()
				r.Name = "deployment-" + strings.ToLower(string(policy))
				_, err = reports.Create(ctx, r, rest.ValidateAllObjectFunc, &metav1.CreateOptions{})
				require.NoError(t, err)
				_, _, err = reports.Delete(ctx, r.Name, rest.ValidateAllObjectFunc, &metav1.DeleteOptions{PropagationPolicy: &policy})
				require.NoError(t, err)
				_, err = reports.Get(ctx, r.Name, &metav1.GetOptions{})
				// Only a kind that isn't written once, under the garbage collector's finalizers, is left terminating.
				require.Equal(t, !createOnly && collected, err == nil, "write once %v, collected %v, %s: %v",
					createOnly, collected, policy, err)
				if err != nil {
					require.True(t, apierrors.IsNotFound(err), err)
				}
			}
		}
	}
}
