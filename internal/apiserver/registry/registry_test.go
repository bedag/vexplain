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
	"reflect"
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

const teamA, shop = "team-a", "shop"

// groups are the two groups that the servers serve, each with its kinds and the scope of each of their resources.
var groups = []struct {
	gv      schema.GroupVersion
	install func(*runtime.Scheme) error
	kinds   []registry.Kind
	scopes  map[string]bool // resource: namespaced
}{
	{clusterv1alpha1.SchemeGroupVersion, cluster.Install, cluster.Kinds(),
		map[string]bool{"evidences": false, "resourcereports": true, "clusterresourcereports": false}},
	{fleetv1alpha1.SchemeGroupVersion, fleet.Install, fleet.Kinds(), map[string]bool{"evidences": false, "results": false}},
}

// kindOf returns the kind of the cluster group that obj is.
func kindOf(t *testing.T, obj runtime.Object) registry.Kind {
	t.Helper()
	for _, k := range cluster.Kinds() {
		if reflect.TypeOf(k.New()) == reflect.TypeOf(obj) {
			return k
		}
	}
	t.Fatalf("the cluster group has no kind %T", obj)
	return registry.Kind{}
}

// evidence returns a valid Evidence of the cluster group.
func evidence() *clusterv1alpha1.Evidence {
	deployment := clusterv1alpha1.ObjectRef{Group: ptr.To("apps"), Kind: "Deployment", Namespace: ptr.To(teamA), Name: shop}
	return &clusterv1alpha1.Evidence{
		ObjectMeta:      metav1.ObjectMeta{Name: "shop-sbom"},
		Type:            "example.sbom.v1alpha1",
		Source:          "workloads",
		Time:            metav1.NewTime(time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)),
		CoveragePercent: ptr.To[int32](100),
		Subject:         deployment,
		Resources:       []clusterv1alpha1.ObjectRef{deployment},
		Data:            runtime.RawExtension{Raw: []byte(`{"packages":[]}`)},
	}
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
		mutate  func(*clusterv1alpha1.Evidence)
		errType field.ErrorType
		field   string
	}{
		{"none", func(*clusterv1alpha1.Evidence) {}, "", ""},
		{"source of 64 characters", func(e *clusterv1alpha1.Evidence) { e.Source = strings.Repeat("s", 64) },
			field.ErrorTypeTooLong, "source"},
		{"no type", func(e *clusterv1alpha1.Evidence) { e.Type = "" }, field.ErrorTypeRequired, "type"},
		{"type Not.A.Type", func(e *clusterv1alpha1.Evidence) { e.Type = "Not.A.Type" }, field.ErrorTypeInvalid, "type"},
		{"coveragePercent 101", func(e *clusterv1alpha1.Evidence) { e.CoveragePercent = ptr.To[int32](101) },
			field.ErrorTypeInvalid, "coveragePercent"},
		{"4097 resources", func(e *clusterv1alpha1.Evidence) { e.Resources = slices.Repeat(e.Resources, 4097) },
			field.ErrorTypeTooMany, "resources"},
		{"a zero time", func(e *clusterv1alpha1.Evidence) { e.Time = metav1.Time{} }, field.ErrorTypeRequired, "time"},
		{"no data", func(e *clusterv1alpha1.Evidence) { e.Data = runtime.RawExtension{} }, field.ErrorTypeRequired, "data"},
		{"data text", func(e *clusterv1alpha1.Evidence) { e.Data.Raw = []byte(`"text"`) }, field.ErrorTypeTypeInvalid, "data"},
		{"subject.kind empty", func(e *clusterv1alpha1.Evidence) { e.Subject.Kind = "" },
			field.ErrorTypeRequired, "subject.kind"},
		{"name Shop_1", func(e *clusterv1alpha1.Evidence) { e.Name = "Shop_1" }, field.ErrorTypeInvalid, "metadata.name"},
	} {
		t.Run(tc.change, func(t *testing.T) {
			e := evidence()
			tc.mutate(e)
			errs := registry.Validate(kindOf(t, e), e)
			if tc.errType == "" {
				require.Empty(t, errs)
				return
			}
			require.Len(t, errs, 1, errs)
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

func TestInstallRegistersTheExternalAndTheInternalKinds(t *testing.T) {
	for _, g := range groups {
		scheme := runtime.NewScheme()
		require.NoError(t, g.install(scheme))
		internal := schema.GroupVersion{Group: g.gv.Group, Version: runtime.APIVersionInternal}
		for _, k := range g.kinds {
			for _, obj := range []runtime.Object{k.New(), k.NewList()} {
				name := reflect.TypeOf(obj).Elem().Name()
				gvks, _, err := scheme.ObjectKinds(obj)
				require.NoError(t, err, name)
				require.ElementsMatch(t, []schema.GroupVersionKind{g.gv.WithKind(name), internal.WithKind(name)}, gvks, name)
			}
		}
	}
}

func TestAPIGroupInfoServesEachKindAtItsVersion(t *testing.T) {
	for _, g := range groups {
		scheme := runtime.NewScheme()
		require.NoError(t, g.install(scheme))
		codecs := serializer.NewCodecFactory(scheme)
		options := storage.RESTOptionsGetter{Store: store.NewMemory(store.Options{History: 100, Buffer: 100}),
			Codec: codecs.LegacyCodec(g.gv)}
		info, err := registry.APIGroupInfo(g.gv, g.kinds, scheme, codecs, options)
		require.NoError(t, err)
		scopes := map[string]bool{}
		for resource, s := range info.VersionedResourcesStorageMap[g.gv.Version] {
			scopes[resource] = s.(rest.Scoper).NamespaceScoped()
		}
		require.Equal(t, g.scopes, scopes, g.gv.String())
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
	labelled.Labels = map[string]string{"app": shop}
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
	require.Equal(t, map[string]string{"app": shop}, items[0].Labels)
}
