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

// Package registry holds the generic registry of every kind that the API servers serve. One strategy serves them all:
// it validates an object against the OpenAPI that the server publishes, so that the bounds live in one place, and
// against the invariants of its kind, which the OpenAPI can't state.
package registry

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"sync"

	"k8s.io/apiextensions-apiserver/pkg/apiserver/validation"
	"k8s.io/apimachinery/pkg/api/meta"
	apimachineryvalidation "k8s.io/apimachinery/pkg/api/validation"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/runtime/serializer"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"k8s.io/apiserver/pkg/cel/openapi/resolver"
	"k8s.io/apiserver/pkg/registry/generic"
	genericregistry "k8s.io/apiserver/pkg/registry/generic/registry"
	"k8s.io/apiserver/pkg/registry/rest"
	genericapiserver "k8s.io/apiserver/pkg/server"
	"k8s.io/apiserver/pkg/storage"
	"k8s.io/apiserver/pkg/storage/names"
	"k8s.io/kube-openapi/pkg/validation/spec"

	"github.com/bedag/vexplain/internal/apiserver/openapi"
)

// BetaVersion is the version that serves the kinds that vexplain promises, beside the version that is stored.
const BetaVersion = "v1beta1"

// Kind is what the registry needs of a kind that an API server serves.
type Kind struct {
	// Resource is the kind's resource, such as spokeevidences in cluster.vexplain.bedag.ch.
	Resource schema.GroupResource
	// Singular is the resource's singular name, such as spokeevidence.
	Singular string
	// ShortNames are the resource's short names for kubectl, such as sev; nil when it has none.
	ShortNames []string
	// Namespaced says whether each object of the kind is in a namespace.
	Namespaced bool
	// New returns an empty object of the kind.
	New func() runtime.Object
	// NewList returns an empty list of the kind.
	NewList func() runtime.Object
	// Definition is the kind's key in openapi.GetOpenAPIDefinitions.
	Definition string
	// Invariants returns what is wrong with an object of the kind that the OpenAPI can't say; nil when there is
	// nothing to check.
	Invariants func(obj runtime.Object) field.ErrorList
	// StandIn returns a copy of an object of the kind for the OpenAPI to validate in its place, and what is wrong with
	// the object that the copy hides; nil when the OpenAPI validates the object itself. It never changes the object.
	StandIn func(obj runtime.Object) (runtime.Object, field.ErrorList)
	// KeepsNoManagedFields says that the kind's objects are stored without managed fields, for a kind of bulky data,
	// or one that a single program writes: the field manager skips an update or a patch of an object without them,
	// where it would walk all of the data, and a create walks it once. The handler chain refuses a server-side apply of
	// Evidence, since the field manager would first give the fields that it finds to a manager of its own; a kind that
	// is written once refuses every such update.
	KeepsNoManagedFields bool
	// Fields returns the fields of an object of the kind that a list or a watch may select by, besides metadata.name and
	// metadata.namespace, by their names, such as scope.kind. It returns the same names for every object, an empty one
	// included; nil when the kind has none.
	Fields func(obj runtime.Object) fields.Set
	// Columns are the columns of the kind's table that kubectl get shows after the name; nil keeps the default table.
	Columns []Column
	// CreateOnly says that an object of the kind is written once: the strategy refuses every update, whatever path it
	// comes by, and the object may still be deleted. Since removing a finalizer or an owner reference is an update,
	// such an object takes none, and a delete adds no finalizer, so that it always finishes deleting.
	CreateOnly bool
	// Kept says that the kind's objects live in the server's kept store, which a wipe of its other store leaves alone.
	Kept bool
	// Beta says that vexplain promises the kind, so BetaVersion serves it too.
	Beta bool
}

// Validate returns what is wrong with obj, an object of k: against k's OpenAPI definition, its name as a DNS
// subdomain, and k's invariants.
func Validate(k Kind, obj runtime.Object) field.ErrorList {
	v, err := schemaValidator(k.Definition)
	if err != nil {
		return field.ErrorList{field.InternalError(nil, err)}
	}
	var errs field.ErrorList
	schemaObj := obj
	if k.StandIn != nil {
		schemaObj, errs = k.StandIn(obj)
	}
	u, err := runtime.DefaultUnstructuredConverter.ToUnstructured(schemaObj)
	if err != nil {
		return append(errs, field.InternalError(nil, err))
	}
	errs = append(errs, validation.ValidateCustomResource(nil, u, v)...)
	accessor, err := meta.Accessor(obj)
	if err != nil {
		return append(errs, field.InternalError(field.NewPath("metadata"), err))
	}
	// The registry checks only that a name is a path segment, and reports a missing one itself; a name of these kinds
	// is a DNS subdomain, as a custom resource's is.
	if name := accessor.GetName(); name != "" {
		for _, msg := range apimachineryvalidation.NameIsDNSSubdomain(name, false) {
			errs = append(errs, field.Invalid(field.NewPath("metadata", "name"), name, msg))
		}
	}
	if k.Invariants != nil {
		errs = append(errs, k.Invariants(obj)...)
	}
	return errs
}

// StandInData returns a stand-in for data, the free-form field of that name, which must be a JSON object, and what is
// wrong with data. The stand-in is an empty object: the schema places nothing inside data, and the OpenAPI validation
// would otherwise parse all of it, many times its size in memory for an SBOM of tens of MiB. Absent data stays
// absent, for the OpenAPI to require.
func StandInData(data runtime.RawExtension) (runtime.RawExtension, field.ErrorList) {
	if len(data.Raw) == 0 {
		return data, nil
	}
	var errs field.ErrorList
	if value := bytes.TrimLeft(data.Raw, " \t\r\n"); len(value) == 0 || value[0] != '{' {
		errs = field.ErrorList{field.TypeInvalid(field.NewPath("data"), field.OmitValueType{}, "must be of type object")}
	}
	return runtime.RawExtension{Raw: []byte("{}")}, errs
}

// validators holds the schema validator of each definition that Validate has met, by its name, so that each
// definition is expanded once.
var validators sync.Map

// schemaValidator returns the validator of the definition name, in which each reference is replaced by the
// definition that it names, and metadata may be any object: the registry validates metadata itself.
func schemaValidator(name string) (validation.SchemaValidator, error) {
	if v, ok := validators.Load(name); ok {
		return v.(validation.SchemaValidator), nil
	}
	defs := openapi.GetOpenAPIDefinitions(func(key string) spec.Ref { return spec.MustCreateRef(key) })
	s, err := resolver.PopulateRefs(func(ref string) (*spec.Schema, bool) {
		if ref == (metav1.ObjectMeta{}).OpenAPIModelName() {
			return &spec.Schema{SchemaProps: spec.SchemaProps{Type: []string{"object"}}}, true
		}
		def, ok := defs[ref]
		return &def.Schema, ok
	}, name)
	if err != nil {
		return nil, err
	}
	v, _ := validators.LoadOrStore(name, validation.NewSchemaValidatorFromOpenAPI(s))
	return v.(validation.SchemaValidator), nil
}

// NewStore returns k's generic registry over options, with a strategy that validates by Validate on create and
// update.
func NewStore(k Kind, typer runtime.ObjectTyper, options generic.RESTOptionsGetter) (*genericregistry.Store, error) {
	s := strategy{ObjectTyper: typer, NameGenerator: names.SimpleNameGenerator, kind: k}
	store := &genericregistry.Store{
		NewFunc:                   k.New,
		NewListFunc:               k.NewList,
		DefaultQualifiedResource:  k.Resource,
		SingularQualifiedResource: schema.GroupResource{Group: k.Resource.Group, Resource: k.Singular},
		CreateStrategy:            s,
		UpdateStrategy:            s,
		DeleteStrategy:            s,
		TableConvertor:            tableOf(k),
	}
	var attrs storage.AttrFunc = storage.DefaultClusterScopedAttr
	if k.Namespaced {
		attrs = storage.DefaultNamespaceScopedAttr
	}
	if k.Fields != nil {
		attrs = attrs.WithFieldMutation(func(obj runtime.Object, set fields.Set) error {
			maps.Copy(set, k.Fields(obj))
			return nil
		})
	}
	if err := store.CompleteWithOptions(&generic.StoreOptions{RESTOptions: options, AttrFunc: attrs}); err != nil {
		return nil, err
	}
	return store, nil
}

// AddInternalKinds registers each kind's types as gv's internal version too: the same Go types, which the scheme
// converts by copying. A kind with Fields also accepts those as field selectors at gv, besides the metadata ones.
func AddInternalKinds(scheme *runtime.Scheme, gv schema.GroupVersion, kinds []Kind) {
	internal := schema.GroupVersion{Group: gv.Group, Version: runtime.APIVersionInternal}
	for _, k := range kinds {
		scheme.AddKnownTypes(internal, k.New(), k.NewList())
		if k.Fields == nil {
			continue
		}
		allowed := k.Fields(k.New())
		if err := scheme.AddFieldLabelConversionFunc(gv.WithKind(reflect.TypeOf(k.New()).Elem().Name()),
			func(label, value string) (string, string, error) {
				if _, ok := allowed[label]; ok {
					return label, value, nil
				}
				return runtime.DefaultMetaV1FieldSelectorConversion(label, value)
			}); err != nil {
			panic(err) // a duplicate registration of a kind of this program
		}
	}
}

// AddBetaKinds registers the types of the beta kinds at BetaVersion of group too: the Go types that they have at the
// stored version, with the field selectors that AddInternalKinds gives them there. It returns that group version.
func AddBetaKinds(scheme *runtime.Scheme, group string, kinds []Kind) schema.GroupVersion {
	gv := schema.GroupVersion{Group: group, Version: BetaVersion}
	kinds = slices.DeleteFunc(slices.Clone(kinds), func(k Kind) bool { return !k.Beta })
	for _, k := range kinds {
		scheme.AddKnownTypes(gv, k.New(), k.NewList())
	}
	metav1.AddToGroupVersion(scheme, gv)
	AddInternalKinds(scheme, gv, kinds)
	return gv
}

// APIGroupInfo returns gv's group with each kind's registry at gv.Version, and the storages of others, by their
// resources, which keep nothing in options; others may be nil. BetaVersion serves the same storages, without those of
// the kinds that aren't beta: a kind has one, whichever version a request names. The group offers the media types of
// codecs but protobuf, which the kinds don't implement: a client that asks for protobuf first, as the cluster's
// controllers do, gets JSON, where the server would fail to encode a response that holds the objects.
func APIGroupInfo(gv schema.GroupVersion, kinds []Kind, others map[string]rest.Storage, scheme *runtime.Scheme,
	codecs serializer.CodecFactory, options generic.RESTOptionsGetter) (*genericapiserver.APIGroupInfo, error) {
	info := genericapiserver.NewDefaultAPIGroupInfo(gv.Group, scheme, metav1.ParameterCodec, codecs)
	info.NegotiatedSerializer = withoutProtobuf{codecs}
	resources := maps.Clone(others)
	if resources == nil {
		resources = make(map[string]rest.Storage, len(kinds))
	}
	for _, k := range kinds {
		if _, ok := resources[k.Resource.Resource]; ok {
			return nil, fmt.Errorf("%s is served twice", k.Resource)
		}
		s, err := NewStore(k, scheme, options)
		if err != nil {
			return nil, err
		}
		resources[k.Resource.Resource] = withShortNames(s, k.ShortNames)
	}
	info.VersionedResourcesStorageMap[gv.Version] = resources
	beta := maps.Clone(resources)
	for _, k := range kinds {
		if !k.Beta {
			delete(beta, k.Resource.Resource)
		}
	}
	if len(beta) > 0 {
		info.VersionedResourcesStorageMap[BetaVersion] = beta
	}
	return &info, nil
}

// shortNamed is a store that tells discovery its resource's short names.
type shortNamed struct {
	*genericregistry.Store
	short []string
}

// ShortNames returns the resource's short names.
func (s shortNamed) ShortNames() []string { return s.short }

// withShortNames returns s itself when the kind has no short name, so that discovery lists none.
func withShortNames(s *genericregistry.Store, short []string) rest.Storage {
	if len(short) == 0 {
		return s
	}
	return shortNamed{Store: s, short: short}
}

// withoutProtobuf is a codec factory that offers no protobuf. A watch of metadata alone is then JSON too. A get or
// list of metadata is negotiated again against the generic server's metadata codecs, and stays protobuf.
type withoutProtobuf struct{ serializer.CodecFactory }

// SupportedMediaTypes returns the media types of the codec factory but protobuf.
func (w withoutProtobuf) SupportedMediaTypes() []runtime.SerializerInfo {
	return slices.DeleteFunc(slices.Clone(w.CodecFactory.SupportedMediaTypes()), func(s runtime.SerializerInfo) bool {
		return s.MediaType == runtime.ContentTypeProtobuf
	})
}

// strategy is the strategy of every kind: it validates by Validate, refuses every update of a kind that is written
// once, and finalizers and owner references on its create, and warns of nothing. It clears the managed fields of a kind
// that keeps none on every create, update and patch. It changes nothing else. An update needs no resource version, and
// never creates.
type strategy struct {
	runtime.ObjectTyper
	names.NameGenerator
	kind Kind
}

func (s strategy) NamespaceScoped() bool { return s.kind.Namespaced }

func (s strategy) PrepareForCreate(_ context.Context, obj runtime.Object) { s.clearManagedFields(obj) }

func (s strategy) PrepareForUpdate(_ context.Context, obj, _ runtime.Object) {
	s.clearManagedFields(obj)
}

// clearManagedFields clears the managed fields of obj when its kind keeps none.
func (s strategy) clearManagedFields(obj runtime.Object) {
	if m, err := meta.Accessor(obj); err == nil && s.kind.KeepsNoManagedFields {
		m.SetManagedFields(nil)
	}
}

func (s strategy) Validate(_ context.Context, obj runtime.Object) field.ErrorList {
	errs := Validate(s.kind, obj)
	m, err := meta.Accessor(obj)
	if err != nil || !s.kind.CreateOnly {
		return errs
	}
	if len(m.GetFinalizers()) > 0 {
		errs = append(errs, field.Forbidden(field.NewPath("metadata", "finalizers"),
			"a write-once object takes no finalizers: removing one would be an update"))
	}
	// The garbage collector patches an orphaned owner's reference out of each dependent, and the owner hangs in its
	// deletion while a dependent refuses that patch.
	if len(m.GetOwnerReferences()) > 0 {
		errs = append(errs, field.Forbidden(field.NewPath("metadata", "ownerReferences"),
			"a write-once object takes no owner references: the garbage collector would remove them by an update"))
	}
	return errs
}

func (s strategy) ValidateUpdate(_ context.Context, obj, _ runtime.Object) field.ErrorList {
	if s.kind.CreateOnly {
		return field.ErrorList{field.Forbidden(nil, "is written once")}
	}
	return Validate(s.kind, obj)
}

func (strategy) WarningsOnCreate(context.Context, runtime.Object) []string { return nil }

func (strategy) WarningsOnUpdate(context.Context, runtime.Object, runtime.Object) []string {
	return nil
}

func (strategy) Canonicalize(runtime.Object) {}

func (strategy) AllowCreateOnUpdate(context.Context) bool { return false }

// DefaultGarbageCollectionPolicy keeps a delete of a write-once object from adding the garbage collector's finalizers,
// whatever propagation it asks for. Every other kind keeps the generic registry's default.
func (s strategy) DefaultGarbageCollectionPolicy(context.Context) rest.GarbageCollectionPolicy {
	if s.kind.CreateOnly {
		return rest.Unsupported
	}
	return rest.DeleteDependents
}

func (strategy) AllowUnconditionalUpdate(context.Context) bool { return true }
