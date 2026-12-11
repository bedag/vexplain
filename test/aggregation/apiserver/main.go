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

// Command apiserver is the end-to-end suite's check that kube-apiserver's aggregation layer passes large objects to a
// server on k8s.io/apiserver. It serves the spoke's SpokeEvidence type as bigevidences, under a group of its own,
// aggregation.vexplain.bedag.ch, from memory, so that nothing of it meets vexplain's own API servers. No resource of
// vexplain's has that name, and no name that the suite expects no server to serve, such as evidence, resolves to this
// group, not even from kubectl's discovery cache once the suite has deleted it.
package main

import (
	"context"
	"os"
	"strconv"
	"sync"

	"github.com/spf13/pflag"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metainternalversion "k8s.io/apimachinery/pkg/apis/meta/internalversion"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/runtime/serializer"
	"k8s.io/apimachinery/pkg/watch"
	openapinamer "k8s.io/apiserver/pkg/endpoints/openapi"
	"k8s.io/apiserver/pkg/registry/rest"
	genericapiserver "k8s.io/apiserver/pkg/server"
	genericoptions "k8s.io/apiserver/pkg/server/options"
	"k8s.io/apiserver/pkg/util/compatibility"
	"k8s.io/klog/v2"

	clusterv1alpha1 "github.com/bedag/vexplain/api/cluster/v1alpha1"
	"github.com/bedag/vexplain/internal/apiserver/openapi"
)

var (
	groupVersion = schema.GroupVersion{Group: "aggregation.vexplain.bedag.ch", Version: "v1alpha1"}
	resource     = groupVersion.WithResource("bigevidences").GroupResource()
)

func main() {
	if err := run(); err != nil {
		klog.ErrorS(err, "The aggregation API server stopped")
		os.Exit(1)
	}
}

func run() error {
	scheme := runtime.NewScheme()
	// The options of a request, which the generic server decodes as v1 of the empty group. This also registers the
	// unversioned Status and discovery types, as the sample-apiserver does by hand.
	metav1.AddToGroupVersion(scheme, schema.GroupVersion{Version: "v1"})
	// The same Go types serve the external and the internal version, so the scheme converts between them by setting
	// the kind, and needs no conversion functions.
	for _, version := range []string{groupVersion.Version, runtime.APIVersionInternal} {
		scheme.AddKnownTypes(schema.GroupVersion{Group: groupVersion.Group, Version: version},
			&clusterv1alpha1.SpokeEvidence{}, &clusterv1alpha1.SpokeEvidenceList{})
	}
	metav1.AddToGroupVersion(scheme, groupVersion)
	codecs := serializer.NewCodecFactory(scheme)

	options := genericoptions.NewRecommendedOptions("", nil)
	// The objects live in a map, and the server reads nothing of the cluster but what delegated authentication and
	// authorization need.
	options.Etcd, options.CoreAPI, options.Admission = nil, nil, nil
	// kube-apiserver applies priority and fairness before it proxies a request.
	options.Features.EnablePriorityAndFairness = false
	options.SecureServing.BindPort = 8443
	options.AddFlags(pflag.CommandLine)
	// The generic server's own default, which the suite raises to show what a large object needs.
	maxRequestBytes := pflag.Int64("max-request-bytes", 3<<20, "The most that the body of a request may carry, in bytes.")
	pflag.Parse()

	config := genericapiserver.NewRecommendedConfig(codecs)
	config.EffectiveVersion = compatibility.DefaultBuildEffectiveVersion()
	// shortcut: openapi-gen names vexplain's types by their Go path and the namer by their model name, so no definition
	// carries its kind, and the field manager logs on each create that it finds no type for Evidence. Managed fields
	// are no part of what the suite proves; +k8s:openapi-model-package on the API packages ends it.
	namer := openapinamer.NewDefinitionNamer(scheme)
	config.OpenAPIConfig = genericapiserver.DefaultOpenAPIConfig(openapi.GetOpenAPIDefinitions, namer)
	config.OpenAPIV3Config = genericapiserver.DefaultOpenAPIV3Config(openapi.GetOpenAPIDefinitions, namer)
	if err := options.ApplyTo(config); err != nil {
		return err
	}
	config.MaxRequestBodyBytes = *maxRequestBytes

	server, err := config.Complete().New("aggregation-apiserver", genericapiserver.NewEmptyDelegate())
	if err != nil {
		return err
	}
	group := genericapiserver.NewDefaultAPIGroupInfo(groupVersion.Group, scheme, metav1.ParameterCodec, codecs)
	group.VersionedResourcesStorageMap[groupVersion.Version] = map[string]rest.Storage{resource.Resource: newEvidences()}
	if err := server.InstallAPIGroup(&group); err != nil {
		return err
	}
	return server.PrepareRun().RunWithContext(genericapiserver.SetupSignalContext())
}

// evidences keeps Evidence in a map, and does what the suite needs and nothing more. A stored object never leaves it:
// each response and each watcher gets a copy, since encoding an object sets its kind for a moment.
type evidences struct {
	rest.TableConvertor
	events *watch.Broadcaster

	mu      sync.Mutex
	objects map[string]*clusterv1alpha1.SpokeEvidence
	version uint64
}

func newEvidences() *evidences {
	return &evidences{
		TableConvertor: rest.NewDefaultTableConvertor(resource),
		events:         watch.NewBroadcaster(100, watch.WaitIfChannelFull),
		objects:        map[string]*clusterv1alpha1.SpokeEvidence{},
	}
}

func (*evidences) New() runtime.Object     { return &clusterv1alpha1.SpokeEvidence{} }
func (*evidences) NewList() runtime.Object { return &clusterv1alpha1.SpokeEvidenceList{} }
func (s *evidences) Destroy()              { s.events.Shutdown() }
func (*evidences) NamespaceScoped() bool   { return false }
func (*evidences) GetSingularName() string { return "bigevidence" }

// Create stores obj at a resource version that rises with each create.
func (s *evidences) Create(ctx context.Context, obj runtime.Object, createValidation rest.ValidateObjectFunc,
	_ *metav1.CreateOptions) (runtime.Object, error) {
	if createValidation != nil {
		if err := createValidation(ctx, obj); err != nil {
			return nil, err
		}
	}
	evidence := obj.(*clusterv1alpha1.SpokeEvidence)
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, taken := s.objects[evidence.Name]; taken {
		return nil, apierrors.NewAlreadyExists(resource, evidence.Name)
	}
	s.version++
	evidence.ResourceVersion = strconv.FormatUint(s.version, 10)
	stored := evidence.DeepCopy()
	s.objects[evidence.Name] = stored
	return evidence, s.events.Action(watch.Added, stored)
}

func (s *evidences) Get(_ context.Context, name string, _ *metav1.GetOptions) (runtime.Object, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if evidence, ok := s.objects[name]; ok {
		return evidence.DeepCopy(), nil
	}
	return nil, apierrors.NewNotFound(resource, name)
}

func (s *evidences) List(_ context.Context, options *metainternalversion.ListOptions) (runtime.Object, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	list := &clusterv1alpha1.SpokeEvidenceList{ListMeta: metav1.ListMeta{ResourceVersion: strconv.FormatUint(s.version, 10)}}
	for _, evidence := range s.objects {
		if selects(options, evidence) {
			list.Items = append(list.Items, *evidence.DeepCopy())
		}
	}
	return list, nil
}

// Watch sends an Added event for each object that exists, for the resource version "" or "0" as for a watch from the
// start, and then one for each create.
func (s *evidences) Watch(_ context.Context, options *metainternalversion.ListOptions) (watch.Interface, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var existing []watch.Event
	if options.ResourceVersion == "" || options.ResourceVersion == "0" {
		for _, evidence := range s.objects {
			existing = append(existing, watch.Event{Type: watch.Added, Object: evidence})
		}
	}
	w, err := s.events.WatchWithPrefix(existing)
	if err != nil {
		return nil, err
	}
	return watch.Filter(w, func(event watch.Event) (watch.Event, bool) {
		evidence := event.Object.(*clusterv1alpha1.SpokeEvidence)
		if !selects(options, evidence) {
			return event, false
		}
		event.Object = evidence.DeepCopy()
		return event, true
	}), nil
}

// selects reports whether the field selector of options, which can name metadata.name, selects evidence.
func selects(options *metainternalversion.ListOptions, evidence *clusterv1alpha1.SpokeEvidence) bool {
	return options.FieldSelector == nil || options.FieldSelector.Matches(fields.Set{"metadata.name": evidence.Name})
}
