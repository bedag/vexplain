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

// Package cluster declares the kinds that the spoke's API server serves, cluster.vexplain.bedag.ch, and their
// invariants. It never imports the hub's code: the spoke's versioned API is the only contract between them.
package cluster

import (
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"k8s.io/utils/ptr"

	v1alpha1 "github.com/bedag/vexplain/api/cluster/v1alpha1"
	"github.com/bedag/vexplain/internal/apiserver/registry"
)

// scopeNamespace is the field that names the namespace of a report's resource.
var scopeNamespace = field.NewPath("scope", "namespace")

// Kinds returns the kinds of the group: evidences and clusterresourcereports, which are cluster-scoped, and
// resourcereports, which are namespaced.
func Kinds() []registry.Kind {
	group := v1alpha1.SchemeGroupVersion.Group
	return []registry.Kind{{
		Resource:   schema.GroupResource{Group: group, Resource: "evidences"},
		Singular:   "evidence",
		New:        func() runtime.Object { return &v1alpha1.Evidence{} },
		NewList:    func() runtime.Object { return &v1alpha1.EvidenceList{} },
		Definition: v1alpha1.Evidence{}.OpenAPIModelName(),
		StandIn: func(obj runtime.Object) (runtime.Object, field.ErrorList) {
			e := *obj.(*v1alpha1.Evidence)
			var errs field.ErrorList
			e.Data, errs = registry.StandInData(e.Data)
			return &e, errs
		},
		KeepsNoManagedFields: true,
	}, {
		Resource:   schema.GroupResource{Group: group, Resource: "resourcereports"},
		Singular:   "resourcereport",
		Namespaced: true,
		New:        func() runtime.Object { return &v1alpha1.ResourceReport{} },
		NewList:    func() runtime.Object { return &v1alpha1.ResourceReportList{} },
		Definition: v1alpha1.ResourceReport{}.OpenAPIModelName(),
		Invariants: func(obj runtime.Object) field.ErrorList {
			// A report in another namespace than its resource's would show that namespace's findings to the viewers of
			// its own.
			r := obj.(*v1alpha1.ResourceReport)
			if ns := ptr.Deref(r.Scope.Namespace, ""); ns != r.Namespace {
				return field.ErrorList{field.Invalid(scopeNamespace, ns, "must be the report's own namespace")}
			}
			return nil
		},
	}, {
		Resource:   schema.GroupResource{Group: group, Resource: "clusterresourcereports"},
		Singular:   "clusterresourcereport",
		New:        func() runtime.Object { return &v1alpha1.ClusterResourceReport{} },
		NewList:    func() runtime.Object { return &v1alpha1.ClusterResourceReportList{} },
		Definition: v1alpha1.ClusterResourceReport{}.OpenAPIModelName(),
		Invariants: func(obj runtime.Object) field.ErrorList {
			if obj.(*v1alpha1.ClusterResourceReport).Scope.Namespace != nil {
				return field.ErrorList{field.Forbidden(scopeNamespace, "a ClusterResourceReport is about a cluster-scoped resource")}
			}
			return nil
		},
	}}
}

// Install adds the group to scheme at v1alpha1 and at the internal version, and prefers v1alpha1.
func Install(scheme *runtime.Scheme) error {
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		return err
	}
	registry.AddInternalKinds(scheme, v1alpha1.SchemeGroupVersion, Kinds())
	return scheme.SetVersionPriority(v1alpha1.SchemeGroupVersion)
}
