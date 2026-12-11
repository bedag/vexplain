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
	"time"

	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"k8s.io/utils/ptr"

	v1alpha1 "github.com/bedag/vexplain/api/cluster/v1alpha1"
	"github.com/bedag/vexplain/internal/apiserver/registry"
)

// maxKeyLength is the longest key of a report row's properties.
const maxKeyLength = 63

// scopeNamespace is the field that names the namespace of a report's resource.
var scopeNamespace = field.NewPath("scope", "namespace")

// scopeFields returns the fields that a list of reports selects by: the kind and the name of their resource.
func scopeFields(scope v1alpha1.ReportScope) fields.Set {
	return fields.Set{"scope.kind": scope.Kind, "scope.name": scope.Name}
}

// Kinds returns the kinds of the group: spokeevidences and clusterresourcereports, which are cluster-scoped, and
// resourcereports, which are namespaced.
func Kinds() []registry.Kind {
	group := v1alpha1.SchemeGroupVersion.Group
	return []registry.Kind{{
		Resource:   schema.GroupResource{Group: group, Resource: "spokeevidences"},
		Singular:   "spokeevidence",
		ShortNames: []string{"sev"},
		New:        func() runtime.Object { return &v1alpha1.SpokeEvidence{} },
		NewList:    func() runtime.Object { return &v1alpha1.SpokeEvidenceList{} },
		Definition: v1alpha1.SpokeEvidence{}.OpenAPIModelName(),
		StandIn: func(obj runtime.Object) (runtime.Object, field.ErrorList) {
			e := *obj.(*v1alpha1.SpokeEvidence)
			var errs field.ErrorList
			e.Data, errs = registry.StandInData(e.Data)
			e.BinaryData = nil // the request limit bounds it, and the server never decodes it
			return &e, errs
		},
		KeepsNoManagedFields: true,
		Invariants: func(obj runtime.Object) field.ErrorList {
			e := obj.(*v1alpha1.SpokeEvidence)
			errs := registry.EvidenceForm(e.Data, e.BinaryData, (*string)(e.DataContentEncoding))
			// The copier and a reader find a record by its name and its labels, so a record whose own disagreed with its
			// fields would hide from them or twin another.
			return append(errs, registry.EvidenceIdentity(e.Name, v1alpha1.EvidenceName(e.Type, e.Subject, e.Source),
				e.Labels, e.DerivedLabels())...)
		},
		Columns: []registry.Column{
			{Definition: registry.StringColumn("Type", "The evidence type."),
				Cell: func(obj runtime.Object, _ time.Time) any { return obj.(*v1alpha1.SpokeEvidence).Type }},
			{Definition: registry.StringColumn("Subject", "What the record is about."),
				Cell: func(obj runtime.Object, _ time.Time) any {
					s := obj.(*v1alpha1.SpokeEvidence).Subject
					return registry.SubjectCell(s.Group, s.Kind, s.Namespace, s.Name)
				}},
			{Definition: registry.StringColumn("Source", "The Collector that delivered the record."),
				Cell: func(obj runtime.Object, _ time.Time) any { return obj.(*v1alpha1.SpokeEvidence).Source }},
			{Definition: registry.StringColumn("Coverage", "How much of the subject the record covers."),
				Cell: func(obj runtime.Object, _ time.Time) any {
					return registry.CoverageCell(obj.(*v1alpha1.SpokeEvidence).CoveragePercent)
				}},
			{Definition: registry.StringColumn("Age", "How long ago the record was made."),
				Cell: func(obj runtime.Object, now time.Time) any {
					return registry.AgeCell(obj.(*v1alpha1.SpokeEvidence).Time.Time, now)
				}},
		},
	}, {
		Resource:   schema.GroupResource{Group: group, Resource: "resourcereports"},
		Singular:   "resourcereport",
		ShortNames: []string{"rr"},
		Namespaced: true,
		New:        func() runtime.Object { return &v1alpha1.ResourceReport{} },
		NewList:    func() runtime.Object { return &v1alpha1.ResourceReportList{} },
		Definition: v1alpha1.ResourceReport{}.OpenAPIModelName(),
		Fields:     func(obj runtime.Object) fields.Set { return scopeFields(obj.(*v1alpha1.ResourceReport).Scope) },
		Invariants: func(obj runtime.Object) field.ErrorList {
			// A report in another namespace than its resource's would show that namespace's findings to the viewers of
			// its own.
			r := obj.(*v1alpha1.ResourceReport)
			errs := rowKeys(r.Results)
			if ns := ptr.Deref(r.Scope.Namespace, ""); ns != r.Namespace {
				errs = append(errs, field.Invalid(scopeNamespace, ns, "must be the report's own namespace"))
			}
			return errs
		},
	}, {
		Resource:   schema.GroupResource{Group: group, Resource: "clusterresourcereports"},
		Singular:   "clusterresourcereport",
		ShortNames: []string{"crr"},
		New:        func() runtime.Object { return &v1alpha1.ClusterResourceReport{} },
		NewList:    func() runtime.Object { return &v1alpha1.ClusterResourceReportList{} },
		Definition: v1alpha1.ClusterResourceReport{}.OpenAPIModelName(),
		Fields:     func(obj runtime.Object) fields.Set { return scopeFields(obj.(*v1alpha1.ClusterResourceReport).Scope) },
		Invariants: func(obj runtime.Object) field.ErrorList {
			r := obj.(*v1alpha1.ClusterResourceReport)
			errs := rowKeys(r.Results)
			if r.Scope.Namespace != nil {
				errs = append(errs, field.Forbidden(scopeNamespace, "a ClusterResourceReport is about a cluster-scoped resource"))
			}
			return errs
		},
	}}
}

// rowKeys refuses a key of a row's properties above maxKeyLength: openapi-gen writes no propertyNames, so the schema
// can't hold it.
func rowKeys(results []v1alpha1.ReportResult) field.ErrorList {
	var errs field.ErrorList
	for i, r := range results {
		for k := range r.Properties {
			if len(k) > maxKeyLength {
				errs = append(errs, field.TooLong(field.NewPath("results").Index(i).Child("properties"), k, maxKeyLength))
			}
		}
	}
	return errs
}

// Install adds the group to scheme at v1alpha1 and at the internal version, and prefers v1alpha1.
func Install(scheme *runtime.Scheme) error {
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		return err
	}
	registry.AddInternalKinds(scheme, v1alpha1.SchemeGroupVersion, Kinds())
	return scheme.SetVersionPriority(v1alpha1.SchemeGroupVersion)
}
