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

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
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

// reportColumns are the columns of the tables of both kinds of report. The counts are the summary's, which counts every
// result, those that the report has no room to list too.
var reportColumns = []registry.Column{
	{Definition: registry.StringColumn("Kind", "The kind of the resource that the report is about."),
		Cell: func(obj runtime.Object, _ time.Time) any { return asReport(obj).Scope.Kind }},
	{Definition: registry.StringColumn("Resource", "The name of the resource that the report is about."),
		Cell: func(obj runtime.Object, _ time.Time) any { return asReport(obj).Scope.Name }},
	{Definition: registry.StringColumn("Urgency",
		"How soon the most urgent finding that failed, is open or couldn't be checked asks somebody to act."),
		Cell: func(obj runtime.Object, _ time.Time) any {
			if step := asReport(obj).Labels[v1alpha1.LabelUrgency]; step != "" {
				return step
			}
			return nil
		}},
	countColumn("Failed", "The checks that failed.", 0, func(s v1alpha1.ReportSummary) *int32 { return s.Fail }),
	countColumn("Open", "The checks that no rule settled yet, which the security team looks at.", 0,
		func(s v1alpha1.ReportSummary) *int32 { return s.Warn }),
	countColumn("Not checked", "The checks that couldn't run, such as without the evidence they need.", 0,
		func(s v1alpha1.ReportSummary) *int32 { return s.Error }),
	{Definition: registry.StringColumn("Age", "How long ago the report was first written."),
		Cell: func(obj runtime.Object, now time.Time) any {
			return registry.AgeCell(asReport(obj).CreationTimestamp.Time, now)
		}},
	countColumn("Passed", "The checks that passed.", 1, func(s v1alpha1.ReportSummary) *int32 { return s.Pass }),
	countColumn("Skipped", "The checks that didn't apply.", 1, func(s v1alpha1.ReportSummary) *int32 { return s.Skip }),
}

// countColumn returns the column of a count of a report's summary, which count picks; its cell is nil without one.
// kubectl shows a column whose priority isn't 0 only with -o wide.
func countColumn(name, description string, priority int32, count func(v1alpha1.ReportSummary) *int32) registry.Column {
	return registry.Column{
		Definition: metav1.TableColumnDefinition{Name: name, Type: "integer", Priority: priority, Description: description},
		Cell: func(obj runtime.Object, _ time.Time) any {
			if n := count(asReport(obj).Summary); n != nil {
				return int64(*n) // a table row's deep copy takes an int64, and no int32
			}
			return nil
		},
	}
}

// asReport returns obj, a ResourceReport or a ClusterResourceReport, as a ResourceReport: the two kinds have the same
// fields.
func asReport(obj runtime.Object) *v1alpha1.ResourceReport {
	if r, ok := obj.(*v1alpha1.ClusterResourceReport); ok {
		return (*v1alpha1.ResourceReport)(r)
	}
	return obj.(*v1alpha1.ResourceReport)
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
		Beta:       true,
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
		Beta:       true,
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
		Columns: reportColumns,
	}, {
		Resource:   schema.GroupResource{Group: group, Resource: "clusterresourcereports"},
		Singular:   "clusterresourcereport",
		ShortNames: []string{"crr"},
		New:        func() runtime.Object { return &v1alpha1.ClusterResourceReport{} },
		NewList:    func() runtime.Object { return &v1alpha1.ClusterResourceReportList{} },
		Definition: v1alpha1.ClusterResourceReport{}.OpenAPIModelName(),
		Beta:       true,
		Fields:     func(obj runtime.Object) fields.Set { return scopeFields(obj.(*v1alpha1.ClusterResourceReport).Scope) },
		Invariants: func(obj runtime.Object) field.ErrorList {
			r := obj.(*v1alpha1.ClusterResourceReport)
			errs := rowKeys(r.Results)
			if r.Scope.Namespace != nil {
				errs = append(errs, field.Forbidden(scopeNamespace, "a ClusterResourceReport is about a cluster-scoped resource"))
			}
			return errs
		},
		Columns: reportColumns,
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

// Install adds the group to scheme at v1alpha1, at v1beta1 and at the internal version, and prefers v1beta1.
func Install(scheme *runtime.Scheme) error {
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		return err
	}
	registry.AddInternalKinds(scheme, v1alpha1.SchemeGroupVersion, Kinds())
	beta := registry.AddBetaKinds(scheme, v1alpha1.SchemeGroupVersion.Group, Kinds())
	return scheme.SetVersionPriority(beta, v1alpha1.SchemeGroupVersion)
}
