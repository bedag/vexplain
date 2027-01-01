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

// Package fleet declares the kinds that the hub's API server serves, fleet.vexplain.bedag.ch, and their invariants.
// It never imports the spoke's code: the spoke's versioned API is the only contract between them.
package fleet

import (
	"regexp"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"k8s.io/utils/ptr"

	v1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	v1beta1 "github.com/bedag/vexplain/api/fleet/v1beta1"
	"github.com/bedag/vexplain/internal/apiserver/registry"
)

// maxKeyLength is the longest key of a result's properties or finding.
const maxKeyLength = 63

// maxOutputBytes is the most bytes that a ledger entry's output may hold, as stored.
const maxOutputBytes = 4 << 20

// digest matches what follows the playbook's name and its dash in a result's name.
var digest = regexp.MustCompile(`^[0-9a-f]{40}$`)

// Kinds returns the kinds of the group, hubevidences, results, ledgerentries and collectorheartbeats, all cluster-scoped. The ledger's entries
// are written once, and kept: they can't be rebuilt.
func Kinds() []registry.Kind {
	group := v1beta1.SchemeGroupVersion.Group
	return []registry.Kind{{
		Resource:   schema.GroupResource{Group: group, Resource: "hubevidences"},
		Singular:   "hubevidence",
		ShortNames: []string{"hev"},
		New:        func() runtime.Object { return &v1beta1.HubEvidence{} },
		NewList:    func() runtime.Object { return &v1beta1.HubEvidenceList{} },
		Definition: v1beta1.HubEvidence{}.OpenAPIModelName(),
		Beta:       true,
		StandIn: func(obj runtime.Object) (runtime.Object, field.ErrorList) {
			e := *obj.(*v1beta1.HubEvidence)
			var errs field.ErrorList
			e.Data, errs = registry.StandInData(e.Data)
			e.BinaryData = nil // the request limit bounds it, and the server never decodes it
			return &e, errs
		},
		KeepsNoManagedFields: true,
		Invariants: func(obj runtime.Object) field.ErrorList {
			e := obj.(*v1beta1.HubEvidence)
			errs := registry.EvidenceForm(e.Data, e.BinaryData, (*string)(e.DataContentEncoding))
			// The engine, the copier and a reader of the triage plane find a record by its name and its labels, so a
			// record whose own disagreed with its fields would hide from them or twin another.
			errs = append(errs, registry.EvidenceIdentity(e.Name, v1beta1.EvidenceName(e.Type, e.Subject, e.Source, e.Cluster),
				e.Labels, e.DerivedLabels())...)
			// A record holds what one cluster delivered, so each cluster that it names is its own. What the hub produces,
			// a record without a cluster, may name any: a hub collector's records about Kubernetes objects do.
			if e.Cluster == nil {
				return errs
			}
			check := func(path *field.Path, cluster *string) {
				if cluster != nil && *cluster != *e.Cluster {
					errs = append(errs, field.Invalid(path, *cluster, "must be the record's cluster"))
				}
			}
			check(field.NewPath("subject", "cluster"), e.Subject.Cluster)
			for i, r := range e.Resources {
				check(field.NewPath("resources").Index(i).Child("cluster"), r.Cluster)
			}
			return errs
		},
		Columns: []registry.Column{
			{Definition: registry.StringColumn("Type", "The evidence type."),
				Cell: func(obj runtime.Object, _ time.Time) any { return obj.(*v1beta1.HubEvidence).Type }},
			{Definition: registry.StringColumn("Subject", "What the record is about."),
				Cell: func(obj runtime.Object, _ time.Time) any {
					s := obj.(*v1beta1.HubEvidence).Subject
					return registry.SubjectCell(s.Group, s.Kind, s.Namespace, s.Name)
				}},
			{Definition: registry.StringColumn("Source", "The Collector that delivered the record."),
				Cell: func(obj runtime.Object, _ time.Time) any { return obj.(*v1beta1.HubEvidence).Source }},
			{Definition: registry.StringColumn("Cluster", "The cluster that the record came from."),
				Cell: func(obj runtime.Object, _ time.Time) any {
					if c := obj.(*v1beta1.HubEvidence).Cluster; c != nil {
						return *c
					}
					return nil
				}},
			{Definition: registry.StringColumn("Coverage", "How much of the subject the record covers."),
				Cell: func(obj runtime.Object, _ time.Time) any {
					return registry.CoverageCell(obj.(*v1beta1.HubEvidence).CoveragePercent)
				}},
			{Definition: registry.StringColumn("Age", "How long ago the record was made."),
				Cell: func(obj runtime.Object, now time.Time) any {
					return registry.AgeCell(obj.(*v1beta1.HubEvidence).Time.Time, now)
				}},
		},
	}, {
		Resource:   schema.GroupResource{Group: group, Resource: "results"},
		Singular:   "result",
		New:        func() runtime.Object { return &v1beta1.Result{} },
		NewList:    func() runtime.Object { return &v1beta1.ResultList{} },
		Definition: v1beta1.Result{}.OpenAPIModelName(),
		Beta:       true,
		Invariants: func(obj runtime.Object) field.ErrorList {
			r := obj.(*v1beta1.Result)
			var errs field.ErrorList
			if r.Resource.Cluster == nil {
				errs = append(errs, field.Required(field.NewPath("resource", "cluster"), "a result reaches a resource in one cluster"))
			}
			// The engine lists a playbook's and subject's results by their labels, and deletes those that a run didn't
			// make; the report builder lists a cluster's by its label. A result whose labels disagreed with its fields
			// would hide from the one and show to the other.
			derived := r.DerivedLabels()
			errs = append(errs, registry.DerivedLabels(r.Labels, derived, "result")...)
			errs = append(errs, registry.UnderivedLabels(r.Labels, derived, "result",
				"fleet.vexplain.bedag.ch/", v1beta1.FindingLabelPrefix)...)
			// Only the name's form: the engine hashes the finding as the rule gave it, before it fits the finding into
			// the result, so that two findings that read alike once they fit keep two names.
			if d, ok := strings.CutPrefix(r.Name, r.Playbook+"-"); !ok || !digest.MatchString(d) {
				errs = append(errs, field.Invalid(field.NewPath("metadata", "name"), r.Name,
					"must be the playbook's name, a dash and 40 lowercase hex digits"))
			}
			// openapi-gen writes no propertyNames, so the keys' bound, a rule's propertiesExpression and the Playbook's
			// own, is held here.
			for name, m := range map[string]map[string]string{"properties": r.Properties, "finding": r.Finding} {
				for k := range m {
					if len(k) > maxKeyLength {
						errs = append(errs, field.TooLong(field.NewPath(name), k, maxKeyLength))
					}
				}
			}
			return errs
		},
		// The engine is a result's one writer, and nothing applies one, so recording which program set which field
		// would be work for nothing.
		KeepsNoManagedFields: true,
		Columns: []registry.Column{
			{Definition: registry.StringColumn("Cluster", "The cluster of the resource."),
				Cell: func(obj runtime.Object, _ time.Time) any {
					return ptr.Deref(obj.(*v1beta1.Result).Resource.Cluster, "")
				}},
			{Definition: registry.StringColumn("Resource", "The resource that the result is about."),
				Cell: func(obj runtime.Object, _ time.Time) any {
					r := obj.(*v1beta1.Result).Resource
					return registry.SubjectCell(nil, r.Kind, r.Namespace, r.Name)
				}},
			{Definition: registry.StringColumn("Outcome", "What the rule found."),
				Cell: func(obj runtime.Object, _ time.Time) any { return string(obj.(*v1beta1.Result).Outcome) }},
			{Definition: registry.StringColumn("Urgency", "How soon the result needs a person, where a rule says."),
				Cell: func(obj runtime.Object, _ time.Time) any {
					return nilIfEmpty(obj.(*v1beta1.Result).Properties[v1beta1.PropertyUrgency])
				}},
			{Definition: registry.StringColumn("Rule", "The rule that settled the result."),
				Cell: func(obj runtime.Object, _ time.Time) any {
					return nilIfEmpty(ptr.Deref(obj.(*v1beta1.Result).Rule, ""))
				}},
			{Definition: registry.StringColumn("Message", "Why the rule found what it did."),
				Cell: func(obj runtime.Object, _ time.Time) any {
					return nilIfEmpty(ptr.Deref(obj.(*v1beta1.Result).Message, ""))
				}},
			{Definition: registry.StringColumn("Age", "How long ago the result last changed."),
				Cell: func(obj runtime.Object, now time.Time) any {
					return registry.AgeCell(obj.(*v1beta1.Result).Time.Time, now)
				}},
			{Definition: metav1.TableColumnDefinition{Name: "Finding", Type: "string", Priority: 1,
				Description: "The fields of the finding that the result is about."},
				Cell: func(obj runtime.Object, _ time.Time) any {
					f := obj.(*v1beta1.Result).Finding
					if len(f) == 0 {
						return nil
					}
					return labels.FormatLabels(f)
				}},
		},
	}, {
		Resource:   schema.GroupResource{Group: group, Resource: "ledgerentries"},
		Singular:   "ledgerentry",
		New:        func() runtime.Object { return &v1alpha1.LedgerEntry{} },
		NewList:    func() runtime.Object { return &v1alpha1.LedgerEntryList{} },
		Definition: v1alpha1.LedgerEntry{}.OpenAPIModelName(),
		StandIn: func(obj runtime.Object) (runtime.Object, field.ErrorList) {
			e := *obj.(*v1alpha1.LedgerEntry)
			e.Output = nil // the invariants bound it, and the server never decodes it
			return &e, nil
		},
		KeepsNoManagedFields: true,
		CreateOnly:           true,
		Kept:                 true,
		Invariants: func(obj runtime.Object) field.ErrorList {
			e := obj.(*v1alpha1.LedgerEntry)
			var errs field.ErrorList
			if len(e.Output) > maxOutputBytes {
				errs = append(errs, field.TooLong(field.NewPath("output"), field.OmitValueType{}, maxOutputBytes))
			}
			if e.OutputContentEncoding != nil && len(e.Output) == 0 {
				errs = append(errs, field.Forbidden(field.NewPath("outputContentEncoding"), "only an output is encoded"))
			}
			// A reader lists a run by its labels, and the triage controller learns from the submission label that a
			// run ended, so an entry whose name or labels disagreed with its fields would hide, twin another, or end a
			// run that hasn't ended.
			named := v1alpha1.LedgerEntry{Assessment: e.Assessment, Attempt: e.Attempt, ID: e.ID}
			named.Identify()
			if e.Name != named.Name {
				errs = append(errs, field.Invalid(field.NewPath("metadata", "name"), e.Name,
					"must be "+named.Name+", as the entry's assessment, attempt and id give it"))
			}
			derived := e.DerivedLabels()
			errs = append(errs, registry.DerivedLabels(e.Labels, derived, "entry")...)
			if _, ok := derived[v1alpha1.LabelSubmission]; !ok {
				if _, ok := e.Labels[v1alpha1.LabelSubmission]; ok {
					errs = append(errs, field.Forbidden(field.NewPath("metadata", "labels").Key(v1alpha1.LabelSubmission),
						"only a Submission carries it"))
				}
			}
			// The ledger's name is the lock between two agents that take a case at once, and only the first entry has it.
			if _, ok := derived[v1alpha1.LabelStart]; !ok {
				if _, ok := e.Labels[v1alpha1.LabelStart]; ok {
					errs = append(errs, field.Forbidden(field.NewPath("metadata", "labels").Key(v1alpha1.LabelStart),
						"only a Start carries it"))
				}
			} else if e.ID != "ev-1" {
				errs = append(errs, field.Invalid(field.NewPath("id"), e.ID, "a Start is the run's first entry, ev-1"))
			}
			return errs
		},
		Columns: []registry.Column{
			{Definition: registry.StringColumn("ID", "The entry's ID in its run."),
				Cell: func(obj runtime.Object, _ time.Time) any { return obj.(*v1alpha1.LedgerEntry).ID }},
			{Definition: registry.StringColumn("Kind", "What the entry records."),
				Cell: func(obj runtime.Object, _ time.Time) any { return string(obj.(*v1alpha1.LedgerEntry).EntryKind) }},
			{Definition: registry.StringColumn("Tool", "The tool that the agent called."),
				Cell: func(obj runtime.Object, _ time.Time) any {
					if t := obj.(*v1alpha1.LedgerEntry).Tool; t != nil {
						return *t
					}
					return nil
				}},
			{Definition: registry.StringColumn("Result", "Whether the call succeeded."),
				Cell: func(obj runtime.Object, _ time.Time) any { return string(obj.(*v1alpha1.LedgerEntry).CallResult) }},
			{Definition: registry.StringColumn("Age", "How long ago the entry was made."),
				Cell: func(obj runtime.Object, now time.Time) any {
					return registry.AgeCell(obj.(*v1alpha1.LedgerEntry).Time.Time, now)
				}},
		},
	}, {
		Resource:   schema.GroupResource{Group: group, Resource: "collectorheartbeats"},
		Singular:   "collectorheartbeat",
		New:        func() runtime.Object { return &v1alpha1.CollectorHeartbeat{} },
		NewList:    func() runtime.Object { return &v1alpha1.CollectorHeartbeatList{} },
		Definition: v1alpha1.CollectorHeartbeat{}.OpenAPIModelName(),
		// The hub writes each heartbeat again with every renewal of its streams, so tracking its fields would be work
		// for nothing.
		KeepsNoManagedFields: true,
		Columns: []registry.Column{
			{Definition: registry.StringColumn("Cluster", "The cluster that the Collector runs in."),
				Cell: func(obj runtime.Object, _ time.Time) any { return obj.(*v1alpha1.CollectorHeartbeat).Cluster }},
			{Definition: registry.StringColumn("Collector", "The Collector's name."),
				Cell: func(obj runtime.Object, _ time.Time) any { return obj.(*v1alpha1.CollectorHeartbeat).Collector }},
			{Definition: registry.StringColumn("Version", "The version that the collector reported."),
				Cell: func(obj runtime.Object, _ time.Time) any {
					if v := obj.(*v1alpha1.CollectorHeartbeat).Version; v != nil {
						return *v
					}
					return nil
				}},
			{Definition: registry.StringColumn("Stream", "The state of each stream."),
				Cell: func(obj runtime.Object, _ time.Time) any {
					if s := obj.(*v1alpha1.CollectorHeartbeat).StreamStates(); s != "" {
						return s
					}
					return nil
				}},
			{Definition: registry.StringColumn("Available", "Whether every stream renewed within the grace."),
				Cell: func(obj runtime.Object, now time.Time) any { return obj.(*v1alpha1.CollectorHeartbeat).Available(now) }},
			{Definition: registry.StringColumn("Renewed", "How long ago the oldest stream renewed."),
				Cell: func(obj runtime.Object, now time.Time) any {
					if t, ok := obj.(*v1alpha1.CollectorHeartbeat).OldestRenewal(); ok {
						return registry.AgeCell(t, now)
					}
					return nil
				}},
		},
	}}
}

// nilIfEmpty returns s as a cell, nil when it is empty: <none>.
func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// Install adds the group to scheme at v1alpha1 and at the internal version, and the beta kinds and the rows at v1beta1
// too. It prefers v1beta1.
func Install(scheme *runtime.Scheme) error {
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		return err
	}
	registry.AddInternalKinds(scheme, v1beta1.SchemeGroupVersion, Kinds())
	beta := registry.AddBetaKinds(scheme, v1beta1.SchemeGroupVersion.Group, Kinds())
	// The rows are no stored kind, so Kinds leaves them out; their storage is read-only and comes with their server.
	for _, gv := range []schema.GroupVersion{beta, {Group: beta.Group, Version: runtime.APIVersionInternal}} {
		scheme.AddKnownTypes(gv, &v1beta1.EvidenceRow{}, &v1beta1.EvidenceRowList{})
	}
	// Every field selector reaches the rows' storage, which says itself what it can't choose by, metadata.name included.
	for _, gv := range []schema.GroupVersion{beta, v1beta1.SchemeGroupVersion} {
		if err := scheme.AddFieldLabelConversionFunc(gv.WithKind("EvidenceRow"),
			func(label, value string) (string, string, error) { return label, value, nil }); err != nil {
			return err
		}
	}
	return scheme.SetVersionPriority(beta, v1beta1.SchemeGroupVersion)
}
