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

package fleet_test

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/yaml"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/apiserver/fleet"
	"github.com/bedag/vexplain/internal/apiserver/registry"
)

const (
	clusterA, clusterB = "cluster-a", "cluster-b"
	metadataName       = "metadata.name"
	workloadsName      = "workloads"
	version            = "0.3.1"
)

// validate validates obj as the kind of the fleet group that it is.
func validate(t *testing.T, obj runtime.Object) field.ErrorList {
	t.Helper()
	for _, k := range fleet.Kinds() {
		if reflect.TypeOf(k.New()) == reflect.TypeOf(obj) {
			return registry.Validate(k, obj)
		}
	}
	t.Fatalf("the fleet group has no kind %T", obj)
	return nil
}

// shop returns the Deployment shop in team-a of cluster.
func shop(cluster string) fleetv1alpha1.ObjectRef {
	return fleetv1alpha1.ObjectRef{
		Cluster: ptr.To(cluster), Group: ptr.To("apps"), Kind: "Deployment", Namespace: ptr.To("team-a"), Name: "shop",
	}
}

func TestAnEvidenceHoldsOneClustersRecord(t *testing.T) {
	image := fleetv1alpha1.ObjectRef{Group: ptr.To("vexplain.bedag.ch"), Kind: "Image", Name: "sha256:aa11"}
	for name, tc := range map[string]struct {
		cluster   *string
		subject   fleetv1alpha1.ObjectRef
		resources []fleetv1alpha1.ObjectRef
		refused   string // the field refused; empty when the record passes
	}{
		"a subject of another cluster":          {ptr.To(clusterA), shop(clusterB), nil, "subject.cluster"},
		"a resource of another cluster":         {ptr.To(clusterA), image, []fleetv1alpha1.ObjectRef{shop(clusterA), shop(clusterB)}, "resources[1].cluster"},
		"an image and resources of its cluster": {ptr.To(clusterA), image, []fleetv1alpha1.ObjectRef{shop(clusterA), shop(clusterA)}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			e := &fleetv1alpha1.HubEvidence{
				Cluster:   tc.cluster,
				Type:      "example.sbom.v1alpha1",
				Source:    "workloads",
				Time:      metav1.NewTime(time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)),
				Subject:   tc.subject,
				Resources: tc.resources,
				Data:      runtime.RawExtension{Raw: []byte(`{}`)},
			}
			e.Identify()
			errs := validate(t, e)
			if tc.refused == "" {
				require.Empty(t, errs)
				return
			}
			require.Len(t, errs, 1, errs)
			require.Equal(t, field.ErrorTypeInvalid, errs[0].Type, errs[0].Error())
			require.Equal(t, tc.refused, errs[0].Field)
			require.Equal(t, "must be the record's cluster", errs[0].Detail)
		})
	}
}

// resultExample is the Result of the test of its shape in api/fleet/v1alpha1.
const resultExample = `
apiVersion: fleet.vexplain.bedag.ch/v1alpha1
kind: Result
metadata:
  name: r1
playbook: container-cves
subject: {group: vexplain.bedag.ch, kind: Image, name: "sha256:aa11"}
finding:
  vulnerabilityID: CVE-2026-1111
  packageID: pkg:deb/debian/openssl@3.0.13
resource: {cluster: cluster-a, group: apps, kind: Deployment, namespace: team-a, name: shop}
outcome: pass
rule: mitigated-by-config
message: the vulnerable feature is turned off in this workload's configuration
properties:
  vulnerabilityID: CVE-2026-1111
  vex.status: not_affected
  urgency: high
time: "2026-11-27T10:00:00Z"
`

// example returns the Result of resultExample, with the name and the labels that the engine gives it.
func example(t *testing.T) *fleetv1alpha1.Result {
	t.Helper()
	r := &fleetv1alpha1.Result{}
	require.NoError(t, yaml.UnmarshalStrict([]byte(resultExample), r))
	r.Name = fleetv1alpha1.ResultName(r.Playbook, r.Subject, r.Finding, r.Resource)
	r.Labels = r.DerivedLabels()
	return r
}

func TestAResultReachesAResourceInACluster(t *testing.T) {
	r := example(t)
	require.Empty(t, validate(t, r))

	r.Resource.Cluster = nil
	r.Labels = r.DerivedLabels()
	errs := validate(t, r)
	require.Len(t, errs, 1, errs)
	require.Equal(t, field.ErrorTypeRequired, errs[0].Type, errs[0].Error())
	require.Equal(t, "resource.cluster", errs[0].Field)
	require.Equal(t, "a result reaches a resource in one cluster", errs[0].Detail)
}

func TestAResultTakesWhatTheEngineWritesAndNoMore(t *testing.T) {
	// full returns a result at the bounds: 512 properties and 8 finding fields, each value of 1024 characters.
	full := func() *fleetv1alpha1.Result {
		r := example(t)
		r.Properties, r.Finding = map[string]string{}, map[string]string{}
		for i := range 512 {
			r.Properties[fmt.Sprintf("p%d", i)] = strings.Repeat("v", 1024)
		}
		for i := range 8 {
			r.Finding[fmt.Sprintf("f%d", i)] = strings.Repeat("v", 1024)
		}
		r.Labels = r.DerivedLabels()
		return r
	}
	require.Empty(t, validate(t, full()))

	// refused wants an error of typ at path; the schema's allOf adds a second one about a too long value.
	refused := func(t *testing.T, r *fleetv1alpha1.Result, typ field.ErrorType, path string) {
		t.Helper()
		errs := validate(t, r)
		for _, err := range errs {
			if err.Type == typ && strings.HasPrefix(err.Field, path) {
				return
			}
		}
		t.Fatalf("want %s at %s, got %v", typ, path, errs)
	}
	t.Run("a 513th property", func(t *testing.T) {
		r := full()
		r.Properties["extra"] = "v"
		refused(t, r, field.ErrorTypeTooMany, "properties")
	})
	t.Run("a ninth finding field", func(t *testing.T) {
		r := full()
		r.Finding["extra"] = "v"
		refused(t, r, field.ErrorTypeTooMany, "finding")
	})
	t.Run("a property value of 1025 characters", func(t *testing.T) {
		r := full()
		r.Properties["p0"] = strings.Repeat("v", 1025)
		refused(t, r, field.ErrorTypeTooLong, "properties")
	})
	t.Run("a finding value of 1025 characters", func(t *testing.T) {
		r := full()
		r.Finding["f0"] = strings.Repeat("v", 1025)
		refused(t, r, field.ErrorTypeTooLong, "finding")
	})
	for _, m := range []string{"properties", "finding"} {
		t.Run("a key of 64 characters in "+m, func(t *testing.T) {
			r := example(t)
			key := strings.Repeat("k", 64)
			if m == "properties" {
				r.Properties = map[string]string{key: "v"}
			} else {
				r.Finding = map[string]string{key: "v"}
			}
			r.Labels = r.DerivedLabels()
			refused(t, r, field.ErrorTypeTooLong, m)
		})
	}
}

// The engine lists a playbook's and subject's results by their labels, and deletes what a run didn't produce; the
// report builder lists a cluster's by its label. A Result whose labels disagree with its fields would hide from the one
// and show to the other, so the server refuses it, and one whose name isn't its playbook's and a digest. It can't check
// the digest, which the engine takes of the finding as the rule gave it, before it fits the finding into the Result.
func TestAResultsLabelsAndNameFollowItsFields(t *testing.T) {
	// change changes a Result as the engine writes it; typ and path are those of the one error that the change makes,
	// typ "" when it makes none.
	type change struct {
		apply func(r *fleetv1alpha1.Result)
		typ   field.ErrorType
		path  string
	}
	digest := strings.Repeat("ab", 20)
	named := func(name string) change {
		return change{func(r *fleetv1alpha1.Result) { r.Name = strings.ReplaceAll(name, "<playbook>", r.Playbook) },
			field.ErrorTypeInvalid, metadataName}
	}
	cases := map[string]change{
		"as the engine writes it":                {apply: func(*fleetv1alpha1.Result) {}},
		"with another label besides":             {apply: func(r *fleetv1alpha1.Result) { r.Labels["example.com/team"] = "team-a" }},
		"named by the digest of another finding": {apply: func(r *fleetv1alpha1.Result) { r.Name = r.Playbook + "-" + digest }},
		"named for another playbook":             named("role-review-" + digest),
		"named by 39 hex digits":                 named("<playbook>-" + digest[1:]),
		"named by 41 hex digits":                 named("<playbook>-a" + digest),
		"named by 40 digits that aren't hex":     named("<playbook>-" + strings.Repeat("g", 40)),
		"named by its playbook alone":            named("<playbook>"),
	}
	for _, key := range []string{
		fleetv1alpha1.LabelPlaybook, fleetv1alpha1.LabelSubject, fleetv1alpha1.LabelResource, fleetv1alpha1.LabelCluster,
		fleetv1alpha1.LabelNamespace, fleetv1alpha1.FindingLabelPrefix + "vulnerabilityID",
	} {
		path := field.NewPath("metadata", "labels").Key(key).String()
		cases["without "+key] = change{func(r *fleetv1alpha1.Result) { delete(r.Labels, key) }, field.ErrorTypeRequired, path}
		cases["with another "+key] = change{func(r *fleetv1alpha1.Result) { r.Labels[key] = "other" }, field.ErrorTypeInvalid, path}
	}
	forbidden := func(key, value string) change {
		return change{func(r *fleetv1alpha1.Result) { r.Labels[key] = value }, field.ErrorTypeForbidden,
			field.NewPath("metadata", "labels").Key(key).String()}
	}
	cases["with a finding label of no field"] = forbidden(fleetv1alpha1.FindingLabelPrefix+"other", "x")
	cases["with none as the finding beside one"] = forbidden(fleetv1alpha1.LabelFinding, fleetv1alpha1.FindingNone)
	cases["with another label of the group"] = forbidden("fleet.vexplain.bedag.ch/other", "x")
	cases["about a cluster-scoped resource, with a namespace label"] = change{func(r *fleetv1alpha1.Result) {
		r.Resource.Namespace = nil
		r.Name, r.Labels[fleetv1alpha1.LabelResource] = fleetv1alpha1.ResultName(r.Playbook, r.Subject, r.Finding,
			r.Resource), r.Resource.LabelValue()
	}, field.ErrorTypeForbidden, field.NewPath("metadata", "labels").Key(fleetv1alpha1.LabelNamespace).String()}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			r := example(t)
			tc.apply(r)
			errs := validate(t, r)
			if tc.typ == "" {
				require.Empty(t, errs)
				return
			}
			require.Len(t, errs, 1, errs)
			require.Equal(t, tc.typ, errs[0].Type, errs[0].Error())
			require.Equal(t, tc.path, errs[0].Field)
		})
	}
}

// A cluster's name is a DNS label, as a Spoke's name and the OperatorConfig's clusterName are, so that it is always a
// label value, such as that of a Result's cluster label: a record's cluster, and that of each object that a record or
// a result names.
func TestAClusterIsADNSLabel(t *testing.T) {
	const notALabel = "cluster/a"
	evidence := record(ptr.To(notALabel))
	result := example(t)
	result.Resource = shop(notALabel)
	result.Labels = result.DerivedLabels()
	for _, tc := range []struct {
		obj  runtime.Object
		path string
	}{{evidence, "cluster"}, {result, "resource.cluster"}} {
		errs := validate(t, tc.obj)
		require.Len(t, errs, 1, errs)
		require.Equal(t, field.ErrorTypeInvalid, errs[0].Type, errs[0].Error())
		require.Equal(t, tc.path, errs[0].Field)
	}
}

// record returns a valid Evidence of cluster, nil for what the hub produces, with data, named and labelled by its fields.
func record(cluster *string) *fleetv1alpha1.HubEvidence {
	e := &fleetv1alpha1.HubEvidence{
		Cluster: cluster,
		Type:    "example.sbom.v1alpha1",
		Source:  "workloads",
		Time:    metav1.NewTime(time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)),
		Subject: fleetv1alpha1.ObjectRef{Group: ptr.To("vexplain.bedag.ch"), Kind: "Image", Name: "sha256:aa11"},
		Data:    runtime.RawExtension{Raw: []byte(`{}`)},
	}
	e.Identify()
	return e
}

func TestEvidenceHoldsDataOrBinaryData(t *testing.T) {
	var zipped bytes.Buffer
	zw := gzip.NewWriter(&zipped)
	_, err := zw.Write([]byte(`{}`))
	require.NoError(t, err)
	require.NoError(t, zw.Close())
	gz := ptr.To(fleetv1alpha1.DataContentEncodingGzip)
	for name, tc := range map[string]struct {
		data     []byte
		binary   []byte
		encoding *fleetv1alpha1.DataContentEncoding
		typ      field.ErrorType // empty when the record passes
		path     string
	}{
		"data":                           {[]byte(`{}`), nil, nil, "", ""},
		"binaryData with gzip":           {nil, zipped.Bytes(), gz, "", ""},
		"both":                           {[]byte(`{}`), zipped.Bytes(), gz, field.ErrorTypeForbidden, "binaryData"},
		"neither":                        {nil, nil, nil, field.ErrorTypeRequired, "data"},
		"binaryData without an encoding": {nil, zipped.Bytes(), nil, field.ErrorTypeRequired, "dataContentEncoding"},
		"data with an encoding":          {[]byte(`{}`), nil, gz, field.ErrorTypeForbidden, "dataContentEncoding"},
	} {
		t.Run(name, func(t *testing.T) {
			e := record(ptr.To(clusterA))
			e.Data.Raw, e.BinaryData, e.DataContentEncoding = tc.data, tc.binary, tc.encoding
			errs := validate(t, e)
			if tc.typ == "" {
				require.Empty(t, errs)
				return
			}
			require.Len(t, errs, 1, errs)
			require.Equal(t, tc.typ, errs[0].Type, errs[0].Error())
			require.Equal(t, tc.path, errs[0].Field)
		})
	}
}

func TestEvidenceIsNamedAndLabelledByItsFields(t *testing.T) {
	for name, tc := range map[string]struct {
		mutate func(*fleetv1alpha1.HubEvidence)
		typ    field.ErrorType // empty when the record passes
		path   string
	}{
		"a wrong name": {func(e *fleetv1alpha1.HubEvidence) { e.Name = "workloads-sbom" },
			field.ErrorTypeInvalid, metadataName},
		"a missing label": {func(e *fleetv1alpha1.HubEvidence) { delete(e.Labels, fleetv1alpha1.LabelSubject) },
			field.ErrorTypeRequired, "metadata.labels[fleet.vexplain.bedag.ch/subject]"},
		"a missing cluster label": {func(e *fleetv1alpha1.HubEvidence) { delete(e.Labels, fleetv1alpha1.LabelCluster) },
			field.ErrorTypeRequired, "metadata.labels[fleet.vexplain.bedag.ch/cluster]"},
		"another label's value": {func(e *fleetv1alpha1.HubEvidence) { e.Labels[fleetv1alpha1.LabelType] = "other" },
			field.ErrorTypeInvalid, "metadata.labels[fleet.vexplain.bedag.ch/type]"},
		"an extra label": {func(e *fleetv1alpha1.HubEvidence) { e.Labels["team"] = "a" }, "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			e := record(ptr.To(clusterA))
			tc.mutate(e)
			errs := validate(t, e)
			if tc.typ == "" {
				require.Empty(t, errs)
				return
			}
			require.Len(t, errs, 1, errs)
			require.Equal(t, tc.typ, errs[0].Type, errs[0].Error())
			require.Equal(t, tc.path, errs[0].Field)
		})
	}
}

func TestASourceIsADNSLabel(t *testing.T) {
	for _, source := range []string{"E2E", "a_b"} {
		e := record(ptr.To(clusterA))
		e.Source = source
		e.Identify()
		errs := validate(t, e) // the name that the source gives is no subdomain either
		require.NotEmpty(t, errs)
		require.Equal(t, "source", errs[0].Field, errs)
	}
}

// What the hub produces, a record without a cluster, may name any cluster in its subject and resources, as a hub
// collector's records about Kubernetes objects do; a record of a cluster still names no other.
func TestWhatTheHubProducesMayNameAnyCluster(t *testing.T) {
	hubs := record(nil)
	hubs.Subject = shop(clusterA)
	hubs.Resources = []fleetv1alpha1.ObjectRef{shop(clusterB)}
	hubs.Identify()
	require.Empty(t, validate(t, hubs))

	delivered := record(ptr.To(clusterB))
	delivered.Subject = shop(clusterA)
	delivered.Identify()
	errs := validate(t, delivered)
	require.Len(t, errs, 1, errs)
	require.Equal(t, "subject.cluster", errs[0].Field)
}

// entry returns a valid ledger entry of kind, the third of attempt 2 of a case of container-cves, named and labelled by
// its fields.
func entry(kind fleetv1alpha1.LedgerEntryKind) *fleetv1alpha1.LedgerEntry {
	e := &fleetv1alpha1.LedgerEntry{
		Assessment: "container-cves-" + strings.Repeat("ab", 20), Attempt: 2, ID: "ev-3", EntryKind: kind,
		Tool: ptr.To("query_evidence"), Arguments: ptr.To(`{"type":"example.sbom.v1alpha1"}`),
		CallResult: fleetv1alpha1.CallSucceeded, DurationMilliseconds: ptr.To[int64](12), Output: []byte(`{}`),
		Time: metav1.NewTime(time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)),
	}
	e.Identify()
	return e
}

// The triage controller watches the submission label, and a reader lists a run by the case's and the attempt's labels,
// so an entry whose name or labels disagreed with its fields would hide from them, or end a run that hasn't ended.
func TestALedgerEntryIsNamedAndLabelledByItsFields(t *testing.T) {
	labels := field.NewPath("metadata", "labels")
	for name, tc := range map[string]struct {
		kind   fleetv1alpha1.LedgerEntryKind
		mutate func(*fleetv1alpha1.LedgerEntry)
		typ    field.ErrorType // empty when the entry passes
		path   string
	}{
		"a tool's result": {fleetv1alpha1.LedgerEntryToolResult, func(*fleetv1alpha1.LedgerEntry) {}, "", ""},
		"a record with its envelope": {fleetv1alpha1.LedgerEntryEvidence, func(e *fleetv1alpha1.LedgerEntry) {
			r := record(ptr.To(clusterA))
			e.Record = &fleetv1alpha1.LedgerRecord{
				Type: r.Type, Source: r.Source, Cluster: r.Cluster, Subject: shop(clusterA),
				Resources: []fleetv1alpha1.ObjectRef{shop(clusterA)}, Time: r.Time, CoveragePercent: ptr.To[int32](100),
				StaleSince: ptr.To(e.Time),
			}
		}, "", ""},
		"a submission":   {fleetv1alpha1.LedgerEntrySubmission, func(*fleetv1alpha1.LedgerEntry) {}, "", ""},
		"an extra label": {fleetv1alpha1.LedgerEntryContext, func(e *fleetv1alpha1.LedgerEntry) { e.Labels["team"] = "a" }, "", ""},
		"a wrong name": {fleetv1alpha1.LedgerEntryToolResult, func(e *fleetv1alpha1.LedgerEntry) { e.Name += "0" },
			field.ErrorTypeInvalid, metadataName},
		"a missing label": {fleetv1alpha1.LedgerEntryToolResult,
			func(e *fleetv1alpha1.LedgerEntry) { delete(e.Labels, fleetv1alpha1.LabelAttempt) },
			field.ErrorTypeRequired, labels.Key(fleetv1alpha1.LabelAttempt).String()},
		"another case's label": {fleetv1alpha1.LedgerEntryToolResult,
			func(e *fleetv1alpha1.LedgerEntry) { e.Labels[fleetv1alpha1.LabelAssessment] = strings.Repeat("cd", 20) },
			field.ErrorTypeInvalid, labels.Key(fleetv1alpha1.LabelAssessment).String()},
		"a submission label on a tool's result": {fleetv1alpha1.LedgerEntryToolResult,
			func(e *fleetv1alpha1.LedgerEntry) { e.Labels[fleetv1alpha1.LabelSubmission] = "true" },
			field.ErrorTypeForbidden, labels.Key(fleetv1alpha1.LabelSubmission).String()},
		"a submission without its label": {fleetv1alpha1.LedgerEntrySubmission,
			func(e *fleetv1alpha1.LedgerEntry) { delete(e.Labels, fleetv1alpha1.LabelSubmission) },
			field.ErrorTypeRequired, labels.Key(fleetv1alpha1.LabelSubmission).String()},
		"a start, the run's first entry": {fleetv1alpha1.LedgerEntryStart, func(e *fleetv1alpha1.LedgerEntry) {
			e.ID = "ev-1"
			e.Identify()
		}, "", ""},
		"a start after the first entry": {fleetv1alpha1.LedgerEntryStart, func(e *fleetv1alpha1.LedgerEntry) {
			e.ID = "ev-2"
			e.Identify()
		}, field.ErrorTypeInvalid, "id"},
		"a start label on a tool's result": {fleetv1alpha1.LedgerEntryToolResult,
			func(e *fleetv1alpha1.LedgerEntry) { e.Labels[fleetv1alpha1.LabelStart] = "true" },
			field.ErrorTypeForbidden, labels.Key(fleetv1alpha1.LabelStart).String()},
	} {
		t.Run(name, func(t *testing.T) {
			e := entry(tc.kind)
			tc.mutate(e)
			errs := validate(t, e)
			if tc.typ == "" {
				require.Empty(t, errs)
				return
			}
			require.Len(t, errs, 1, errs)
			require.Equal(t, tc.typ, errs[0].Type, errs[0].Error())
			require.Equal(t, tc.path, errs[0].Field)
		})
	}
}

// The server refuses the zero value of each required field, which omitempty and omitzero drop, so the fields need no
// pointers.
func TestALedgerEntryRefusesEachZeroRequiredValue(t *testing.T) {
	for path, zero := range map[string]func(*fleetv1alpha1.LedgerEntry){
		"assessment":    func(e *fleetv1alpha1.LedgerEntry) { e.Assessment = "" },
		"attempt":       func(e *fleetv1alpha1.LedgerEntry) { e.Attempt = 0 },
		"id":            func(e *fleetv1alpha1.LedgerEntry) { e.ID = "" },
		"entryKind":     func(e *fleetv1alpha1.LedgerEntry) { e.EntryKind = "" },
		"callResult":    func(e *fleetv1alpha1.LedgerEntry) { e.CallResult = "" },
		"time":          func(e *fleetv1alpha1.LedgerEntry) { e.Time = metav1.Time{} },
		"record.type":   func(e *fleetv1alpha1.LedgerEntry) { e.Record.Type = "" },
		"record.source": func(e *fleetv1alpha1.LedgerEntry) { e.Record.Source = "" },
		"record.time":   func(e *fleetv1alpha1.LedgerEntry) { e.Record.Time = metav1.Time{} },
	} {
		t.Run(path, func(t *testing.T) {
			e := entry(fleetv1alpha1.LedgerEntryEvidence)
			r := record(nil)
			e.Record = &fleetv1alpha1.LedgerRecord{Type: r.Type, Source: r.Source, Subject: r.Subject, Time: r.Time}
			require.Empty(t, validate(t, e))
			zero(e)
			errs := validate(t, e)
			require.True(t, slices.ContainsFunc(errs, func(err *field.Error) bool {
				return err.Type == field.ErrorTypeRequired && err.Field == path
			}), "%v", errs)
		})
	}
}

// The ledger holds a call's whole output, up to 4 MiB of stored bytes.
func TestAnOutputPastFourMebibytesIsRefused(t *testing.T) {
	e := entry(fleetv1alpha1.LedgerEntryToolResult)
	e.Output = make([]byte, 4<<20)
	require.Empty(t, validate(t, e))

	e.Output = append(e.Output, 0)
	errs := validate(t, e)
	require.Len(t, errs, 1, errs)
	require.Equal(t, field.ErrorTypeTooLong, errs[0].Type, errs[0].Error())
	require.Equal(t, "output", errs[0].Field)
}

// An encoding says how the output is stored, so an entry without output can't carry one.
func TestAnOutputContentEncodingNeedsAnOutput(t *testing.T) {
	e := entry(fleetv1alpha1.LedgerEntryToolResult)
	e.OutputContentEncoding = ptr.To(fleetv1alpha1.DataContentEncodingGzip)
	require.Empty(t, validate(t, e))

	e.Output = nil
	errs := validate(t, e)
	require.Len(t, errs, 1, errs)
	require.Equal(t, field.ErrorTypeForbidden, errs[0].Type, errs[0].Error())
	require.Equal(t, "outputContentEncoding", errs[0].Field)
}

func TestTheLedgersTableShowsItsColumns(t *testing.T) {
	var columns []registry.Column
	for _, k := range fleet.Kinds() {
		if k.Resource.Resource == "ledgerentries" {
			columns = k.Columns
		}
	}
	e := entry(fleetv1alpha1.LedgerEntryToolResult)
	names, cells := make([]any, 0, len(columns)), make([]any, 0, len(columns))
	for _, c := range columns {
		names = append(names, c.Definition.Name)
		cells = append(cells, c.Cell(e, e.Time.Add(5*time.Minute)))
	}
	require.Equal(t, []any{"ID", "Kind", "Tool", "Result", "Age"}, names)
	require.Equal(t, []any{"ev-3", "ToolResult", "query_evidence", "Succeeded", "5m"}, cells)
	e.Tool = nil
	require.Nil(t, columns[2].Cell(e, e.Time.Time), "no tool")
}

func TestTheResultsTableShowsItsColumns(t *testing.T) {
	var columns []registry.Column
	for _, k := range fleet.Kinds() {
		if k.Resource.Resource == "results" {
			columns = k.Columns
		}
	}
	r := example(t)
	cells := func() []any {
		cells := make([]any, 0, len(columns))
		for _, c := range columns {
			cells = append(cells, c.Cell(r, r.Time.Add(5*time.Minute)))
		}
		return cells
	}
	names := make([]any, 0, len(columns))
	for _, c := range columns {
		names = append(names, c.Definition.Name)
	}
	require.Equal(t, []any{"Cluster", "Resource", "Outcome", "Urgency", "Rule", "Message", "Age", "Finding"}, names)
	require.Equal(t, int32(1), columns[7].Definition.Priority)
	require.Equal(t, []any{"cluster-a", "Deployment/team-a/shop", "pass", "high", "mitigated-by-config",
		"the vulnerable feature is turned off in this workload's configuration", "5m",
		"packageID=pkg:deb/debian/openssl@3.0.13,vulnerabilityID=CVE-2026-1111"}, cells())
	r.Rule, r.Message, r.Properties, r.Finding = nil, nil, nil, nil
	require.Equal(t, []any{"cluster-a", "Deployment/team-a/shop", "pass", nil, nil, nil, "5m", nil}, cells())
}

// A stream is available while its renewal and the grace are still ahead of now, so a heartbeat renewed 19 minutes ago
// with a grace of 5 isn't.
func TestHeartbeatColumns(t *testing.T) {
	var columns []registry.Column
	for _, k := range fleet.Kinds() {
		if k.Resource.Resource == "collectorheartbeats" {
			columns = k.Columns
		}
	}
	now := time.Date(2026, 12, 10, 9, 30, 0, 0, time.UTC)
	stream := func(role configv1alpha1.CollectorRole, state configv1alpha1.CollectorStreamState, ago time.Duration) configv1alpha1.CollectorStream {
		return configv1alpha1.CollectorStream{Role: role, State: state, RenewTime: metav1.NewTime(now.Add(-ago))}
	}
	row := func(h *fleetv1alpha1.CollectorHeartbeat) []any {
		cells := make([]any, 0, len(columns))
		for _, c := range columns {
			cells = append(cells, c.Cell(h, now))
		}
		return cells
	}
	h := &fleetv1alpha1.CollectorHeartbeat{Cluster: clusterB, Collector: workloadsName, Version: ptr.To(version), GraceSeconds: 300,
		Streams: []configv1alpha1.CollectorStream{stream("Spoke", "Live", 19*time.Minute)}}
	names := make([]any, 0, len(columns))
	for _, c := range columns {
		names = append(names, c.Definition.Name)
	}
	require.Equal(t, []any{"Cluster", "Collector", "Version", "Stream", "Available", "Renewed"}, names)
	require.Equal(t, []any{clusterB, workloadsName, version, "Live", "False", "19m"}, row(h))

	h.Streams = []configv1alpha1.CollectorStream{stream("Spoke", "Live", 30*time.Second)}
	require.Equal(t, []any{clusterB, workloadsName, version, "Live", "True", "30s"}, row(h))

	// Two entries: the states in order, unavailable if any is, and the oldest renewal.
	h.Streams = append(h.Streams, stream("Hub", "Down", 10*time.Minute))
	require.Equal(t, []any{clusterB, workloadsName, version, "Live,Down", "False", "10m"}, row(h))

	h.Streams, h.Version = nil, nil
	require.Equal(t, []any{clusterB, workloadsName, nil, nil, "Unknown", nil}, row(h))
}

func TestHeartbeatKindIsRewrittenFreely(t *testing.T) {
	for _, k := range fleet.Kinds() {
		if k.Resource.Resource == "collectorheartbeats" {
			require.Equal(t, "collectorheartbeat", k.Singular)
			require.Empty(t, k.ShortNames)
			require.True(t, k.KeepsNoManagedFields)
			require.False(t, k.CreateOnly)
			return
		}
	}
	t.Fatal("no collectorheartbeats kind")
}

// A reader lists what needs action by the label alone, so a result that needs it carries the label, and no other does.
func TestAResultCarriesNeedsActionOnlyWhenItDoes(t *testing.T) {
	immediate, outOfCycle := string(configv1alpha1.RuleUrgencyImmediate), string(configv1alpha1.RuleUrgencyOutOfCycle)
	scheduled := string(configv1alpha1.RuleUrgencyScheduled)
	path := field.NewPath("metadata", "labels").Key(fleetv1alpha1.LabelNeedsAction).String()
	for _, tc := range []struct {
		name, urgency string
		outcome       fleetv1alpha1.Outcome
		label         string // "": none
		typ           field.ErrorType
	}{
		{"as the engine writes it", immediate, fleetv1alpha1.OutcomeWarn, immediate, ""},
		{"an error", outOfCycle, fleetv1alpha1.OutcomeError, outOfCycle, ""},
		{"without the label", immediate, fleetv1alpha1.OutcomeFail, "", field.ErrorTypeRequired},
		{"with the other step", immediate, fleetv1alpha1.OutcomeFail, outOfCycle, field.ErrorTypeInvalid},
		{"on a pass", immediate, fleetv1alpha1.OutcomePass, immediate, field.ErrorTypeForbidden},
		{"on a step that can wait", scheduled, fleetv1alpha1.OutcomeFail, scheduled, field.ErrorTypeForbidden},
		{"a pass without it", immediate, fleetv1alpha1.OutcomePass, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := example(t)
			r.Outcome, r.Properties[fleetv1alpha1.PropertyUrgency] = tc.outcome, tc.urgency
			r.Labels = r.DerivedLabels()
			delete(r.Labels, fleetv1alpha1.LabelNeedsAction)
			if tc.label != "" {
				r.Labels[fleetv1alpha1.LabelNeedsAction] = tc.label
			}
			errs := validate(t, r)
			if tc.typ == "" {
				require.Empty(t, errs)
				return
			}
			require.Len(t, errs, 1, errs)
			require.Equal(t, tc.typ, errs[0].Type, errs[0].Error())
			require.Equal(t, path, errs[0].Field)
		})
	}
}
