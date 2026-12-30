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

package collector_test

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/bedag/vexplain/sdk/collector"
)

func TestCheckCapabilitiesRefuses(t *testing.T) {
	pod := schema.GroupKind{Kind: kindPod}
	// Each case changes one thing of a valid declaration, and the error names it.
	tests := map[string]struct {
		change func(caps *collector.Capabilities)
		words  string
	}{
		"a role that is none": {func(c *collector.Capabilities) {
			c.Roles = append(c.Roles, 0)
		}, "neither RoleSpoke nor RoleHub"},
		"a role that isn't a role": {func(c *collector.Capabilities) { c.Roles = append(c.Roles, 7) }, "role 7"},
		"operations without the hub": {func(c *collector.Capabilities) {
			c.Roles = []collector.Role{collector.RoleSpoke}
		}, "RoleHub"},
		"a kind twice": {func(c *collector.Capabilities) {
			c.Kinds = append(c.Kinds, c.Kinds[0])
		}, "declared twice"},
		"a kind without a key":   {func(c *collector.Capabilities) { c.Kinds[0].Key = "" }, "no key"},
		"a kind without a scope": {func(c *collector.Capabilities) { c.Kinds[0].Scope = 0 }, "no scope"},
		"a type twice": {func(c *collector.Capabilities) {
			c.Produces = append(c.Produces, c.Produces[0])
		}, "declared twice"},
		"a type off the pattern": {func(c *collector.Capabilities) {
			c.Produces[0].Type = "Hello"
			c.Operations[0].Produces = []string{"Hello"}
		}, "TypePattern"},
		"a type without subjects": {func(c *collector.Capabilities) { c.Produces[0].Subjects = nil }, "no subjects"},
		"a schema that doesn't compile": {func(c *collector.Capabilities) {
			c.Produces[0].Schema = []byte(`{"type": "nope"}`)
		}, "doesn't compile"},
		"a maxAge of 10 seconds": {func(c *collector.Capabilities) { c.Produces[0].MaxAge = 10 * time.Second }, reasonMaxAge},
		"a maxAge of 31 days": {func(c *collector.Capabilities) {
			c.Produces[0].MaxAge = 31 * 24 * time.Hour
		}, reasonMaxAge},
		"a maxAge of a fraction": {func(c *collector.Capabilities) {
			c.Produces[0].MaxAge = 90*time.Second + time.Millisecond
		}, reasonMaxAge},
		"a negative maxAge":           {func(c *collector.Capabilities) { c.Produces[0].MaxAge = -time.Hour }, reasonMaxAge},
		"an operation without a name": {func(c *collector.Capabilities) { c.Operations[0].Name = "" }, "without a name"},
		"two operations of one name": {func(c *collector.Capabilities) {
			c.Operations = append(c.Operations, c.Operations[0])
		}, "two operations named"},
		"an operation that produces a type that the collector doesn't": {func(c *collector.Capabilities) {
			c.Operations[0].Produces = append(c.Operations[0].Produces, typeUndeclared)
		}, "doesn't produce"},
		"an operation of a kind that the type doesn't have as a subject": {func(c *collector.Capabilities) {
			c.Operations[0].Subject = pod
		}, "subject kind"},
		"an on-request operation that produces a type without a maxAge": {func(c *collector.Capabilities) {
			c.Produces[0].MaxAge = 0
		}, "would never go"},
		"an operation with a timeout above an hour": {func(c *collector.Capabilities) {
			c.Operations[0].Timeout = time.Hour + time.Second
		}, "timeout"},
		"a timeout of more than two thirds of a maxAge": {func(c *collector.Capabilities) {
			c.Operations[0].Timeout, c.Produces[0].MaxAge = 10*time.Minute+time.Second, 15*time.Minute
		}, "two thirds"},
		"no timeout with a maxAge of 10 minutes": {func(c *collector.Capabilities) {
			c.Operations[0].Timeout, c.Produces[0].MaxAge = 0, 10*time.Minute
		}, "two thirds"},
		"an operation without a When": {func(c *collector.Capabilities) { c.Operations[0].When = 0 }, "When"},
		"a schedule without a name":   {func(c *collector.Capabilities) { c.Schedules[0].Name = "" }, "without a name"},
		"a schedule without a cron expression": {func(c *collector.Capabilities) {
			c.Schedules[0].Cron = ""
		}, "no cron expression"},
		"two schedules of one name": {func(c *collector.Capabilities) {
			c.Schedules = append(c.Schedules, c.Schedules[0])
		}, "two schedules named"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			caps := capabilities()
			tc.change(&caps)
			require.ErrorContains(t, collector.CheckCapabilities(caps), tc.words)
		})
	}
}

func TestCheckCapabilitiesTakesATimeoutOfTwoThirds(t *testing.T) {
	for _, timeout := range []time.Duration{10 * time.Minute, 0} {
		caps := capabilities()
		caps.Operations[0].Timeout, caps.Produces[0].MaxAge = timeout, 15*time.Minute
		require.NoError(t, collector.CheckCapabilities(caps), timeout)
	}
}

// secretNamespace is a namespace that no refusal may repeat.
const (
	secretNamespace = "team-q"
	secretName      = "tiger"
)

// The strings of the record that a refusal must never repeat.
var secrets = []string{secretName, secretNamespace, "9317", typeOther, "Elephant"}

// recordOfTypeHello is a valid record of the checker's declaration, whose values hold secrets.
func recordOfTypeHello() collector.Record {
	return collector.Record{
		Type:      typeHello,
		Subject:   collector.Ref{Group: groupApps, Kind: kindDeployment, Namespace: secretNamespace, Name: secretName},
		Resources: []collector.Ref{{Kind: kindPod, Namespace: secretNamespace, Name: "tiger-0"}},
		Time:      time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC),
		Data:      []byte(`{"greeting": "Elephant"}`),
	}
}

func newChecker(t *testing.T) *collector.Checker {
	t.Helper()
	checker, err := collector.NewChecker([]collector.EvidenceType{{
		Type:      typeHello,
		Subjects:  []schema.GroupKind{deployment},
		Resources: []schema.GroupKind{{Kind: kindPod}},
		Schema:    []byte(helloSchema),
	}, {
		Type: typeInput, Subjects: []schema.GroupKind{deployment},
	}})
	require.NoError(t, err)
	return checker
}

func TestCheckAcceptsAValidRecord(t *testing.T) {
	checker := newChecker(t)
	require.NoError(t, checker.Check(recordOfTypeHello()))
	untyped := recordOfTypeHello()
	untyped.Type, untyped.Resources, untyped.Data = typeInput, nil, []byte(`{"anything": [1]}`)
	require.NoError(t, checker.Check(untyped), "a type without a schema reads untyped")
}

func TestCheckRefuses(t *testing.T) {
	coverage := func(n int32) *int32 { return &n }
	tests := map[string]struct {
		change func(r *collector.Record)
		reason string
	}{
		"a type that isn't produced": {func(r *collector.Record) { r.Type = typeOther },
			collector.ReasonUndeclaredType},
		"a subject without a kind": {func(r *collector.Record) { r.Subject.Kind = "" }, collector.ReasonMalformed},
		"a subject without a name": {func(r *collector.Record) { r.Subject.Name = "" }, collector.ReasonMalformed},
		"a zero time":              {func(r *collector.Record) { r.Time = time.Time{} }, collector.ReasonMalformed},
		"a coverage below 0": {func(r *collector.Record) { r.CoveragePercent = coverage(-1) },
			collector.ReasonMalformed},
		"a coverage above 100": {func(r *collector.Record) { r.CoveragePercent = coverage(101) },
			collector.ReasonMalformed},
		"too many resources": {func(r *collector.Record) {
			r.Resources = make([]collector.Ref, 4097)
			for i := range r.Resources {
				r.Resources[i] = collector.Ref{Kind: kindPod, Name: secretName}
			}
		}, collector.ReasonMalformed},
		"data that isn't JSON": {func(r *collector.Record) { r.Data = []byte(`{"greeting": `) },
			collector.ReasonMalformed},
		"data that isn't an object": {func(r *collector.Record) { r.Data = []byte(`["Elephant"]`) },
			collector.ReasonMalformed},
		"a subject of another kind": {func(r *collector.Record) { r.Subject.Kind = kindStatefulSet },
			collector.ReasonUndeclaredSubjectKind},
		"a resource of another kind": {func(r *collector.Record) { r.Resources[0].Kind = kindSecret },
			collector.ReasonUndeclaredResourceKind},
		"data that breaks the schema": {func(r *collector.Record) { r.Data = []byte(`{"greeting": 9317}`) },
			collector.ReasonSchemaViolation},
		"data without a required member": {func(r *collector.Record) { r.Data = []byte(`{"Elephant": 1}`) },
			collector.ReasonSchemaViolation},
		// The first refusal wins, in the order of the declaration of the reasons.
		"a bad type before a bad subject": {func(r *collector.Record) {
			r.Type, r.Subject.Name = typeOther, ""
		}, collector.ReasonUndeclaredType},
		"a malformed record before a bad subject kind": {func(r *collector.Record) {
			r.Subject.Kind, r.Time = kindStatefulSet, time.Time{}
		}, collector.ReasonMalformed},
		"a bad subject kind before a bad resource kind": {func(r *collector.Record) {
			r.Subject.Kind, r.Resources[0].Kind = kindStatefulSet, kindSecret
		}, collector.ReasonUndeclaredSubjectKind},
		"a bad resource kind before a bad schema": {func(r *collector.Record) {
			r.Resources[0].Kind, r.Data = kindSecret, []byte(`{"greeting": 9317}`)
		}, collector.ReasonUndeclaredResourceKind},
	}
	checker := newChecker(t)
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			record := recordOfTypeHello()
			tc.change(&record)

			err := checker.Check(record)
			var refusal *collector.Refusal
			require.ErrorAs(t, err, &refusal)
			require.Equal(t, tc.reason, refusal.Reason)
			require.NotEmpty(t, refusal.Message)
			for _, secret := range secrets {
				require.NotContains(t, err.Error(), secret, "a refusal never repeats a value of the record")
			}
		})
	}
}

// A record may be dated a little ahead, since no two clocks agree: 5 minutes, and not a second more. Without a maximum
// age of its type, vexplain doesn't judge it by its date, and it is taken whatever its date.
func TestARecordFromTheFutureIsRefused(t *testing.T) {
	now := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	checker, err := collector.NewChecker([]collector.EvidenceType{
		{Type: typeHello, Subjects: []schema.GroupKind{deployment}, MaxAge: time.Hour},
		{Type: typeInput, Subjects: []schema.GroupKind{deployment}},
	})
	require.NoError(t, err)
	record := recordOfTypeHello()
	record.Time = now.Add(5 * time.Minute)
	require.NoError(t, checker.CheckTime(record, now))

	record.Time = record.Time.Add(time.Second)
	var refusal *collector.Refusal
	require.ErrorAs(t, checker.CheckTime(record, now), &refusal)
	require.Equal(t, collector.ReasonMalformed, refusal.Reason)
	require.Contains(t, refusal.Message, "future")

	record.Type, record.Time = typeInput, now.Add(time.Hour)
	require.NoError(t, checker.CheckTime(record, now), "a type without a maximum age")
}

func TestCheckNamesTheFirstThreeViolationsByPointer(t *testing.T) {
	checker, err := collector.NewChecker([]collector.EvidenceType{{
		Type: typeHello, Subjects: []schema.GroupKind{deployment},
		Schema: []byte(`{"type": "object", "properties": {
			"a": {"type": "string"}, "b": {"type": "string"}, "c": {"type": "string"},
			"d": {"type": "string"}, "e": {"type": "string"}}}`),
	}})
	require.NoError(t, err)
	record := recordOfTypeHello()
	record.Resources = nil
	record.Data = []byte(`{"e": 5, "d": 4, "c": 3, "b": 2, "a": 1}`)

	err = checker.Check(record)
	require.Error(t, err)
	for _, pointer := range []string{"/a", "/b", "/c"} {
		require.Contains(t, err.Error(), pointer)
	}
	for _, other := range []string{"/d", "/e"} {
		require.NotContains(t, err.Error(), other)
	}
	require.False(t, strings.ContainsAny(err.Error(), "12345"), "no value of the record: %v", err)
}

func TestNewCheckerRefusesASchemaThatDoesNotCompile(t *testing.T) {
	_, err := collector.NewChecker([]collector.EvidenceType{{Type: typeHello, Schema: []byte(`{"type": "nope"}`)}})
	require.Error(t, err)
}
