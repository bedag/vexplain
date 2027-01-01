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

package config

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/santhosh-tekuri/jsonschema/v6"
	authorizationv1 "k8s.io/api/authorization/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/utils/ptr"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	"github.com/bedag/vexplain/internal/ctrlutil"
	"github.com/bedag/vexplain/internal/text"
	collectorv1beta1 "github.com/bedag/vexplain/sdk/api/collector/v1beta1"
	"github.com/bedag/vexplain/sdk/collector"
	sdkevidence "github.com/bedag/vexplain/sdk/evidence"
)

// The bounds of what status.capabilities records, as the Collector's schema sets them.
const (
	maxTypes               = 32
	maxSchemaBytes         = 65536
	maxSchemasBytes        = 524288
	maxTypeLength          = 253
	maxOperations          = 16
	maxOperationNameLength = 63
	maxKinds               = 16
	maxSubjects            = 8
	maxResources           = 32
	maxConsumed            = 32
	maxKeyLength           = 256
	maxSchedules           = 8
	maxScheduleCronLength  = 128
	maxFeeds               = 8
	maxVersionLength       = 128
	// maxQuotedLength is how much of a name that a collector chose a message repeats.
	maxQuotedLength = 64
)

// The shapes that a status holds of a kind's group and name, as the API's schema has them.
var (
	groupPattern = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)
	kindPattern  = regexp.MustCompile(`^[A-Z][A-Za-z0-9]*$`)
)

// The roles, scopes, answers to a change and moments of the collector API, by those of a Collector's status.
var (
	collectorRoles = map[collector.Role]configv1alpha1.CollectorRole{
		collector.RoleSpoke: configv1alpha1.CollectorRoleSpoke,
		collector.RoleHub:   configv1alpha1.CollectorRoleHub,
	}
	kindScopes = map[collector.KindScope]configv1alpha1.KindScope{
		collector.KindScopeFleet:   configv1alpha1.KindScopeFleet,
		collector.KindScopeCluster: configv1alpha1.KindScopeCluster,
	}
	// An unset OnChange reads as Ask.
	onChanges = map[collector.OnChange]configv1alpha1.OnChange{
		0:                        configv1alpha1.OnChangeAsk,
		collector.OnChangeAsk:    configv1alpha1.OnChangeAsk,
		collector.OnChangeIgnore: configv1alpha1.OnChangeIgnore,
	}
	operationWhens = map[collector.When]configv1alpha1.OperationWhen{
		collector.WhenEverySubject: configv1alpha1.OperationWhenEverySubject,
		collector.WhenOnRequest:    configv1alpha1.OperationWhenOnRequest,
	}
)

// checkInfo returns the version of a collector's answer to GetInfo. It refuses, for UnsupportedAPIVersion, an answer
// that doesn't list the version of the collector API that this operator speaks, and, for PackageInvalid, one without a
// name or a version, or with a version that the status can't hold.
func checkInfo(info *collectorv1beta1.GetInfoResponse) (string, *refusal) {
	if !slices.Contains(info.GetApiVersions(), collector.APIVersion) {
		return "", refuse(configv1alpha1.ReasonUnsupportedAPIVersion,
			"The collector speaks %s of the collector API, and this operator speaks %s.", spoken(info.GetApiVersions()),
			collector.APIVersion)
	}
	version := info.GetVersion()
	switch {
	case info.GetName() == "":
		return "", refuse(configv1alpha1.ReasonPackageInvalid, "The collector's answer to GetInfo gives no name.")
	case version == "":
		return "", refuse(configv1alpha1.ReasonPackageInvalid, "The collector's answer to GetInfo gives no version.")
	case utf8.RuneCountInString(version) > maxVersionLength || text.Printable(version) != version:
		return "", refuse(configv1alpha1.ReasonPackageInvalid,
			"The collector's answer to GetInfo gives the version %s, and a version is at most %d printable characters.",
			quote(version), maxVersionLength)
	}
	return version, nil
}

// feedsOf returns the feeds of a collector's answer to GetInfo, sorted by name, with the time of each built to whole
// seconds, as the API keeps them, so that an answer that doesn't change doesn't change the status. It refuses, for
// PackageInvalid, an answer with more feeds than the status holds, and a feed whose name or version the status can't
// hold.
func feedsOf(info *collectorv1beta1.GetInfoResponse) ([]collector.Feed, *refusal) {
	feeds := info.GetFeeds()
	if len(feeds) > maxFeeds {
		return nil, refuse(configv1alpha1.ReasonPackageInvalid,
			"The collector's answer to GetInfo lists %d feeds, more than the %d that the status holds.", len(feeds), maxFeeds)
	}
	var recorded []collector.Feed
	for _, feed := range feeds {
		name, version := feed.GetName(), feed.GetVersion()
		var problem string
		switch {
		case name == "":
			problem = "a feed without a name"
		case utf8.RuneCountInString(name) > maxOperationNameLength || text.Printable(name) != name:
			problem = fmt.Sprintf("the feed %s has a name that isn't at most %d printable characters", quote(name),
				maxOperationNameLength)
		case slices.ContainsFunc(recorded, func(f collector.Feed) bool { return f.Name == name }):
			problem = fmt.Sprintf("the feed %s twice", quote(name))
		case version == "":
			problem = fmt.Sprintf("the feed %s has no version", quote(name))
		case utf8.RuneCountInString(version) > maxVersionLength || text.Printable(version) != version:
			problem = fmt.Sprintf("the feed %s has a version that isn't at most %d printable characters", quote(name),
				maxVersionLength)
		}
		if problem != "" {
			return nil, refuse(configv1alpha1.ReasonPackageInvalid, "The collector's answer to GetInfo is malformed: %s.",
				problem)
		}
		item := collector.Feed{Name: name, Version: version}
		if feed.GetBuiltTime() != nil {
			item.BuiltTime = feed.GetBuiltTime().AsTime().Truncate(time.Second)
		}
		recorded = append(recorded, item)
	}
	slices.SortFunc(recorded, func(a, b collector.Feed) int { return strings.Compare(a.Name, b.Name) })
	return recorded, nil
}

// feedStatuses returns the status of feeds.
func feedStatuses(feeds []collector.Feed) []configv1alpha1.CollectorFeed {
	recorded := make([]configv1alpha1.CollectorFeed, 0, len(feeds))
	for _, feed := range feeds {
		item := configv1alpha1.CollectorFeed{Name: feed.Name, Version: feed.Version}
		if !feed.BuiltTime.IsZero() {
			built := metav1.NewTime(feed.BuiltTime)
			item.BuiltTime = &built
		}
		recorded = append(recorded, item)
	}
	return recorded
}

// spoken lists the versions of the API that a collector speaks, for a message.
func spoken(versions []string) string {
	if len(versions) == 0 {
		return "no version"
	}
	const maxShown = 8
	shown := make([]string, 0, maxShown)
	for _, v := range versions[:min(len(versions), maxShown)] {
		shown = append(shown, quote(v))
	}
	listed := "the versions " + strings.Join(shown, ", ")
	if more := len(versions) - maxShown; more > 0 {
		listed += fmt.Sprintf(", and %d more", more)
	}
	return listed
}

// quote returns a name that a collector chose, quoted as Go quotes a string, which escapes what isn't printable, and
// cut to maxQuotedLength characters first.
func quote(name string) string {
	return strconv.Quote(text.CutChars(name, maxQuotedLength))
}

// declarations is what the deployer needs of a collector's capabilities that status.capabilities doesn't record: the
// compiled schema of its settings, nil without one, and the checks of the permissions that it declares.
type declarations struct {
	settings    *jsonschema.Schema
	permissions []authorizationv1.ResourceAttributes
}

// capabilitiesOf checks a collector's answer to GetCapabilities, and returns what it declares, and what
// status.capabilities records of it, each list sorted, so that the status doesn't change with the order of an answer.
// It returns an error instead, which says what is malformed, for an answer that the SDK's check refuses, one that the
// Collector's schema would refuse, and one that vexplain can't use: a role, scope, moment or answer to a change that
// this version doesn't know, a name that isn't printable, more than the status holds, a settings schema that doesn't
// compile, or more permissions than the deployer checks. Nothing of such an answer is recorded.
func capabilitiesOf(answer *collectorv1beta1.GetCapabilitiesResponse, namespace string) (
	collector.Capabilities, *configv1alpha1.CollectorCapabilities, *declarations, error) {
	declared, err := collector.CapabilitiesOf(answer)
	if err != nil {
		return collector.Capabilities{}, nil, nil, err
	}
	capabilities := &configv1alpha1.CollectorCapabilities{Watch: configv1alpha1.CollectorWatchNotSupported}
	if declared.Watches {
		capabilities.Watch = configv1alpha1.CollectorWatchSupported
	}
	if capabilities.Roles, err = rolesOf(declared.Roles); err != nil {
		return collector.Capabilities{}, nil, nil, err
	}
	if capabilities.Kinds, err = kindsOf(declared.Kinds); err != nil {
		return collector.Capabilities{}, nil, nil, err
	}
	if capabilities.Produces, err = producedTypesOf(declared.Produces); err != nil {
		return collector.Capabilities{}, nil, nil, err
	}
	if capabilities.Operations, err = operationsOf(declared.Operations); err != nil {
		return collector.Capabilities{}, nil, nil, err
	}
	if capabilities.Schedules, err = schedulesOf(declared.Schedules); err != nil {
		return collector.Capabilities{}, nil, nil, err
	}
	settings, err := compileSchema(answer.GetSettingsSchema())
	if err != nil {
		return collector.Capabilities{}, nil, nil, fmt.Errorf("the settings schema %w", err)
	}
	permissions, err := permissionChecks(answer.GetPermissions(), namespace)
	if err != nil {
		return collector.Capabilities{}, nil, nil, err
	}
	return declared, capabilities, &declarations{settings: settings, permissions: permissions}, nil
}

// rolesOf returns the roles of an answer, sorted.
func rolesOf(roles []collector.Role) ([]configv1alpha1.CollectorRole, error) {
	var recorded []configv1alpha1.CollectorRole
	for _, role := range roles {
		known := collectorRoles[role]
		if slices.Contains(recorded, known) {
			return nil, fmt.Errorf("GetCapabilities lists the role %s twice", known)
		}
		recorded = append(recorded, known)
	}
	slices.Sort(recorded)
	return recorded, nil
}

// kindsOf returns the introduced kinds of an answer, sorted by group and kind.
func kindsOf(kinds []collector.Kind) ([]configv1alpha1.IntroducedKind, error) {
	if len(kinds) > maxKinds {
		return nil, fmt.Errorf("the introduced kinds are %d, more than the %d that the status holds", len(kinds), maxKinds)
	}
	recorded := make([]configv1alpha1.IntroducedKind, 0, len(kinds))
	for _, kind := range kinds {
		if err := checkGroupKind("the introduced kind", kind.GroupKind); err != nil {
			return nil, err
		}
		if utf8.RuneCountInString(kind.Key) > maxKeyLength || text.Printable(kind.Key) != kind.Key {
			return nil, fmt.Errorf("the key of the kind %s isn't at most %d printable characters", quote(kind.Kind), maxKeyLength)
		}
		recorded = append(recorded, configv1alpha1.IntroducedKind{
			Group: kind.Group, Kind: kind.Kind, Key: kind.Key, Scope: kindScopes[kind.Scope],
		})
	}
	slices.SortFunc(recorded, func(a, b configv1alpha1.IntroducedKind) int {
		return cmp.Or(strings.Compare(a.Group, b.Group), strings.Compare(a.Kind, b.Kind))
	})
	return recorded, nil
}

// checkGroupKind says whether a status can hold gk: a group and a kind of the shapes that its schema takes.
func checkGroupKind(what string, gk schema.GroupKind) error {
	switch {
	case gk.Group != "" && (len(gk.Group) > maxGroupLength || !groupPattern.MatchString(gk.Group)):
		return fmt.Errorf("%s %s has a group that isn't an API group of at most %d characters", what, quote(gk.Kind), maxGroupLength)
	case len(gk.Kind) > maxOperationNameLength || !kindPattern.MatchString(gk.Kind):
		return fmt.Errorf("%s %s isn't a kind in CamelCase of at most %d characters", what, quote(gk.Kind), maxOperationNameLength)
	}
	return nil
}

// groupKindsOf returns the kinds, sorted, in the status's form, at most limit of them.
func groupKindsOf(what string, kinds []schema.GroupKind, limit int) ([]configv1alpha1.GroupKind, error) {
	if len(kinds) > limit {
		return nil, fmt.Errorf("%s are %d, more than the %d that the status holds", what, len(kinds), limit)
	}
	sorted := slices.Clone(kinds)
	slices.SortFunc(sorted, func(a, b schema.GroupKind) int {
		return cmp.Or(strings.Compare(a.Group, b.Group), strings.Compare(a.Kind, b.Kind))
	})
	var recorded []configv1alpha1.GroupKind
	for i, gk := range sorted {
		if err := checkGroupKind(what, gk); err != nil {
			return nil, err
		}
		if i > 0 && sorted[i-1] == gk {
			return nil, fmt.Errorf("%s list %s twice", what, quote(gk.Kind))
		}
		recorded = append(recorded, groupKindOf(gk))
	}
	return recorded, nil
}

// groupKindOf returns gk in the status's form: the core group is no group.
func groupKindOf(gk schema.GroupKind) configv1alpha1.GroupKind {
	out := configv1alpha1.GroupKind{Kind: gk.Kind}
	if gk.Group != "" {
		out.Group = &gk.Group
	}
	return out
}

// producedTypesOf returns the produced types of an answer, sorted by type.
func producedTypesOf(produced []collector.EvidenceType) ([]configv1alpha1.ProducedType, error) {
	if len(produced) > maxTypes {
		return nil, fmt.Errorf("the produced types are %d, more than the %d that the status holds", len(produced), maxTypes)
	}
	recorded := make([]configv1alpha1.ProducedType, 0, len(produced))
	for _, p := range produced {
		if err := checkType(p.Type); err != nil {
			return nil, fmt.Errorf("the produced types: %w", err)
		}
		subjects, err := groupKindsOf("the subjects of the type "+quote(p.Type), p.Subjects, maxSubjects)
		if err != nil {
			return nil, err
		}
		resources, err := groupKindsOf("the resources of the type "+quote(p.Type), p.Resources, maxResources)
		if err != nil {
			return nil, err
		}
		item := configv1alpha1.ProducedType{Type: p.Type, Subjects: subjects, Resources: resources}
		if len(p.Schema) > maxSchemaBytes {
			return nil, fmt.Errorf("the schema of the type %s is %d bytes, more than the %d that the status holds", quote(p.Type), len(p.Schema), maxSchemaBytes)
		}
		if len(p.Schema) != 0 {
			item.Schema = ptr.To(string(p.Schema))
		}
		if seconds := int64(p.MaxAge / time.Second); seconds != 0 {
			item.MaxAgeSeconds = &seconds
		}
		recorded = append(recorded, item)
	}
	slices.SortFunc(recorded, func(a, b configv1alpha1.ProducedType) int { return strings.Compare(a.Type, b.Type) })
	total := 0
	for _, p := range recorded {
		total += len(ptr.Deref(p.Schema, ""))
	}
	if total > maxSchemasBytes {
		return nil, fmt.Errorf("the schemas of the produced types are %d bytes in all, more than the %d that the status holds", total, maxSchemasBytes)
	}
	return recorded, nil
}

// checkProduces refuses, for ProducesInvalid, the overrides of spec.produces that name a type that the collector
// doesn't produce, or that no operation of it returns, or that set a longer maxAge than the collector declares, and
// names those types. A maxAge applies to the evidence that operations return: a stream writes a record only when it
// changes, so a maxAge would expire current records.
func checkProduces(overrides []configv1alpha1.ProducedTypeOverride, capabilities *configv1alpha1.CollectorCapabilities) *refusal {
	var unknown, streamed, longer []string
	for _, o := range overrides {
		i := slices.IndexFunc(capabilities.Produces, func(p configv1alpha1.ProducedType) bool { return p.Type == o.Type })
		switch {
		case i < 0:
			unknown = append(unknown, quote(o.Type))
		case !slices.ContainsFunc(capabilities.Operations, func(op configv1alpha1.CollectorOperation) bool {
			return slices.Contains(op.Produces, o.Type)
		}):
			streamed = append(streamed, quote(o.Type))
		case capabilities.Produces[i].MaxAgeSeconds != nil && o.MaxAgeSeconds > *capabilities.Produces[i].MaxAgeSeconds:
			longer = append(longer, quote(o.Type))
		}
	}
	switch {
	case len(unknown) > 0:
		return refuse(configv1alpha1.ReasonProducesInvalid,
			"spec.produces overrides the maxAge of %s, and the collector declares no such type as produced.", strings.Join(unknown, ", "))
	case len(streamed) > 0:
		return refuse(configv1alpha1.ReasonProducesInvalid,
			"spec.produces overrides the maxAge of %s, which no operation of the collector returns: a maxAge applies to "+
				"the evidence that operations return.", strings.Join(streamed, ", "))
	case len(longer) > 0:
		return refuse(configv1alpha1.ReasonProducesInvalid,
			"spec.produces sets the maxAge of %s longer than the collector declares. It may only shorten it, or evidence "+
				"would count for longer than its collector stands for.", strings.Join(longer, ", "))
	}
	return nil
}

// checkType says why name can't be the name of a type of evidence, or nil when it can.
func checkType(name string) error {
	if len(name) > maxTypeLength || !sdkevidence.ValidType(name) {
		return fmt.Errorf("the type %s isn't reverse-DNS with a version, of at most %d characters", quote(name), maxTypeLength)
	}
	return nil
}

// typesOf returns a list of types of an operation, which list names, sorted.
func typesOf(list string, types []string) ([]string, error) {
	if len(types) > maxTypes {
		return nil, fmt.Errorf("%s are %d, more than the %d that the status holds", list, len(types), maxTypes)
	}
	for i, name := range types {
		if err := checkType(name); err != nil {
			return nil, fmt.Errorf("%s: %w", list, err)
		}
		if slices.Contains(types[:i], name) {
			return nil, fmt.Errorf("%s list %s twice", list, quote(name))
		}
	}
	recorded := slices.Clone(types)
	slices.Sort(recorded)
	return recorded, nil
}

// operationsOf returns the operations of an answer, sorted by name, with their types sorted.
func operationsOf(operations []collector.Operation) ([]configv1alpha1.CollectorOperation, error) {
	if len(operations) > maxOperations {
		return nil, fmt.Errorf("the operations are %d, more than the %d that the status holds", len(operations), maxOperations)
	}
	recorded := make([]configv1alpha1.CollectorOperation, 0, len(operations))
	for _, op := range operations {
		name := op.Name
		switch {
		case utf8.RuneCountInString(name) > maxOperationNameLength:
			return nil, fmt.Errorf("the operation %s has a name of more than %d characters", quote(name), maxOperationNameLength)
		case text.Printable(name) != name:
			return nil, fmt.Errorf("the name of the operation %s isn't printable", quote(name))
		}
		if err := checkGroupKind("the subject of the operation "+quote(name)+", the kind", op.Subject); err != nil {
			return nil, err
		}
		produces, err := typesOf("the types that the operation "+quote(name)+" produces", op.Produces)
		if err != nil {
			return nil, err
		}
		consumes, err := consumedOf(name, op.Consumes)
		if err != nil {
			return nil, err
		}
		when, ok := operationWhens[op.When]
		if !ok {
			return nil, fmt.Errorf("the operation %s is asked at a moment that this version doesn't know", quote(name))
		}
		timeout := op.Timeout
		if timeout == 0 {
			timeout = collector.DefaultTimeout
		}
		recorded = append(recorded, configv1alpha1.CollectorOperation{
			Name: name, Subject: groupKindOf(op.Subject), Produces: produces, Consumes: consumes, When: when,
			TimeoutSeconds: int64(timeout / time.Second),
		})
	}
	slices.SortFunc(recorded, func(a, b configv1alpha1.CollectorOperation) int { return strings.Compare(a.Name, b.Name) })
	return recorded, nil
}

// consumedOf returns the types that an operation consumes, sorted by type.
func consumedOf(operation string, consumed []collector.Consumed) ([]configv1alpha1.ConsumedType, error) {
	list := "the types that the operation " + quote(operation) + " consumes"
	if len(consumed) > maxConsumed {
		return nil, fmt.Errorf("%s are %d, more than the %d that the status holds", list, len(consumed), maxConsumed)
	}
	var recorded []configv1alpha1.ConsumedType
	for _, c := range consumed {
		if err := checkType(c.Type); err != nil {
			return nil, fmt.Errorf("%s: %w", list, err)
		}
		onChange, ok := onChanges[c.OnChange]
		switch {
		case !ok:
			return nil, fmt.Errorf("the operation %s consumes %s with an answer to a change that this version doesn't know",
				quote(operation), quote(c.Type))
		case slices.ContainsFunc(recorded, func(r configv1alpha1.ConsumedType) bool { return r.Type == c.Type }):
			return nil, fmt.Errorf("%s list %s twice", list, quote(c.Type))
		}
		recorded = append(recorded, configv1alpha1.ConsumedType{Type: c.Type, OnChange: onChange})
	}
	slices.SortFunc(recorded, func(a, b configv1alpha1.ConsumedType) int { return strings.Compare(a.Type, b.Type) })
	return recorded, nil
}

// schedulesOf returns the schedules of an answer, sorted by name. Each has a printable name of its own and a cron
// expression that the status can hold. The operator parses the expression when it runs the schedule.
func schedulesOf(schedules []collector.Schedule) ([]configv1alpha1.CollectorSchedule, error) {
	if len(schedules) > maxSchedules {
		return nil, fmt.Errorf("the schedules are %d, more than the %d that the status holds", len(schedules), maxSchedules)
	}
	var recorded []configv1alpha1.CollectorSchedule
	for _, schedule := range schedules {
		name, cron := schedule.Name, schedule.Cron
		switch {
		case utf8.RuneCountInString(name) > maxOperationNameLength || text.Printable(name) != name:
			return nil, fmt.Errorf("the name of the schedule %s isn't at most %d printable characters", quote(name),
				maxOperationNameLength)
		case utf8.RuneCountInString(cron) > maxScheduleCronLength || text.Printable(cron) != cron:
			return nil, fmt.Errorf("the cron expression of the schedule %s isn't at most %d printable characters",
				quote(name), maxScheduleCronLength)
		}
		recorded = append(recorded, configv1alpha1.CollectorSchedule{Name: name, Cron: cron})
	}
	slices.SortFunc(recorded, func(a, b configv1alpha1.CollectorSchedule) int { return strings.Compare(a.Name, b.Name) })
	return recorded, nil
}

// schemaURL names a collector's schema while it compiles.
const schemaURL = "urn:vexplain:collector:schema"

// compileSchema compiles a JSON Schema that a collector declares, or returns nil for none. The compiler loads nothing
// but the metaschemas that it holds itself, so a schema stands alone, as the SDK requires, and compiling it never makes
// the operator fetch anything. An error says what is wrong, as the end of a sentence about the schema.
func compileSchema(document []byte) (*jsonschema.Schema, error) {
	if len(document) == 0 {
		return nil, nil
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(document))
	if err != nil {
		return nil, fmt.Errorf("isn't JSON: %w", err)
	}
	compiler := jsonschema.NewCompiler()
	compiler.UseLoader(jsonschema.SchemeURLLoader{})
	if err := compiler.AddResource(schemaURL, doc); err != nil {
		return nil, fmt.Errorf("doesn't compile: %w", err)
	}
	compiled, err := compiler.Compile(schemaURL)
	if err != nil {
		return nil, fmt.Errorf("doesn't compile: %w", err)
	}
	return compiled, nil
}

// settingsProblems checks the settings of obj against the collector's settings schema, and then, when they pass it,
// with the collector's own check, which may rely on the schema. It returns what is wrong with them, and an error when
// the collector's check fails.
func (r *CollectorReconciler) settingsProblems(ctx context.Context, obj *configv1alpha1.Collector,
	compiled *jsonschema.Schema) ([]string, error) {
	var settings []byte
	if obj.Spec.Settings != nil {
		settings = obj.Spec.Settings.Raw
	}
	if problems := schemaProblems(compiled, settings); len(problems) > 0 {
		return problems, nil
	}
	return ctrlutil.Within(ctx, func(ctx context.Context) ([]string, error) {
		return r.Pool.ValidateSettings(ctx, obj.Name, settings)
	})
}

// schemaProblems returns the violations of schema by settings, sorted, as the SDK's server reports them: one for each
// that has no causes of its own, such as "at '/greeting': got number, want string". No settings are an empty object.
func schemaProblems(compiled *jsonschema.Schema, settings []byte) []string {
	if len(bytes.TrimSpace(settings)) == 0 {
		settings = []byte("{}")
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(settings))
	if err != nil {
		return []string{"the settings are not JSON"}
	}
	if compiled == nil {
		return nil
	}
	err = compiled.Validate(doc)
	if err == nil {
		return nil
	}
	var invalid *jsonschema.ValidationError
	if !errors.As(err, &invalid) {
		return []string{"the settings can't be checked against their schema"}
	}
	problems := violations(*invalid.DetailedOutput(), nil)
	slices.Sort(problems)
	return slices.Compact(problems)
}

// violations appends the violations of unit that have no causes of their own.
func violations(unit jsonschema.OutputUnit, problems []string) []string {
	if unit.Error != nil {
		return append(problems, fmt.Sprintf("at '%s': %s", unit.InstanceLocation, unit.Error.String()))
	}
	for _, cause := range unit.Errors {
		problems = violations(cause, problems)
	}
	return problems
}
