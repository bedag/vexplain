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

package collector

import (
	"context"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"
	"k8s.io/apimachinery/pkg/runtime/schema"

	collectorv1beta1 "github.com/bedag/vexplain/sdk/api/collector/v1beta1"
)

// APIVersion is the version of the collector API that this SDK speaks. vexplain asks under it, and
// refuses a collector whose GetInfo doesn't list it. GetInfo lists formerAPIVersion too, for the
// vexplain of a cluster that isn't upgraded yet.
const APIVersion = "v1beta1"

// Role is where a collector runs. The zero value is no role.
type Role int

// The roles, with the numbers of the API's enum.
const (
	// RoleSpoke runs in a cluster with the spoke role, next to its workloads.
	RoleSpoke = Role(collectorv1beta1.Role_ROLE_SPOKE)
	// RoleHub runs on the hub.
	RoleHub = Role(collectorv1beta1.Role_ROLE_HUB)
)

// KindScope says where the subjects of an introduced kind are known. The zero value is no scope.
type KindScope int

// The scopes of a kind, with the numbers of the API's enum.
const (
	// KindScopeFleet subjects are the same in every cluster, such as an image by its digest.
	KindScopeFleet = KindScope(collectorv1beta1.KindScope_KIND_SCOPE_FLEET)
	// KindScopeCluster subjects belong to one cluster.
	KindScopeCluster = KindScope(collectorv1beta1.KindScope_KIND_SCOPE_CLUSTER)
)

// When says when vexplain asks an operation. The zero value is unset, which a declaration refuses.
type When int

// The values of When, with the numbers of the API's enum.
const (
	// WhenEverySubject asks for every subject of the operation's kind, without anything needing it.
	WhenEverySubject = When(collectorv1beta1.When_WHEN_EVERY_SUBJECT)
	// WhenOnRequest asks only when a rule needs the answer.
	WhenOnRequest = When(collectorv1beta1.When_WHEN_ON_REQUEST)
)

// OnChange says what vexplain does with an answer when an input of it changes. The zero value is
// unset, which reads as OnChangeAsk.
type OnChange int

// The values of OnChange, with the numbers of the API's enum.
const (
	// OnChangeAsk asks again.
	OnChangeAsk = OnChange(collectorv1beta1.OnChange_ON_CHANGE_ASK)
	// OnChangeIgnore keeps the answer until it is deleted or ages out.
	OnChangeIgnore = OnChange(collectorv1beta1.OnChange_ON_CHANGE_IGNORE)
)

// Info is what GetInfo answers: the collector's name and version, which the Collector's status
// shows. A new version opens a new stream, and asks no operation again by itself.
type Info struct{ Name, Version string }

// Feed is a source of a collector's own, such as a vulnerability database: its name, the version of
// its data, and when that data was built. A zero BuiltTime is no time. A change in a version tells
// vexplain that the records that depend on the feed may have changed.
type Feed struct {
	Name, Version string
	BuiltTime     time.Time
}

// Feeder is a collector that has feeds of its own. Feeds is called for every GetInfo, so it answers
// quickly, and with the versions that the collector has at that moment.
type Feeder interface {
	Feeds() []Feed
}

// Schedule is work that vexplain asks a collector to do on a schedule, by calling Fire. Name is the
// name that Fire gets, and Cron a five-field cron expression, in UTC.
type Schedule struct{ Name, Cron string }

// Kind is a kind of subject that is not a Kubernetes object, which a collector introduces. Key says
// what names a subject of the kind, such as "digest of the image that runs".
type Kind struct {
	schema.GroupKind
	Key   string
	Scope KindScope
}

// EvidenceType is a type of record that a collector produces.
//
// Type is reverse-DNS and versioned, such as ch.bedag.vexplain.exposure.v1alpha1. Subjects are the
// kinds that its records are about, one or more when they take one shape about each, and Resources
// the kinds of Kubernetes objects that they name. Schema is the JSON Schema 2020-12 of the data,
// and nil reads the type untyped.
//
// MaxAge is how long a record of the type stays current: past it, vexplain treats the record as
// missing. vexplain asks an operation's answer again before it ages out; a streamed record keeps
// the time it last changed, so a streamed type takes none unless its records change within it. 0
// means until replaced. Otherwise it is from MinMaxAge to MaxMaxAge, in whole seconds.
type EvidenceType struct {
	Type      string
	Subjects  []schema.GroupKind
	Resources []schema.GroupKind
	Schema    []byte
	MaxAge    time.Duration
}

// The bounds of EvidenceType.MaxAge, and of Operation.Timeout, with the timeout of an operation that
// declares none.
const (
	MinMaxAge  = time.Minute
	MaxMaxAge  = 30 * 24 * time.Hour
	MaxTimeout = time.Hour

	DefaultTimeout = 600 * time.Second
)

// Consumed is a type that an operation reads as an input, and what vexplain does with the operation's
// answer when such an input changes.
type Consumed struct {
	Type     string
	OnChange OnChange
}

// Operation is work that vexplain can ask a collector to do for one subject of a kind. It returns
// records of the types it Produces, which the collector produces, and gets the records of the types
// it Consumes as its inputs. Timeout is how long a call may take: 0 means DefaultTimeout,
// and otherwise it is from one second to MaxTimeout in whole seconds. It is at most two thirds of the
// MaxAge of each type that the operation produces.
type Operation struct {
	Name, Description string
	Subject           schema.GroupKind
	Produces          []string
	Consumes          []Consumed
	When              When
	Timeout           time.Duration
}

// Permission is something that a collector needs from the Kubernetes API, in the form of an RBAC
// rule. Namespaced means only in the collector's own namespace.
type Permission struct {
	APIGroups, Resources, Verbs []string
	Namespaced                  bool
}

// Capabilities are what a collector does: what GetCapabilities answers. Serve reads them once, when
// it starts, and holds the collector to them. It refuses capabilities that contradict themselves, as
// CheckCapabilities lists.
//
//   - Roles are the roles that the collector takes, each RoleSpoke or RoleHub.
//   - Kinds are the kinds of subject that the collector introduces.
//   - Produces are the types of record that the collector produces. Every record it sends is of one
//     of them.
//   - Watches says that the collector streams records.
//   - Operations are what vexplain asks the collector for one subject. They run on the hub, so the
//     collector takes RoleHub to declare any.
//   - Schedules are what vexplain runs by calling Fire.
//   - SettingsSchema is the JSON Schema of the collector's settings. It stands alone: it refers to
//     nothing outside itself. Without one, any JSON passes.
//   - Permissions are what the collector needs from the Kubernetes API. vexplain grants them to its
//     service account, within the ceilings that the admin sets and outside the deny list.
type Capabilities struct {
	Roles          []Role
	Kinds          []Kind
	Produces       []EvidenceType
	Watches        bool
	Operations     []Operation
	Schedules      []Schedule
	SettingsSchema []byte
	Permissions    []Permission
}

// Collector is what every collector implements: it describes itself. A collector that checks its
// settings beyond their schema also implements SettingsValidator, and one with feeds of its own
// Feeder.
type Collector interface {
	Info() Info
	Capabilities() Capabilities
}

// identityServer serves the Identity service from what the collector declared when Serve started.
type identityServer struct {
	collectorv1beta1.UnimplementedIdentityServer
	info         Info
	feeder       Feeder // nil for a collector without feeds of its own
	capabilities *collectorv1beta1.GetCapabilitiesResponse
	settings     *settingsCheck
}

func (s *identityServer) GetInfo(context.Context, *collectorv1beta1.GetInfoRequest) (
	*collectorv1beta1.GetInfoResponse, error) {
	resp := &collectorv1beta1.GetInfoResponse{
		Name: s.info.Name, Version: s.info.Version, ApiVersions: []string{APIVersion, formerAPIVersion},
	}
	if s.feeder != nil {
		for _, feed := range s.feeder.Feeds() {
			item := &collectorv1beta1.Feed{Name: feed.Name, Version: feed.Version}
			if !feed.BuiltTime.IsZero() {
				item.BuiltTime = timestamppb.New(feed.BuiltTime)
			}
			resp.Feeds = append(resp.Feeds, item)
		}
	}
	return resp, nil
}

func (s *identityServer) GetCapabilities(context.Context, *collectorv1beta1.GetCapabilitiesRequest) (
	*collectorv1beta1.GetCapabilitiesResponse, error) {
	return s.capabilities, nil
}

// ValidateSettings checks the settings against their schema first. Only settings that pass it reach
// the collector's own validator, which may rely on the schema.
func (s *identityServer) ValidateSettings(_ context.Context, req *collectorv1beta1.ValidateSettingsRequest) (
	*collectorv1beta1.ValidateSettingsResponse, error) {
	_, problems := s.settings.problems(req.GetSettings())
	return &collectorv1beta1.ValidateSettingsResponse{Problems: problems}, nil
}

func groupKindProto(gk schema.GroupKind) *collectorv1beta1.GroupKind {
	return &collectorv1beta1.GroupKind{Group: gk.Group, Kind: gk.Kind}
}

func groupKindsProto(gks []schema.GroupKind) []*collectorv1beta1.GroupKind {
	if len(gks) == 0 {
		return nil
	}
	out := make([]*collectorv1beta1.GroupKind, 0, len(gks))
	for _, gk := range gks {
		out = append(out, groupKindProto(gk))
	}
	return out
}

func groupKindOf(p *collectorv1beta1.GroupKind) schema.GroupKind {
	return schema.GroupKind{Group: p.GetGroup(), Kind: p.GetKind()}
}

func groupKindsOf(ps []*collectorv1beta1.GroupKind) []schema.GroupKind {
	if len(ps) == 0 {
		return nil
	}
	out := make([]schema.GroupKind, 0, len(ps))
	for _, p := range ps {
		out = append(out, groupKindOf(p))
	}
	return out
}

// Proto is the capabilities as GetCapabilities answers them.
func (c Capabilities) Proto() *collectorv1beta1.GetCapabilitiesResponse {
	resp := &collectorv1beta1.GetCapabilitiesResponse{
		Watches:        c.Watches,
		SettingsSchema: c.SettingsSchema,
	}
	for _, role := range c.Roles {
		resp.Roles = append(resp.Roles, collectorv1beta1.Role(role))
	}
	for _, kind := range c.Kinds {
		resp.Kinds = append(resp.Kinds, &collectorv1beta1.IntroducedKind{
			Kind: groupKindProto(kind.GroupKind), Key: kind.Key, Scope: collectorv1beta1.KindScope(kind.Scope),
		})
	}
	for _, produced := range c.Produces {
		resp.Produces = append(resp.Produces, &collectorv1beta1.EvidenceType{
			Type:          produced.Type,
			Subjects:      groupKindsProto(produced.Subjects),
			Resources:     groupKindsProto(produced.Resources),
			Schema:        produced.Schema,
			MaxAgeSeconds: int64(produced.MaxAge / time.Second),
		})
	}
	for _, op := range c.Operations {
		item := &collectorv1beta1.Operation{
			Name:           op.Name,
			Description:    op.Description,
			Subject:        groupKindProto(op.Subject),
			Produces:       op.Produces,
			When:           collectorv1beta1.When(op.When),
			TimeoutSeconds: int64(op.Timeout / time.Second),
		}
		for _, consumed := range op.Consumes {
			item.Consumes = append(item.Consumes, &collectorv1beta1.ConsumedType{
				Type: consumed.Type, OnChange: collectorv1beta1.OnChange(consumed.OnChange),
			})
		}
		resp.Operations = append(resp.Operations, item)
	}
	for _, schedule := range c.Schedules {
		resp.Schedules = append(resp.Schedules, &collectorv1beta1.Schedule{Name: schedule.Name, Cron: schedule.Cron})
	}
	for _, permission := range c.Permissions {
		resp.Permissions = append(resp.Permissions, &collectorv1beta1.PolicyRule{
			ApiGroups:  permission.APIGroups,
			Resources:  permission.Resources,
			Verbs:      permission.Verbs,
			Namespaced: permission.Namespaced,
		})
	}
	return resp
}

// CapabilitiesOf converts what GetCapabilities answered, and checks it as CheckCapabilities does.
func CapabilitiesOf(resp *collectorv1beta1.GetCapabilitiesResponse) (Capabilities, error) {
	c := Capabilities{Watches: resp.GetWatches(), SettingsSchema: resp.GetSettingsSchema()}
	for _, role := range resp.GetRoles() {
		c.Roles = append(c.Roles, Role(role))
	}
	for _, kind := range resp.GetKinds() {
		c.Kinds = append(c.Kinds, Kind{
			GroupKind: groupKindOf(kind.GetKind()), Key: kind.GetKey(), Scope: KindScope(kind.GetScope()),
		})
	}
	for _, produced := range resp.GetProduces() {
		c.Produces = append(c.Produces, EvidenceType{
			Type:      produced.GetType(),
			Subjects:  groupKindsOf(produced.GetSubjects()),
			Resources: groupKindsOf(produced.GetResources()),
			Schema:    produced.GetSchema(),
			MaxAge:    time.Duration(produced.GetMaxAgeSeconds()) * time.Second,
		})
	}
	for _, op := range resp.GetOperations() {
		item := Operation{
			Name:        op.GetName(),
			Description: op.GetDescription(),
			Subject:     groupKindOf(op.GetSubject()),
			Produces:    op.GetProduces(),
			When:        When(op.GetWhen()),
			Timeout:     time.Duration(op.GetTimeoutSeconds()) * time.Second,
		}
		for _, consumed := range op.GetConsumes() {
			item.Consumes = append(item.Consumes, Consumed{Type: consumed.GetType(), OnChange: OnChange(consumed.GetOnChange())})
		}
		c.Operations = append(c.Operations, item)
	}
	for _, schedule := range resp.GetSchedules() {
		c.Schedules = append(c.Schedules, Schedule{Name: schedule.GetName(), Cron: schedule.GetCron()})
	}
	for _, permission := range resp.GetPermissions() {
		c.Permissions = append(c.Permissions, Permission{
			APIGroups:  permission.GetApiGroups(),
			Resources:  permission.GetResources(),
			Verbs:      permission.GetVerbs(),
			Namespaced: permission.GetNamespaced(),
		})
	}
	return c, CheckCapabilities(c)
}
