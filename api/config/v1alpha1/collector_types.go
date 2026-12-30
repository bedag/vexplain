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

package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// RuntimeConfigReference names a CollectorRuntimeConfig.
type RuntimeConfigReference struct {
	// name is the name of the CollectorRuntimeConfig.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`
	Name string `json:"name,omitempty"`
}

// SecretReference names a Secret in the operator's namespace. The config kinds are cluster-scoped, so the namespace is
// not part of the reference: it is always the operator's.
type SecretReference struct {
	// name is the name of the Secret.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`
	Name string `json:"name,omitempty"`
}

// CollectorSpec says which package a Collector installs, how its Deployment is shaped and what its settings are.
type CollectorSpec struct {
	// package is the OCI image that holds the collector, referenced by tag or by digest, such as
	// artifacts.example/collectors/hello:0.1.0. Upgrading the collector means changing it, and
	// changing it back is the rollback. The digest that actually runs is in status.packageDigest.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=512
	Package string `json:"package,omitempty"`
	// role is the role that the Collector runs as on its cluster, and so which manager deploys it. Absent, it is Spoke.
	// +optional
	// +kubebuilder:default=Spoke
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="role is immutable: delete the Collector and create it again"
	Role CollectorRole `json:"role,omitempty"`
	// graceSeconds is how long the records that the collector delivered stay current once the renewals of its streams
	// stop, in seconds, from 120 to 3600. Absent, it is 300.
	// +optional
	// +kubebuilder:validation:Minimum=120
	// +kubebuilder:validation:Maximum=3600
	GraceSeconds *int32 `json:"graceSeconds,omitempty"`
	// maxConcurrentOperations is how many operations vexplain asks the collector to run at once, from 1 to 64. Absent,
	// it is 4.
	// +optional
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=64
	MaxConcurrentOperations *int32 `json:"maxConcurrentOperations,omitempty"`
	// runtimeConfigRef names the CollectorRuntimeConfig that shapes the collector's Deployment. When
	// it is absent, the config named default applies.
	// +optional
	RuntimeConfigRef *RuntimeConfigReference `json:"runtimeConfigRef,omitempty"`
	// settings are the collector's own settings, an object of any shape: vexplain can't know the
	// settings of a collector that someone else wrote, so the schema keeps them as they are. The
	// operator checks them against the settings schema that the collector declares and with the
	// collector's own check, and reports SettingsInvalid when they fail.
	// +optional
	// +kubebuilder:pruning:PreserveUnknownFields
	// +kubebuilder:validation:Schemaless
	Settings *runtime.RawExtension `json:"settings,omitempty"`
	// triggers change the triggers that the collector declares, each named after one of them. In this version
	// a collector's triggers are its schedules, and a trigger replaces the cron expression of the schedule of its
	// name. A trigger that names no schedule of the collector, or a cron expression that the operator can't run,
	// makes the Collector TriggersInvalid.
	// +optional
	// +listType=map
	// +listMapKey=name
	// +kubebuilder:validation:MaxItems=8
	Triggers []CollectorTrigger `json:"triggers,omitempty"`
	// produces override the maxAge that the collector declares for a type that it produces, each named after the
	// type. Evidence of the type that is older than its maxAge is missing for the rules, and vexplain asks the
	// collector for it again. A maxAge applies to the evidence that operations return: a stream can't be asked again,
	// and its records are written only when they change. An override of a type that the collector doesn't declare as
	// produced, or that no operation of the collector returns, or that sets a longer maxAge than the collector
	// declares, makes the Collector ProducesInvalid.
	// +optional
	// +listType=map
	// +listMapKey=type
	// +kubebuilder:validation:MaxItems=16
	Produces []ProducedTypeOverride `json:"produces,omitempty"`
}

// Role returns spec.role, Spoke where it is empty.
func (c *Collector) Role() CollectorRole {
	if c.Spec.Role == "" {
		return CollectorRoleSpoke
	}
	return c.Spec.Role
}

// ProducedTypeOverride is what an admin changes of a type that a collector produces.
type ProducedTypeOverride struct {
	// type is the type of the evidence, named in reverse-DNS with a version, such as
	// ch.bedag.vexplain.presence.v1alpha1.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9-]+(\.[a-z0-9-]+)+\.v[0-9]+((alpha|beta)[0-9]+)?$`
	Type string `json:"type,omitempty"`
	// maxAgeSeconds is how long evidence of the type stays current, in seconds, in place of the maxAge that the
	// collector declares. From 60 seconds to 30 days, and no longer than the collector declares, where it
	// declares one.
	// +required
	// +kubebuilder:validation:Minimum=60
	// +kubebuilder:validation:Maximum=2592000
	MaxAgeSeconds int64 `json:"maxAgeSeconds,omitempty"`
}

// CollectorTrigger is what an admin changes of a trigger that a collector declares.
type CollectorTrigger struct {
	// name is the name of the trigger: in this version, of a schedule that the collector declares, as
	// status.capabilities.schedules lists them.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	Name string `json:"name,omitempty"`
	// schedule is a five-field cron expression, in UTC and without a time zone, that the operator runs in
	// place of the one that the collector declares. When it is absent, the declared one runs. An expression
	// that never comes due, such as one for the 30th of February, leaves the schedule to run now alone.
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=128
	Schedule *string `json:"schedule,omitempty"`
}

// CollectorRole says where a collector runs. Open enum; more values may follow.
// +kubebuilder:validation:Enum=Spoke;Hub
type CollectorRole string

const (
	// CollectorRoleSpoke runs in a cluster with the spoke role, next to its workloads.
	CollectorRoleSpoke CollectorRole = "Spoke"
	// CollectorRoleHub runs in the hub's cluster.
	CollectorRoleHub CollectorRole = "Hub"
)

// CollectorWatch says whether a collector streams its evidence. Open enum; more values may follow.
// +kubebuilder:validation:Enum=Supported;NotSupported
type CollectorWatch string

const (
	// CollectorWatchSupported means the collector streams its evidence: a full snapshot first, then
	// each change.
	CollectorWatchSupported CollectorWatch = "Supported"
	// CollectorWatchNotSupported means the collector delivers evidence only when an operation runs.
	CollectorWatchNotSupported CollectorWatch = "NotSupported"
)

// KindScope says where the subjects of an introduced kind are known. Open enum; more values may follow.
// +kubebuilder:validation:Enum=Fleet;Cluster
type KindScope string

const (
	// KindScopeFleet subjects are the same in every cluster, such as an image by its digest.
	KindScopeFleet KindScope = "Fleet"
	// KindScopeCluster subjects belong to one cluster.
	KindScopeCluster KindScope = "Cluster"
)

// OnChange says what vexplain does with an answer when an input of the operation changes. Open enum; more values may
// follow.
// +kubebuilder:validation:Enum=Ask;Ignore
type OnChange string

const (
	// OnChangeAsk asks again.
	OnChangeAsk OnChange = "Ask"
	// OnChangeIgnore keeps the answer until it is deleted or ages out.
	OnChangeIgnore OnChange = "Ignore"
)

// OperationWhen says when vexplain asks an operation. Open enum; more values may follow.
// +kubebuilder:validation:Enum=EverySubject;OnRequest
type OperationWhen string

const (
	// OperationWhenEverySubject asks for every subject of the operation's kind, without anything needing it.
	OperationWhenEverySubject OperationWhen = "EverySubject"
	// OperationWhenOnRequest asks only when a rule needs the answer.
	OperationWhenOnRequest OperationWhen = "OnRequest"
)

// IntroducedKind is a kind of subject that is not a Kubernetes object, which a collector introduces.
// +k8s:openapi-gen=true
type IntroducedKind struct {
	// group is the API group of the kind. It may be empty.
	// +optional
	// +kubebuilder:default=""
	// +kubebuilder:validation:MaxLength=253
	Group string `json:"group,omitempty"`
	// kind is the kind, in CamelCase.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	Kind string `json:"kind,omitempty"`
	// key says what names a subject of the kind, such as the digest of the image that runs.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=256
	Key string `json:"key,omitempty"`
	// scope says where the subjects of the kind are known.
	// +required
	Scope KindScope `json:"scope,omitempty"`
}

// ConsumedType is a type that an operation reads as an input.
// +k8s:openapi-gen=true
type ConsumedType struct {
	// type is the type of the evidence.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9-]+(\.[a-z0-9-]+)+\.v[0-9]+((alpha|beta)[0-9]+)?$`
	Type string `json:"type,omitempty"`
	// onChange says what vexplain does with the operation's answer when an input of the type changes.
	// +required
	OnChange OnChange `json:"onChange,omitempty"`
}

// ProducedType is a type of evidence that a collector produces.
// +k8s:openapi-gen=true
type ProducedType struct {
	// type is the type of the evidence, named in reverse-DNS with a version, such as
	// ch.bedag.vexplain.presence.v1alpha1.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9-]+(\.[a-z0-9-]+)+\.v[0-9]+((alpha|beta)[0-9]+)?$`
	Type string `json:"type,omitempty"`
	// subjects are the kinds that the records of the type are about.
	// +required
	// +listType=atomic
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=8
	Subjects []GroupKind `json:"subjects,omitempty"`
	// resources are the kinds of Kubernetes objects that the records of the type name.
	// +optional
	// +listType=atomic
	// +kubebuilder:validation:MaxItems=32
	Resources []GroupKind `json:"resources,omitempty"`
	// maxAgeSeconds is how long evidence of the type stays current, in seconds, as the collector declares it:
	// past it, the evidence is missing for the rules, and vexplain asks the collector again. It is absent when the
	// collector declares none. spec.produces may shorten it, or give one where none is declared.
	// +optional
	// +kubebuilder:validation:Minimum=60
	// +kubebuilder:validation:Maximum=2592000
	MaxAgeSeconds *int64 `json:"maxAgeSeconds,omitempty"`
	// schema is the JSON text of the type's JSON Schema 2020-12, as the collector declared it. It is absent
	// when the collector declares none. A schema of more than 65536 bytes is refused, so that a Collector's
	// status stays well under the size that an object may have.
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=65536
	Schema *string `json:"schema,omitempty"`
}

// CollectorOperation is work that a collector does on demand, for one subject.
// +k8s:openapi-gen=true
type CollectorOperation struct {
	// name is the name of the operation, which is unique in the collector.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	Name string `json:"name,omitempty"`
	// subject is the kind of subject that the operation is asked for.
	// +required
	Subject GroupKind `json:"subject,omitzero"`
	// produces are the types of evidence that the operation returns.
	// +optional
	// +listType=set
	// +kubebuilder:validation:MaxItems=32
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=253
	// +kubebuilder:validation:items:Pattern=`^[a-z0-9-]+(\.[a-z0-9-]+)+\.v[0-9]+((alpha|beta)[0-9]+)?$`
	Produces []string `json:"produces,omitempty"`
	// consumes are the types of evidence that the operation takes as input, each with what vexplain does with the
	// answer when it changes. vexplain gets the evidence of these types for the subject before it runs the operation.
	// +optional
	// +listType=map
	// +listMapKey=type
	// +kubebuilder:validation:MaxItems=32
	Consumes []ConsumedType `json:"consumes,omitempty"`
	// when says when vexplain asks the operation.
	// +required
	When OperationWhen `json:"when,omitempty"`
	// timeoutSeconds is how long a call of the operation may take, in seconds.
	// +required
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=3600
	TimeoutSeconds int64 `json:"timeoutSeconds,omitempty"`
}

// CollectorSchedule is work that vexplain asks a collector to do on a schedule.
// +k8s:openapi-gen=true
type CollectorSchedule struct {
	// name is the name of the schedule, which is unique in the collector.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	Name string `json:"name,omitempty"`
	// cron is a five-field cron expression, in UTC.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=128
	Cron string `json:"cron,omitempty"`
}

// CollectorFeed is a feed of a collector's own, such as a vulnerability database, as its GetInfo reported it.
// +k8s:openapi-gen=true
type CollectorFeed struct {
	// name is the name of the feed, which is unique in the collector.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	Name string `json:"name,omitempty"`
	// version is the version of the feed's data.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=128
	Version string `json:"version,omitempty"`
	// builtTime is when the feed's data was built, when the collector says.
	// +optional
	BuiltTime *metav1.Time `json:"builtTime,omitempty"`
}

// ScheduleStatus is a schedule that the operator runs for a collector, and what came of its last fire.
type ScheduleStatus struct {
	// name is the name of the schedule, which the collector declares.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	Name string `json:"name,omitempty"`
	// schedule is the cron expression that the operator runs, in UTC: the one that spec.triggers sets for the
	// schedule, or else the one that the collector declares.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=128
	Schedule string `json:"schedule,omitempty"`
	// lastFireTime is when the operator last fired the schedule, at its time or for run now, whether the
	// collector took the fire or not.
	// +optional
	LastFireTime *metav1.Time `json:"lastFireTime,omitempty"`
	// lastFailure says why the last fire failed: the error of the call of the collector's Fire, which can hold the
	// collector's own text. It is absent when the last fire succeeded.
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=1024
	LastFailure *string `json:"lastFailure,omitempty"`
}

// CollectorCapabilities is what a collector answered to GetCapabilities, in a bounded form. It holds the schema of
// each type of evidence, so that each cluster's Collector answers what the collector declares. What stays with the
// collector is the schema of its settings, the schema of each operation's parameters and the Kubernetes permissions
// that it needs.
// +k8s:openapi-gen=true
type CollectorCapabilities struct {
	// roles are where the collector runs: in a cluster next to its workloads, in the hub's cluster,
	// or both. More values may follow.
	// +optional
	// +listType=set
	// +kubebuilder:validation:MaxItems=2
	Roles []CollectorRole `json:"roles,omitempty"`
	// kinds are the kinds of subject that the collector introduces.
	// +optional
	// +listType=map
	// +listMapKey=group
	// +listMapKey=kind
	// +kubebuilder:validation:MaxItems=16
	Kinds []IntroducedKind `json:"kinds,omitempty"`
	// produces are the types of evidence that the collector produces, each with its subjects and resources.
	// +optional
	// +listType=map
	// +listMapKey=type
	// +kubebuilder:validation:MaxItems=32
	Produces []ProducedType `json:"produces,omitempty"`
	// watch says whether the collector streams its evidence. More values may follow.
	// +required
	Watch CollectorWatch `json:"watch,omitempty"`
	// operations are the work that the collector does on demand.
	// +optional
	// +listType=map
	// +listMapKey=name
	// +kubebuilder:validation:MaxItems=16
	Operations []CollectorOperation `json:"operations,omitempty"`
	// schedules are the work that the operator asks the collector to do on a schedule.
	// +optional
	// +listType=map
	// +listMapKey=name
	// +kubebuilder:validation:MaxItems=8
	Schedules []CollectorSchedule `json:"schedules,omitempty"`
}

// RefusedType is a type of records that vexplain refused from a collector.
type RefusedType struct {
	// type is the type of the refused records.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	Type string `json:"type,omitempty"`
	// count is how many records of the type were refused since the manager started.
	// +required
	// +kubebuilder:validation:Minimum=0
	Count int64 `json:"count,omitempty"`
	// lastReason is why the last record was refused, as a collector.Reason names it.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	LastReason string `json:"lastReason,omitempty"`
	// lastMessage says why, and can hold the collector's own text.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=1024
	LastMessage string `json:"lastMessage,omitempty"`
	// lastTime is when the last record was refused.
	// +required
	LastTime metav1.Time `json:"lastTime,omitzero"`
}

// CollectorStreamState is the state of a collector's stream. Open enum; more values may follow.
// +kubebuilder:validation:MinLength=1
// +kubebuilder:validation:MaxLength=32
type CollectorStreamState string

const (
	// CollectorStreamNone means that the collector doesn't watch, so that no stream runs.
	CollectorStreamNone CollectorStreamState = "None"
	// CollectorStreamStarting means that a stream opens and hasn't ended its initial events.
	CollectorStreamStarting CollectorStreamState = "Starting"
	// CollectorStreamLive means that the stream ended its initial events.
	CollectorStreamLive CollectorStreamState = "Live"
	// CollectorStreamDown means that the stream broke and opens again.
	CollectorStreamDown CollectorStreamState = "Down"
)

// CollectorStream is the state of the stream that one role of a collector runs.
// +k8s:openapi-gen=true
type CollectorStream struct {
	// role is the role of the stream.
	// +required
	Role CollectorRole `json:"role,omitempty"`
	// state is the state of the stream: None when the collector doesn't watch, Starting while a stream opens
	// and hasn't ended its initial events, Live once it ended them, and Down when it broke and opens again.
	// More values may follow.
	// +required
	State CollectorStreamState `json:"state,omitempty"`
	// since is when the stream entered its state.
	// +required
	Since metav1.Time `json:"since,omitzero"`
	// renewTime is when the stream's worker last renewed this entry. An entry exists only once its worker
	// renewed it, so a time long past says that the worker is gone.
	// +required
	RenewTime metav1.Time `json:"renewTime,omitzero"`
}

// CollectorStatus is what the operator knows about the collector that a Collector installs.
type CollectorStatus struct {
	// conditions represent the current state of the Collector.
	// The Ready condition says whether the collector works. It is True with reason Healthy when the
	// collector answers its health check with SERVING. It is Unknown with reason Progressing while
	// its Deployment rolls out, and with reason NoData while a check fails within the grace after
	// the operator's start, or after the operator issued the collector's certificate. It is False
	// with reason CollectorFailing, and the error as its message, when the collector can't be
	// reached after that grace: a call of it fails, its Deployment has no available replica after
	// its rollout or exceeded its progress deadline, or an error keeps the operator from checking.
	// The other reasons of False say why the collector can't be used: PackageInvalid when its answer
	// to GetInfo or GetCapabilities is malformed, UnsupportedAPIVersion when it speaks no version of the
	// collector API that the operator knows, TriggersInvalid when spec.triggers names a trigger that it
	// doesn't declare or a schedule has a cron expression that the operator can't run, ProducesInvalid when
	// spec.produces names a type that it doesn't produce or that no operation of it returns, or sets a longer
	// maxAge than it declares,
	// SettingsInvalid when spec.settings fail the collector's check, PermissionsNotAllowed when, in the Grant mode,
	// the operator may not grant a permission that it declares, MissingPermissions when its service
	// account lacks permissions that it declares, and RuntimeConfigInvalid when what its runtime config
	// shapes can't be written. The message says what.
	// Reconciling and Stalled are present only while True, and give the reason and message of Ready,
	// so that kstatus can tell a collector in progress from one that is stuck. Reconciling comes with
	// Progressing and NoData: the operator waits on the rollout, or on the grace for health. Stalled
	// comes with every reason of False: PackageInvalid, UnsupportedAPIVersion, TriggersInvalid, ProducesInvalid,
	// SettingsInvalid, PermissionsNotAllowed, MissingPermissions and RuntimeConfigInvalid need a change
	// of the package, the spec, the permissions or the runtime config, and CollectorFailing is reported
	// only once the rollout and the grace are over. Healthy has neither.
	// Conflicted is True with TypeConflict while a type that the collector declares is declared by a Collector of
	// another name too, and False with NoConflict otherwise; it is absent where the operator doesn't check.
	// +listType=map
	// +listMapKey=type
	// +kubebuilder:validation:MaxItems=8
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
	// observedGeneration is the generation of the Collector that the operator last acted on.
	// +optional
	// +kubebuilder:validation:Minimum=0
	ObservedGeneration *int64 `json:"observedGeneration,omitempty"`
	// packageDigest is the digest of the image that runs, as the collector's pod reports it. It
	// differs from spec.package when that names a tag.
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=71
	// +kubebuilder:validation:Pattern=`^sha256:[a-f0-9]{64}$`
	PackageDigest *string `json:"packageDigest,omitempty"`
	// version is the version that the collector's GetInfo answered. A new version opens a new
	// stream, and asks no operation again by itself.
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=128
	Version *string `json:"version,omitempty"`
	// capabilities are what the collector's GetCapabilities answered, bounded in size.
	// +optional
	Capabilities *CollectorCapabilities `json:"capabilities,omitempty"`
	// feeds are the versions of the collector's own feeds, as its GetInfo reported them at the
	// last check. The operator writes them only when they change.
	// +optional
	// +listType=map
	// +listMapKey=name
	// +kubebuilder:validation:MaxItems=8
	Feeds []CollectorFeed `json:"feeds,omitempty"`
	// refusals are the types of records that vexplain refused from the collector since the manager started, each with
	// how many and the last reason. The runtimes that read the collector's records report them.
	// +optional
	// +listType=map
	// +listMapKey=type
	// +kubebuilder:validation:MaxItems=32
	Refusals []RefusedType `json:"refusals,omitempty"`
	// streams are the states of the collector's streams, one for each role that it takes and that the manager runs.
	// +optional
	// +listType=map
	// +listMapKey=role
	// +kubebuilder:validation:MaxItems=2
	Streams []CollectorStream `json:"streams,omitempty"`
	// schedules are the schedules that the operator runs for the collector: those that it declares, each
	// with the cron expression that spec.triggers sets for it, if it sets one, and with what came of its last
	// fire.
	// The operator fires a schedule only while the Collector is Ready, at the times of its cron expression
	// from when it started to run it, without catching up on times that passed before. A restart of the
	// operator leaves the last fires as they were.
	// +optional
	// +listType=map
	// +listMapKey=name
	// +kubebuilder:validation:MaxItems=8
	Schedules []ScheduleStatus `json:"schedules,omitempty"`
	// lastHandledRunNow is the value of the annotation vexplain.bedag.ch/run-now that the operator handled
	// last, as its first 128 characters: it fired every schedule once for it, and each fire succeeded. A
	// value that differs from it asks for a run now, which waits until the Collector is Ready.
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=128
	LastHandledRunNow *string `json:"lastHandledRunNow,omitempty"`
	// lastSuccessTime is when the collector last passed its health check. While the collector stays
	// healthy, the operator writes a later time once this one is 5 minutes old, so it lags by up to
	// that. A later failure leaves it as it was, and so does a restart of the operator.
	// +optional
	LastSuccessTime *metav1.Time `json:"lastSuccessTime,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Cluster,categories=vexplain
// +kubebuilder:printcolumn:name="Version",type=string,JSONPath=`.status.version`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Reason",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].reason`
// +kubebuilder:printcolumn:name="Stream",type=string,JSONPath=`.status.streams[0].state`
// +kubebuilder:printcolumn:name="Renewed",type=date,JSONPath=`.status.streams[0].renewTime`
// +kubebuilder:printcolumn:name="Last Success",type=date,priority=1,JSONPath=`.status.lastSuccessTime`
// +kubebuilder:printcolumn:name="Package",type=string,priority=1,JSONPath=`.spec.package`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
// +kubebuilder:validation:XValidation:rule="self.metadata.name.matches('^[a-z0-9]([-a-z0-9]*[a-z0-9])?$')",message="a Collector is named with a DNS-1123 label, which has no dots"
// +kubebuilder:validation:XValidation:rule="size(self.metadata.name) <= 44",message="a Collector's name is at most 44 characters, because the Service vexplain-collector-<name> is a DNS-1035 label of at most 63 characters, and so is the first label of the collector's TLS server name"
// +kubebuilder:validation:XValidation:rule="!(self.metadata.name in ['defaults', 'namespaced', 'namespaced-defaults'])",message="a Collector isn't named defaults, namespaced or namespaced-defaults, because the operator grants a collector its permissions through objects named vexplain-collector-<name>, and the install's ceilings and their defaults take these names"
// +kubebuilder:validation:XValidation:rule="!self.metadata.name.matches('^ev-[0-9]+$')",message="a Collector isn't named like an entry of the agent's ledger, such as ev-3: the outputs of the agent's tool calls are stored with their entry as their source, and deleting a Collector deletes the evidence whose source is its name"

// Collector installs one collector, a source of evidence, from its package. It is cluster-scoped, and installed means enabled: deleting the Collector removes the collector,
// and the evidence that it delivered.
//
// A Collector is named with a DNS-1123 label, because playbooks name the collectors that they read,
// and with at most 44 characters, because the operator names the Service of the collector
// vexplain-collector-<name>. That name is a DNS-1035 label, and so is the first label of the
// collector's TLS server name, and a label has 63 characters at most, which leaves 44 for the name.
// It isn't defaults, namespaced or namespaced-defaults: the operator grants the collector the
// permissions that it declares through objects named vexplain-collector-<name> too, and the
// install's ceilings and their defaults take those names. Nor is it named like an entry of the agent's ledger,
// such as ev-3: the outputs of the agent's tool calls are stored with their entry as their source.
// The status shows the digest that runs, what the collector describes itself as, and whether it works.
type Collector struct {
	metav1.TypeMeta `json:",inline"`

	// metadata is a standard object metadata
	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// spec defines which package the Collector installs, and its settings
	// +required
	Spec CollectorSpec `json:"spec"`

	// status defines the observed state of Collector
	// +optional
	Status CollectorStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// CollectorList contains a list of Collector
type CollectorList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []Collector `json:"items"`
}

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(SchemeGroupVersion, &Collector{}, &CollectorList{})
		return nil
	})
}
