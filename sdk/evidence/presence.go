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

package evidence

import (
	"encoding/json"

	"k8s.io/apimachinery/pkg/runtime/schema"
)

// TypePresence is the type of the presence of an image: it is about an Image, and its resources are the workloads
// that run it.
const TypePresence = "ch.bedag.vexplain.presence.v1"

const groupApps = "apps"

// KindImage is the kind of an image, keyed by the digest of what runs, which is the same in every cluster.
var KindImage = schema.GroupKind{Group: "vexplain.bedag.ch", Kind: "Image"}

// WorkloadKinds are the kinds of workload that the built-in collectors name. A pod whose controller is of another
// kind is named itself.
var WorkloadKinds = []schema.GroupKind{
	{Group: groupApps, Kind: "Deployment"}, {Group: groupApps, Kind: "StatefulSet"}, {Group: groupApps, Kind: "DaemonSet"},
	{Group: "batch", Kind: "CronJob"}, {Group: "batch", Kind: "Job"}, {Kind: "Pod"},
}

// The data of the built-in types, as Go types. Their JSON is the contract with every collector, whatever language
// it is written in: the names are lower camel case, and the schema in schemas/ describes the same shape. A field is
// required, and so always written, when a rule needs it to make sense of the data. Some required strings can be
// empty where Kubernetes uses the empty string itself: the core API group, and the namespace of an object that has
// none. The other fields are optional, and left out when empty.

// KeyValue is one label or one annotation.
type KeyValue struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// The values of Presence.DigestKind. More values may follow.
const (
	// DigestKindRepoDigest is a digest that a registry can serve.
	DigestKindRepoDigest = "RepoDigest"
	// DigestKindImageID is the digest of an image's configuration, which no registry can serve.
	DigestKindImageID = "ImageID"
	// DigestKindReference is the DigestKind of an image that has no digest, which no registry can serve.
	DigestKindReference = "Reference"
)

// Presence is the data of a presence record (TypePresence): one reported image digest, and every workload in
// vexplain's scope that runs it. The record's resources name the workloads: the first 4096 by kind, namespace and
// name, while Workloads lists all.
type Presence struct {
	// DigestKind is RepoDigest, a digest that a registry can serve, ImageID, which none can, or Reference, for an
	// image that has no digest: its subject is the SHA-256 of the image reference, and Repositories holds the
	// reference.
	DigestKind   string   `json:"digestKind"`
	Repositories []string `json:"repositories,omitempty"`
	// References are the images as the pods write them, name and tag without the digest, sorted and each once.
	References []string `json:"references,omitempty"`
	// Workloads is every workload in vexplain's scope that runs the digest. One whose pods have finished can be
	// listed too. It is written as [] when it is empty, never as null.
	Workloads []PresenceWorkload `json:"workloads"`
}

// MarshalJSON writes an empty Workloads as [], where a nil slice would be written as null, which the schema
// refuses.
func (p Presence) MarshalJSON() ([]byte, error) {
	type plain Presence
	if p.Workloads == nil {
		p.Workloads = []PresenceWorkload{}
	}
	return json.Marshal(plain(p))
}

// PresenceWorkload is a workload that runs the digest.
type PresenceWorkload struct {
	// APIGroup is empty for the core group, such as for a bare Pod.
	APIGroup  string `json:"apiGroup"`
	Kind      string `json:"kind"`
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	UID       string `json:"uid"`
	// Pods are the pods of the workload that run or ran the digest, or that name the image where DigestKind is
	// Reference. Finished ones can count too, and one that is gone may still be listed. Of a CronJob, a finished pod
	// that is older than the last one with all its images doesn't count. At most 16 are listed, among them one of each
	// platform that the workload runs on, and more only where it runs on more than 16 platforms.
	Pods []PresencePod `json:"pods,omitempty"`
	// Labels are the workload's labels that the owner attribution allows, and no others: those of its
	// own object for a Deployment, a StatefulSet, a DaemonSet, a CronJob or a Job, and those of its
	// pods for any other workload, such as a bare pod or one of a custom controller.
	Labels []KeyValue `json:"labels,omitempty"`
	// NamespaceLabels are the namespace's labels that the owner attribution allows, and no others.
	NamespaceLabels []KeyValue `json:"namespaceLabels,omitempty"`
	// NamespaceAnnotations are the namespace's annotations that the owner attribution allows, and
	// no others.
	NamespaceAnnotations []KeyValue `json:"namespaceAnnotations,omitempty"`
}

// PresencePod is a pod that runs the digest.
type PresencePod struct {
	Name string `json:"name"`
	// Node is the node that the pod runs on.
	Node string `json:"node,omitempty"`
	// Platform is the platform of the node, as os/arch[/variant].
	Platform string `json:"platform,omitempty"`
	// Containers are the containers of the pod that run the digest, at most 32.
	Containers []PresenceContainer `json:"containers,omitempty"`
}

// PresenceContainer is a container of a pod that runs the digest.
type PresenceContainer struct {
	Name string `json:"name"`
	// Kind is Container, InitContainer, or Sidecar: an init container with restartPolicy Always. More values may
	// follow.
	Kind string `json:"kind"`
}
