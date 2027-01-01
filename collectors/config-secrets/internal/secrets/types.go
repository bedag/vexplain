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

package secrets

import _ "embed"

// Type is the type of the collector's records, about a ConfigMap: what it found in the ConfigMap's keys.
const Type = "ch.bedag.vexplain.config-secrets.v1"

// typeSchema is the JSON Schema of Type's data, which the collector declares.
//
//go:embed schema/ch.bedag.vexplain.config-secrets.v1.json
var typeSchema []byte

// How a workload's pods read a key of a ConfigMap. More values may follow.
const (
	// ViaEnv is an environment variable that takes the key's value.
	ViaEnv = "env"
	// ViaEnvFrom is a container's envFrom, which takes every key.
	ViaEnvFrom = "envFrom"
	// ViaVolume is a ConfigMap volume, or a projected volume's ConfigMap, that mounts the key.
	ViaVolume = "volume"
)

// ConfigSecrets is the data of a record of Type. The JSON is the contract with the rules that read it: every field is
// written, and a list without entries is [], never null.
type ConfigSecrets struct {
	// Keys are the suspicious keys alone, sorted by key.
	Keys []SuspiciousKey `json:"keys"`
}

// SuspiciousKey is a key of the ConfigMap, of data or of binaryData, whose value matched a detector or whose name
// looks like a credential's. It never holds the value, a part of it or a hash of it.
type SuspiciousKey struct {
	Key string `json:"key"`
	// Detectors are the IDs of gitleaks' rules that matched the value, read with the key as an assignment, key=value,
	// sorted. They can change with gitleaks' version.
	Detectors []string `json:"detectors"`
	// SuspiciousName says that the key's name alone looks like a credential's.
	SuspiciousName bool `json:"suspiciousName"`
	// ReadBy are the workloads that read the key, sorted by group, kind and name.
	ReadBy []Reader `json:"readBy"`
}

// Reader is a workload in the ConfigMap's namespace whose pods read a key: one of the kinds that the built-in
// collectors name, or a pod whose controller is of another kind, named itself.
type Reader struct {
	// Group is the workload's API group, "" for the core group.
	Group string `json:"group"`
	Kind  string `json:"kind"`
	// Namespace is the ConfigMap's, which the workload lies in.
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	// Via says how its pods read the key: ViaEnv, ViaEnvFrom or ViaVolume, sorted.
	Via []string `json:"via"`
}
