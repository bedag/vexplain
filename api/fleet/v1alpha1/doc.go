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

// Package v1alpha1 contains LedgerEntry and CollectorHeartbeat of the fleet group. Its aggregated API server serves
// them, so no CRD exists for them, and the server's strategies enforce the bounds that the comments state.
// +kubebuilder:object:generate=true
// +kubebuilder:skip
// +k8s:openapi-gen=true
// +k8s:openapi-model-package=ch.bedag.vexplain.fleet.v1alpha1
// +groupName=fleet.vexplain.bedag.ch
package v1alpha1
