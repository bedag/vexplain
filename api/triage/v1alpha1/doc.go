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

// Package v1alpha1 contains the API types of the triage group: the triage plane's records, which the hub keeps as
// CRDs. An Investigation asks the agent to judge the open cases of a playbook, an Assessment holds the agent's work on
// one case, and a Verdict is a person's decision about the Assessments that it selects.
// +kubebuilder:object:generate=true
// +groupName=triage.vexplain.bedag.ch
package v1alpha1
