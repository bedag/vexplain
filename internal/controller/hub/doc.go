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

// Package hub runs the engine in the hub controller: it watches the hub's evidence metadata-only and the collectors'
// heartbeats, reads each record with Get, and stores results, all through the hub API server.
package hub

// The hub's manager gets and patches the hub's two APIServices alone, so that the right lands in manager-hub and a
// spoke's manager holds none on them. internal/setup sets their caBundle.
// +kubebuilder:rbac:groups=apiregistration.k8s.io,resources=apiservices,verbs=get;patch,resourceNames=v1alpha1.fleet.vexplain.bedag.ch;v1beta1.fleet.vexplain.bedag.ch
