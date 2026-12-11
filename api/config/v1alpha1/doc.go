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

// The model package for openapi-gen is here, since it reads a package's markers from doc.go alone. Only the types that
// the hub's API server kinds hold, such as a heartbeat's declaration, carry +k8s:openapi-gen=true; the CRD kinds don't.
// +k8s:openapi-model-package=ch.bedag.vexplain.config.v1alpha1
package v1alpha1
