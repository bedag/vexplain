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

package engine

import "k8s.io/apimachinery/pkg/runtime/schema"

// Read registers that the run of k read the records of evidenceType about name of kind, as a run registers each of its
// lookups.
func (e *Engine) Read(k Key, evidenceType string, kind schema.GroupKind, name string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.read(k, read{evidenceType: evidenceType, kind: kind, name: name})
}
