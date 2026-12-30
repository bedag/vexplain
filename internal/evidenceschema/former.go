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

package evidenceschema

// currentTypes gives, for each former name of a built-in type, the name of now. The types are listed one by one, since
// a rule by prefix would rename types that others make.
var currentTypes = map[string]string{
	"ch.bedag.vexplain.config-secrets.v1alpha1":         "ch.bedag.vexplain.config-secrets.v1",
	"ch.bedag.vexplain.exposure.v1alpha1":               "ch.bedag.vexplain.exposure.v1",
	"ch.bedag.vexplain.presence.v1alpha1":               "ch.bedag.vexplain.presence.v1",
	"ch.bedag.vexplain.sbom.v1alpha1":                   "ch.bedag.vexplain.sbom.v1",
	"ch.bedag.vexplain.scanner.image-contents.v1alpha1": "ch.bedag.vexplain.scanner.image-contents.v1",
	"ch.bedag.vexplain.vulnerable-packages.v1alpha1":    "ch.bedag.vexplain.vulnerable-packages.v1",
}

// CurrentType returns the name of now for a former name of a type, and any other name as it is.
func CurrentType(name string) string {
	if current, ok := currentTypes[name]; ok {
		return current
	}
	return name
}

// FormerType returns the former name of a type that was renamed, and any other name as it is.
func FormerType(name string) string {
	for former, current := range currentTypes {
		if current == name {
			return former
		}
	}
	return name
}
