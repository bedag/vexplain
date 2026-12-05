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

import "embed"

//go:embed schemas/*.json
var schemas embed.FS

// schemaFiles are the files of the built-in types' schemas.
var schemaFiles = map[string]string{
	TypePresence:           "schemas/" + TypePresence + ".json",
	TypeExposure:           "schemas/" + TypeExposure + ".json",
	TypeSBOM:               "schemas/" + TypeSBOM + ".json",
	TypeVulnerablePackages: "schemas/" + TypeVulnerablePackages + ".json",
}

// Schema returns the JSON Schema of one of the built-in types' data, which a collector declares for the
// type. It returns false for any other type.
func Schema(evidenceType string) ([]byte, bool) {
	file, ok := schemaFiles[evidenceType]
	if !ok {
		return nil, false
	}
	schema, err := schemas.ReadFile(file)
	if err != nil {
		return nil, false
	}
	return schema, true
}
