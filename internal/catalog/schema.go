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

package catalog

import (
	"encoding/json"
	"slices"
	"strings"

	"k8s.io/apiserver/pkg/cel/common"
	"k8s.io/apiserver/pkg/cel/openapi"
	"k8s.io/kube-openapi/pkg/validation/spec"
)

// maxValues is the most JSON values that a schema with its refs inlined may hold: definitions that each name the next
// twice would otherwise double at every step, past any memory.
const maxValues = 1 << 16

// pointer unescapes a JSON Pointer's reference token.
var pointer = strings.NewReplacer("~1", "/", "~0", "~")

// Schema returns the JSON Schema raw as the CEL type of a rule's input: its local refs into $defs inlined, without
// $schema, $id and $defs, read as an OpenAPI schema. It is nil, which reads untyped, for a schema that refers outside
// itself, whose refs go round in a cycle or inline past maxValues values, or that doesn't read.
func Schema(raw []byte) common.Schema {
	doc, ok := standalone(raw)
	if !ok {
		return nil
	}
	data, err := json.Marshal(doc)
	if err != nil {
		return nil
	}
	s := new(spec.Schema)
	if json.Unmarshal(data, s) != nil {
		return nil
	}
	return &openapi.Schema{Schema: s}
}

// standalone returns the JSON Schema raw as the rules read it: its local refs inlined, without $schema, $id and $defs.
// False: it isn't a JSON object, or its refs don't inline.
func standalone(raw []byte) (any, bool) {
	var doc map[string]any
	if json.Unmarshal(raw, &doc) != nil {
		return nil, false
	}
	defs, _ := doc["$defs"].(map[string]any)
	in := inliner{defs: defs, left: maxValues}
	return in.inline(doc, nil)
}

// inliner inlines the local refs of a schema.
type inliner struct {
	defs map[string]any // the schema's $defs, by name
	left int            // how many more values it may give
}

// inline returns v with each local ref into the definitions replaced by the definition, itself inlined, beside the
// keywords of the ref's object, and without $schema, $id and $defs. False: past the values left, for a ref that names
// no definition, and for one whose definition is among those being inlined, path.
// shortcut: it reads every object as a schema, so a property, an enum value or a default named $ref, $id, $schema or $defs reads as the keyword; walk the schema's keywords alone when a type needs such a name
func (in *inliner) inline(v any, path []string) (any, bool) {
	if in.left--; in.left < 0 {
		return nil, false
	}
	switch v := v.(type) {
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			var ok bool
			if out[i], ok = in.inline(item, path); !ok {
				return nil, false
			}
		}
		return out, true
	case map[string]any:
		out := make(map[string]any, len(v))
		for key, value := range v {
			if key == "$schema" || key == "$id" || key == "$defs" || key == "$ref" {
				continue
			}
			var ok bool
			if out[key], ok = in.inline(value, path); !ok {
				return nil, false
			}
		}
		ref, isRef := v["$ref"].(string)
		if !isRef {
			return textual(out), true
		}
		name, local := strings.CutPrefix(ref, "#/$defs/")
		name = pointer.Replace(name)
		def, found := in.defs[name]
		if !local || !found || slices.Contains(path, name) {
			return nil, false
		}
		inlined, ok := in.inline(def, append(slices.Clip(path), name))
		object, isObject := inlined.(map[string]any)
		if !ok || !isObject {
			return nil, false
		}
		for key, value := range object {
			if _, set := out[key]; !set {
				out[key] = value
			}
		}
		return textual(out), true
	}
	return v, true
}

// textual gives a schema without a type whose enum lists texts alone the type string: JSON Schema needs none there, and
// Kubernetes' CEL drops a field without one, so that no rule could name it.
func textual(schema map[string]any) map[string]any {
	values, _ := schema["enum"].([]any)
	if schema["type"] == nil && len(values) > 0 &&
		!slices.ContainsFunc(values, func(v any) bool { _, text := v.(string); return !text }) {
		schema["type"] = "string"
	}
	return schema
}
