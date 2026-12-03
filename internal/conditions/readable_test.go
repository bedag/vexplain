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

package conditions_test

import (
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
)

// The kinds that people can read: every CRD takes a category, so that one kubectl get lists them.

// categoryEveryKind is the category of every kind of vexplain.
const categoryEveryKind = "vexplain"

// column is what a test checks of a list column: its name, the JSONPath that it reads, and its priority, 1 for a
// column that kubectl shows only with -o wide.
type column struct {
	name, path string
	priority   int32
}

// columnsOf returns the list columns of a version of a CRD, in order.
func columnsOf(version apiextensionsv1.CustomResourceDefinitionVersion) []column {
	columns := make([]column, 0, len(version.AdditionalPrinterColumns))
	for _, c := range version.AdditionalPrinterColumns {
		columns = append(columns, column{name: c.Name, path: c.JSONPath, priority: c.Priority})
	}
	return columns
}

func TestEveryCRDTakesTheCategoryVexplain(t *testing.T) {
	for name, crd := range readCRDs(t) {
		categories := crd.Spec.Names.Categories
		require.Contains(t, categories, categoryEveryKind, "%s: kubectl get vexplain lists every kind", name)
		require.NotContains(t, categories, "all", "%s: kubectl get all stays as it is", name)
	}
}

// Most clusters run one platform, so a column of platforms says little, and shows only with -o wide.
func TestEveryPlatformColumnShowsOnlyWithWide(t *testing.T) {
	for name, crd := range readCRDs(t) {
		for _, version := range crd.Spec.Versions {
			for _, c := range columnsOf(version) {
				if strings.Contains(strings.ToLower(c.name+c.path), "platform") {
					require.Equal(t, int32(1), c.priority, "%s %s: the column %s", name, version.Name, c.name)
				}
			}
		}
	}
}

// A column whose path names no field of the schema shows nothing, whatever the object holds.
func TestEveryColumnReadsAFieldOfItsSchema(t *testing.T) {
	for name, crd := range readCRDs(t) {
		for _, version := range crd.Spec.Versions {
			for _, c := range columnsOf(version) {
				require.True(t, readsAField(version.Schema.OpenAPIV3Schema, c.path),
					"%s %s: the column %s reads %s, which the schema lacks", name, version.Name, c.name, c.path)
			}
		}
	}
}

// selector matches what a JSONPath selects of a list, such as [*] or [?(@.type=="Ready")].
var selector = regexp.MustCompile(`\[[^\]]*\]`)

// readsAField reports whether a column's JSONPath names a field of the schema: each of its steps a property, and
// each step that selects from a list a list. The schema of a CRD says nothing of metadata but that it is an object,
// so a path into metadata names a field of the standard object metadata.
func readsAField(schema *apiextensionsv1.JSONSchemaProps, path string) bool {
	if strings.HasPrefix(path, ".metadata.") {
		return true
	}
	steps := strings.Split(strings.TrimPrefix(selector.ReplaceAllString(path, "[]"), "."), ".")
	at := schema
	for _, step := range steps {
		field, list := strings.CutSuffix(step, "[]")
		next, ok := at.Properties[field]
		if !ok {
			return false
		}
		at = &next
		if list {
			if at.Type != "array" || at.Items == nil || at.Items.Schema == nil {
				return false
			}
			at = at.Items.Schema
		}
	}
	return true
}
