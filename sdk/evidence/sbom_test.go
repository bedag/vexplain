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

package evidence_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bedag/vexplain/sdk/evidence"
)

const (
	amd64 = "linux/amd64"
	arm64 = "linux/arm64"
)

func TestAnSBOMOfTwoPlatformsPassesItsSchema(t *testing.T) {
	schema := compiled(t, evidence.TypeSBOM)
	digest := "sha256:" + "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
	data := evidence.SBOM{
		Packages: []evidence.SBOMPackage{
			{ID: "p1", Name: "libc", Version: "2.36", Type: "deb", Platforms: []string{amd64, arm64}},
			{ID: "p2", Name: "tool", Type: "apk", Platforms: []string{arm64}},
		},
		Platforms: []evidence.SBOMPlatform{
			{
				Platform: amd64, Digest: digest, CoveragePercent: 95,
				Distro:   &evidence.Distro{ID: "debian", Version: "12"},
				Producer: &evidence.Producer{Name: "syft", Version: "1.0.0"},
				CatalogerFailures: []evidence.CatalogerFailure{
					{Cataloger: "java-archive-cataloger", PackageTypes: []string{"java-archive"}},
				},
				Document: &evidence.SBOMDocument{Format: evidence.SBOMFormatSyftJSON, Content: json.RawMessage(`{}`)},
			},
			{Platform: "linux/s390x", Failure: "NoMatchingPlatform"},
		},
	}
	raw, err := json.Marshal(data)
	require.NoError(t, err)

	require.NoError(t, valid(t, schema, raw))
}

func TestAnSBOMWithoutPackagesIsAnEmptyArray(t *testing.T) {
	raw, err := json.Marshal(evidence.SBOM{})

	require.NoError(t, err)
	require.JSONEq(t, `{"packages": [], "platforms": []}`, string(raw))
	require.NoError(t, valid(t, compiled(t, evidence.TypeSBOM), raw))
}

// Each platform's document is a detail, which only a matcher reads, so the triage plane reads an SBOM without its
// documents: the platforms' items are the platform, whose document holds the mark, and nothing else does.
func TestEachPlatformsDocumentIsADetail(t *testing.T) {
	raw, ok := evidence.Schema(evidence.TypeSBOM)
	require.True(t, ok)
	type object = map[string]any
	var schema struct {
		Properties struct {
			Platforms struct {
				Items object `json:"items"`
			} `json:"platforms"`
		} `json:"properties"`
		Defs struct {
			Platform struct {
				Properties struct {
					Document object `json:"document"`
				} `json:"properties"`
			} `json:"platform"`
		} `json:"$defs"`
	}
	require.NoError(t, json.Unmarshal(raw, &schema))

	require.Equal(t, object{"$ref": "#/$defs/platform"}, schema.Properties.Platforms.Items)
	require.Equal(t, object{"$ref": "#/$defs/document", "x-vexplain-detail": true},
		schema.Defs.Platform.Properties.Document)
	require.Equal(t, 1, strings.Count(string(raw), `"x-vexplain-detail"`))
}

func TestSBOMDataThatBreaksTheSchemaIsRefused(t *testing.T) {
	schema := compiled(t, evidence.TypeSBOM)

	for name, data := range map[string]string{
		"a package without platforms": `{"packages": [{"id": "p", "name": "n", "type": "deb"}], "platforms": []}`,
		"a platform of one part":      `{"packages": [], "platforms": [{"platform": "linux", "coveragePercent": 0}]}`,
		"a platform without coverage": `{"packages": [], "platforms": [{"platform": "linux/amd64"}]}`,
	} {
		t.Run(name, func(t *testing.T) { require.Error(t, valid(t, schema, []byte(data))) })
	}
}
