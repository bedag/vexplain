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
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bedag/vexplain/sdk/evidence"
)

const fixedVersion = "2.37"

func TestVulnerablePackagesPassTheirSchema(t *testing.T) {
	epss := int32(973)
	data := evidence.VulnerablePackages{Vulnerabilities: []evidence.Match{{
		ID: "CVE-2026-1/p1", Title: "CVE-2026-1 in libc 2.36", VulnerabilityID: "CVE-2026-1", PackageID: "p1",
		PackageName: "libc", PackageVersion: "2.36", PackageType: "deb", Severity: "High", FixState: "fixed",
		FixedVersions: []string{fixedVersion}, FixTarget: fixedVersion, UpdateTarget: fixedVersion,
		Aliases:        []string{"GHSA-aaaa"},
		References:     []string{"https://advisories.example/CVE-2026-1"},
		KnownExploited: true, KnownExploitedSince: "2026-10-27", EPSSPermille: &epss, EPSSDate: "2026-12-01",
		CVSS: []evidence.CVSS{{Version: "3.1", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}},
	}}}
	raw, err := json.Marshal(data)
	require.NoError(t, err)

	require.NoError(t, valid(t, compiled(t, evidence.TypeVulnerablePackages), raw))
}

func TestNoVulnerabilityIsAnEmptyArray(t *testing.T) {
	raw, err := json.Marshal(evidence.VulnerablePackages{})

	require.NoError(t, err)
	require.JSONEq(t, `{"vulnerabilities": []}`, string(raw))
	require.NoError(t, valid(t, compiled(t, evidence.TypeVulnerablePackages), raw))
}

func TestAMatchWithoutReferencesMarshalsNone(t *testing.T) {
	raw, err := json.Marshal(evidence.Match{})

	require.NoError(t, err)
	require.NotContains(t, string(raw), "references")
}

func TestVulnerablePackagesThatBreakTheSchemaAreRefused(t *testing.T) {
	schema := compiled(t, evidence.TypeVulnerablePackages)

	refs := func(list string) string {
		return `{"vulnerabilities": [{"vulnerabilityID": "CVE-1", "packageID": "p", "packageName": "n",
			"packageType": "deb", "severity": "High", "fixState": "", "knownExploited": false,
			"references": [` + list + `]}]}`
	}
	for name, data := range map[string]string{
		"null instead of a list": `{"vulnerabilities": null}`,
		"no list":                `{}`,
		"an http reference":      refs(`"http://advisories.example/1"`),
		"five references": refs(`"https://a.example/1","https://a.example/2","https://a.example/3",` +
			`"https://a.example/4","https://a.example/5"`),
		"an empty reference": refs(`""`),
		"a day that is no date": `{"vulnerabilities": [{"vulnerabilityID": "CVE-1", "packageID": "p", "packageName": "n",
			"packageType": "deb", "severity": "High", "fixState": "", "knownExploited": true,
			"knownExploitedSince": "last week"}]}`,
		"a match without a package": `{"vulnerabilities": [{"vulnerabilityID": "CVE-1", "packageName": "n",
			"packageType": "deb", "severity": "High", "fixState": "", "knownExploited": false}]}`,
	} {
		t.Run(name, func(t *testing.T) { require.Error(t, valid(t, schema, []byte(data))) })
	}
}
