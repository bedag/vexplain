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

import "encoding/json"

// TypeVulnerablePackages is the type of an image's vulnerable packages: it is about an Image, and holds the
// vulnerabilities of the packages of its SBOM, over every platform that the SBOM scanned.
const TypeVulnerablePackages = "ch.bedag.vexplain.vulnerable-packages.v1"

// VulnerablePackages is the data of a vulnerable-packages record (TypeVulnerablePackages). The record's coverage is
// the SBOM's: how much of the image the vulnerabilities were looked up in.
type VulnerablePackages struct {
	// Vulnerabilities is written as [] when the image has none, never as null: "no" is an answer.
	Vulnerabilities []Match `json:"vulnerabilities"`
}

// MarshalJSON writes empty Vulnerabilities as [], where a nil slice would be written as null, which the schema
// refuses.
func (v VulnerablePackages) MarshalJSON() ([]byte, error) {
	type plain VulnerablePackages
	if v.Vulnerabilities == nil {
		v.Vulnerabilities = []Match{}
	}
	return json.Marshal(plain(v))
}

// Match is one vulnerability in one package. The strings are the source's own.
type Match struct {
	// ID identifies the match: <vulnerabilityID>/<packageID>. It is left out where it would be too long.
	ID string `json:"id,omitempty"`
	// Title is what the match is, in a line: <vulnerabilityID> in <packageName> <packageVersion>.
	Title string `json:"title,omitempty"`
	// VulnerabilityID is the CVE where one exists, and else the ID of the advisory.
	VulnerabilityID string `json:"vulnerabilityID"`
	// PackageID is the ID of the package in the SBOM that the match was made from, which is how a rule finds what the
	// scan knows about the package. It changes with the package's version and its place in the image, and can change
	// with the scanner's version, so it names no package across images or scans.
	PackageID   string `json:"packageID"`
	PackageName string `json:"packageName"`
	// PackageVersion is left out for a package that has none.
	PackageVersion string `json:"packageVersion,omitempty"`
	// PackageType is the producer's type of the package, such as deb, rpm or go-module.
	PackageType string `json:"packageType"`
	// Severity is the source's, such as Critical, High, Medium, Low, Negligible or Unknown.
	Severity string `json:"severity"`
	// FixState is the source's, such as fixed, not-fixed, wont-fix or unknown. It is empty when the
	// source says nothing.
	FixState      string   `json:"fixState"`
	FixedVersions []string `json:"fixedVersions,omitempty"`
	// FixTarget is the lowest of the fixed versions that is above the installed one, compared as the package's own
	// version scheme orders them. It is left out where no scheme or no such version is known, and is at most 128
	// characters: a version is never cut.
	FixTarget string `json:"fixTarget,omitempty"`
	// UpdateTarget is the highest FixTarget of the package's matches in the image: the version that an update of
	// the package goes to, which fixes all of them that have a fix.
	UpdateTarget string `json:"updateTarget,omitempty"`
	// Aliases are the IDs of the related vulnerabilities, such as the GHSA ID of a CVE: at most 8, sorted, and never
	// the match's own ID.
	Aliases []string `json:"aliases,omitempty"`
	// References are the pages that the vulnerability's sources name as their own, such as the page of the
	// distribution's security tracker: each an https URL of at most 2048 bytes, each once, at most 4, sorted. With
	// more, the match's own source's page stays.
	References []string `json:"references,omitempty"`
	// KnownExploited is true when the source lists the vulnerability as known to be exploited.
	KnownExploited bool `json:"knownExploited"`
	// KnownExploitedSince is the day on which the source listed the vulnerability as known to be exploited, such as
	// 2026-10-27. It is left out where the source names no day.
	KnownExploitedSince string `json:"knownExploitedSince,omitempty"`
	// EPSSPermille is the source's EPSS score of the vulnerability, the probability that it is exploited in the
	// next 30 days, in per mille: floor(score x 1000), 0 to 1000. It is left out where the source has none.
	EPSSPermille *int32 `json:"epssPermille,omitempty"`
	// EPSSDate is the date of the score, as the source writes it. It is left out with the score.
	EPSSDate string `json:"epssDate,omitempty"`
	// CVSS holds the vulnerability's CVSS vectors, and is left out where vexplain knows none.
	CVSS []CVSS `json:"cvss,omitempty"`
}

// CVSS is one score of a vulnerability, as the vector that it is calculated from.
type CVSS struct {
	// Version is the version of CVSS, such as 3.1.
	Version string `json:"version"`
	Vector  string `json:"vector"`
}
