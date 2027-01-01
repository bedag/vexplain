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

// TypeSBOM is the type of an image's package inventory: it is about an Image, and holds the union of what the
// platforms that run it hold.
const TypeSBOM = "ch.bedag.vexplain.sbom.v1"

// SBOM is the data of an sbom record (TypeSBOM): the packages of an image over every platform that ran it at the
// scan. A vulnerability matcher reads it, and so do the rules that join a finding to its package by the package's ID.
// What the record's coverage measures is its producer's: for vexplain's scanner, the share of the image's program
// files (ELF) that its packages own, 100 without any.
type SBOM struct {
	// Packages is the union of the platforms' packages by ID, written as [] when there are none.
	Packages []SBOMPackage `json:"packages"`
	// Platforms holds each platform that ran the image at the scan, scanned or not, written as [] when none did.
	Platforms []SBOMPlatform `json:"platforms"`
}

// MarshalJSON writes empty Packages and Platforms as [], where a nil slice would be written as null, which the
// schema refuses.
func (s SBOM) MarshalJSON() ([]byte, error) {
	type plain SBOM
	if s.Packages == nil {
		s.Packages = []SBOMPackage{}
	}
	if s.Platforms == nil {
		s.Platforms = []SBOMPlatform{}
	}
	return json.Marshal(plain(s))
}

// SBOMPlatform is what the scan found for one platform that ran the image.
type SBOMPlatform struct {
	// Platform is os/arch[/variant].
	Platform string `json:"platform"`
	// Digest is the platform manifest's. It is left out for a platform that wasn't scanned.
	Digest string `json:"digest,omitempty"`
	// CoveragePercent is 0 for a platform that couldn't be scanned.
	CoveragePercent int32 `json:"coveragePercent"`
	// Failure says why the platform wasn't scanned, such as NoMatchingPlatform.
	Failure string `json:"failure,omitempty"`
	// Distro is the distribution of the platform. It is left out when the producer found none.
	Distro *Distro `json:"distro,omitempty"`
	// Producer is what made the platform's inventory.
	Producer *Producer `json:"producer,omitempty"`
	// CatalogerFailures lists the producer's catalogers that failed, whose packages the inventory may lack, each
	// with the package types that it catalogs, so that a rule can hold only the findings of those types. A failure
	// without package types means that they are unknown.
	CatalogerFailures []CatalogerFailure `json:"catalogerFailures,omitempty"`
	// Document is the producer's SBOM document, which a vulnerability matcher reads as it is, so that it matches all
	// that the document holds. It is nil when the producer has none, and a matcher then reads the packages.
	Document *SBOMDocument `json:"document,omitempty"`
}

// CatalogerFailure is a producer's cataloger that failed, with the package types that it catalogs.
type CatalogerFailure struct {
	// Cataloger is the cataloger's name.
	Cataloger string `json:"cataloger"`
	// PackageTypes are the types of the packages that the cataloger finds, as SBOMPackage.Type names them.
	// It is left out when the producer doesn't know them.
	PackageTypes []string `json:"packageTypes,omitempty"`
}

// The formats of an SBOM document, in Syft's names. Grype reads all three. More values may follow.
const (
	SBOMFormatSyftJSON      = "syft-json"
	SBOMFormatCycloneDXJSON = "cyclonedx-json"
	SBOMFormatSPDXJSON      = "spdx-json"
)

// SBOMDocument is an SBOM document in a standard format, as its producer wrote it.
type SBOMDocument struct {
	// Format is the document's format: SBOMFormatSyftJSON, SBOMFormatCycloneDXJSON or SBOMFormatSPDXJSON. More
	// values may follow.
	Format string `json:"format"`
	// Content is the document itself, a JSON object.
	Content json.RawMessage `json:"content"`
}

// Distro is a distribution, as its os-release file names it. A vulnerability matcher picks the
// distribution's advisories by it.
type Distro struct {
	// ID is os-release's ID, such as debian or alpine.
	ID string `json:"id"`
	// Version is os-release's VERSION_ID, such as 12 or 3.22.2. A rolling distribution has none.
	Version string `json:"version,omitempty"`
	// Codename is os-release's VERSION_CODENAME, such as bookworm, which names a release that has no
	// version, such as Debian's testing.
	Codename string `json:"codename,omitempty"`
	// IDLike is os-release's ID_LIKE: the distributions that this one derives from, such as debian
	// for an ID that a matcher doesn't know.
	IDLike []string `json:"idLike,omitempty"`
}

// SBOMPackage is one package of an SBOM.
type SBOMPackage struct {
	// ID is the package's ID, unique within the SBOM. A match names its package by it.
	ID   string `json:"id"`
	Name string `json:"name"`
	// Version is left out for a package that has none.
	Version string `json:"version,omitempty"`
	// Type is the producer's type of the package, such as deb, rpm, apk, go-module or java-archive.
	Type string `json:"type"`
	// PURL is the package URL, with the qualifiers that the producer wrote. An OS package's purl names
	// its source package in the qualifier upstream and its distribution in distro, as Syft writes
	// them: a distribution tracks many vulnerabilities by the source package.
	PURL string `json:"purl,omitempty"`
	// CPEs are the package's CPEs, in the producer's order.
	CPEs []string `json:"cpes,omitempty"`
	// ModularityLabel is an RPM's modularity label, name:stream:version:context, such as
	// nodejs:20:8090020240101000000:a1b2c3d4: the module stream that the RPM comes from. It is "" for an RPM of no
	// module stream, and nil when the producer doesn't know. An RPM-based distribution publishes advisories per
	// module stream, and a matcher that doesn't know a package's stream applies those of every stream to it.
	ModularityLabel *string `json:"modularityLabel,omitempty"`
	// Platforms are the platforms that the package was found on, sorted.
	Platforms []string `json:"platforms"`
}

// Producer is what made an SBOM, such as Syft at its version.
type Producer struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}
