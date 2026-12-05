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

package v1alpha1_test

import (
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/utils/ptr"

	v1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
)

// hexDigest is the form of a digest: 40 hex digits.
var hexDigest = regexp.MustCompile(`^[0-9a-f]{40}$`)

// The fields of the key of the design's findings.
const (
	vulnerabilityID = "vulnerabilityID"
	packageID       = "packageID"
	libbrotli       = "pkg:deb/debian/libbrotli1@1.0.9"
)

// The case of the design's examples.
var (
	image   = v1alpha1.Subject{Group: "vexplain.bedag.ch", Kind: "Image", Name: "sha256:aa11"}
	finding = map[string]string{vulnerabilityID: "CVE-2026-0001", packageID: libbrotli}
)

func TestACasesNameIsAStableDigestOfItsIdentity(t *testing.T) {
	name := v1alpha1.CaseName("container-cves", image, finding)
	digest := v1alpha1.CaseDigest("container-cves", image, finding)

	require.Equal(t, name, v1alpha1.CaseName("container-cves", image, map[string]string{
		packageID: libbrotli, vulnerabilityID: "CVE-2026-0001"}))
	require.True(t, strings.HasPrefix(name, "container-cves-"), name)
	require.True(t, strings.HasSuffix(name, digest), name)
	require.Regexp(t, hexDigest, digest)

	require.NotEqual(t, name, v1alpha1.CaseName("other-cves", image, finding), "another playbook")
	require.NotEqual(t, digest, v1alpha1.CaseDigest("other-cves", image, finding), "another playbook")
	swapped := map[string]string{vulnerabilityID: finding[packageID], packageID: finding[vulnerabilityID]}
	require.NotEqual(t, name, v1alpha1.CaseName("container-cves", image, swapped), "the values swapped")
	require.Equal(t, v1alpha1.CaseName("container-cves", image, nil), v1alpha1.CaseName("container-cves", image, map[string]string{}),
		"an empty key is no key")

	require.Empty(t, validation.IsDNS1123Subdomain(v1alpha1.CaseName(strings.Repeat("a", 63), image, finding)))
}

func TestALabelValueThatDoesntFitIsDigested(t *testing.T) {
	require.Equal(t, "CVE-2026-0001", v1alpha1.LabelValue("CVE-2026-0001"))
	digested := v1alpha1.LabelValue(libbrotli)
	require.Regexp(t, hexDigest, digested)
	require.Equal(t, digested, v1alpha1.LabelValue(libbrotli))
	require.Empty(t, v1alpha1.LabelValue(""))
	require.Regexp(t, hexDigest, v1alpha1.LabelValue(strings.Repeat("a", 64)), "too long")
}

func TestAnEmptyClusterOrNamespaceIsAbsent(t *testing.T) {
	empty := image
	empty.Cluster, empty.Namespace = ptr.To(""), ptr.To("")
	require.Equal(t, v1alpha1.CaseDigest("container-cves", image, finding), v1alpha1.CaseDigest("container-cves", empty, finding))

	inCluster := image
	inCluster.Cluster = ptr.To("cluster-a")
	require.NotEqual(t, v1alpha1.CaseDigest("container-cves", image, finding),
		v1alpha1.CaseDigest("container-cves", inCluster, finding))
}

// The digest of the design's case is pinned, since it names every Assessment: a change of its JSON would rename them
// all, and every case would be judged again.
func TestTheDigestOfTheDesignsCaseIsPinned(t *testing.T) {
	require.Equal(t, "6c2b6f733da58c763a0800b02ea38d25bc85e270", v1alpha1.CaseDigest("container-cves", image, finding))
}
