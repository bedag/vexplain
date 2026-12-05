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

package secrets

import (
	"slices"
	"sync"

	"github.com/rs/zerolog"
	"github.com/zricethezav/gitleaks/v8/detect"
	"github.com/zricethezav/gitleaks/v8/logging"
)

// decodeDepth is how many times gitleaks decodes what it scans and scans again, as its command does by default: a
// credential that is base64-, hex- or percent-encoded is found too, where a ConfigMap holding it would otherwise pass
// as clean.
const decodeDepth = 5

// detector is gitleaks' detector with its default configuration. It is built once, and never while another is: the
// build reads the configuration through viper's global instance.
var detector = sync.OnceValue(func() *detect.Detector {
	// gitleaks logs what it finds at its debug and trace levels: its logger writes nothing, at any level.
	logging.Logger = zerolog.Nop()
	d, err := detect.NewDetectorDefaultConfig()
	if err != nil {
		// The configuration is gitleaks' own, built into the binary: it holds no value of a ConfigMap.
		panic("gitleaks' default configuration doesn't load: " + err.Error())
	}
	d.MaxDecodeDepth = decodeDepth
	// A gitleaks:allow on a line keeps gitleaks from reporting what it finds there, which suits a repository whose
	// authors review the marker. In a ConfigMap, the author is the party that the collector audits, and nobody reviews
	// the marker: it hides nothing.
	d.IgnoreGitleaksAllow = true
	return d
})

// Detect returns the IDs of the rules of gitleaks' default configuration that match value, sorted and each once, and []
// when none does. It returns nothing of the value, and keeps nothing of it: gitleaks' findings, which hold the part
// that matched, go no further than here.
func Detect(value string) []string {
	findings := detector().DetectString(value)
	ids := make([]string, 0, len(findings))
	for _, finding := range findings {
		ids = append(ids, finding.RuleID)
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}
