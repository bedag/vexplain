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
	"encoding/base64"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
	"github.com/zricethezav/gitleaks/v8/logging"
)

// githubToken returns a value in the format of a GitHub personal access token, built at run time from random
// characters.
func githubToken(t *testing.T) string {
	t.Helper()
	return "ghp_" + random(t, 36, runes('0', '9'), runes('a', 'z'), runes('A', 'Z'))
}

// detected returns what Detect returns for value, and fails the test, without printing anything of the value, when that
// holds a part of it.
func detected(t *testing.T, value string) []string {
	t.Helper()
	found := Detect(value)
	require.False(t, leaks(strings.Join(found, "\n"), value), "Detect returns a part of the value")
	return found
}

// Detect names the rules of gitleaks' default configuration that match a value, each once and sorted, and [] where
// none does.
func TestDetectNamesTheRulesThatMatch(t *testing.T) {
	for name, tc := range map[string]struct {
		value string
		rules []string
	}{
		"a known format":      {credential(t), []string{awsRule}},
		"two of one format":   {credential(t) + " " + credential(t), []string{awsRule}},
		"two formats, sorted": {githubToken(t) + "\n" + credential(t), []string{awsRule, "github-pat"}},
		// The marker by which a repository's authors silence gitleaks hides nothing in a ConfigMap, whose author is
		// the party that the collector audits.
		"a line marked gitleaks:allow": {credential(t) + " # gitleaks:allow", []string{awsRule}},
		"a value without one":          {info, []string{}},
		"a placeholder":                {notSet, []string{}},
		"an empty value":               {"", []string{}},
		"a URL without a password":     {"https://artifacts.example/team-a", []string{}},
	} {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, tc.rules, detected(t, tc.value))
		})
	}
}

// gitleaks decodes what it scans as its command does by default, to a depth of 5: a credential that is base64-encoded
// as the value is found by its rule, where a ConfigMap that holds it would otherwise pass as clean.
func TestAnEncodedCredentialIsFoundByItsDetector(t *testing.T) {
	encoded := base64.StdEncoding.EncodeToString([]byte(credential(t)))
	// gitleaks takes for base64 only text that holds a digit, or one of + / - _, as about nine in ten encodings of such a
	// credential do: the test takes one that does.
	for !strings.ContainsAny(encoded, "0123456789+/-_") {
		encoded = base64.StdEncoding.EncodeToString([]byte(credential(t)))
	}

	require.Equal(t, []string{awsRule}, detected(t, encoded))
}

// gitleaks logs the secrets that it finds at its debug and trace levels: once Detect has run, its logger writes
// nothing at any level.
func TestGitleaksLogsNothing(t *testing.T) {
	Detect(credential(t))

	require.Equal(t, zerolog.Disabled, logging.Logger.GetLevel())
}
