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
	"testing"

	"github.com/stretchr/testify/require"
)

// A key's name is suspicious when one of its words, or two neighbours joined, names a credential: the words are split
// at _, - and ., and where the case changes into a word, and compared lowercased. A word that merely holds such a name,
// as author holds auth, isn't one.
func TestSuspiciousName(t *testing.T) {
	for key, suspicious := range map[string]bool{
		"DB_PASSWORD":   true,
		"api-token":     true,
		"apiKey":        true,
		"client.secret": true,
		"privateKey":    true,
		// An acronym ends where a word starts, and a digit too.
		"AWSSecretKey": true,
		"oauth2Token":  true,
		// Neighbours joined: pass and word.
		"pass_word":      true,
		"basic.auth":     true,
		dbPass:           true,
		"ssh-passphrase": true,
		"log_level":      false,
		"cache_key":      false,
		"author":         false,
		"tokenizer":      false,
	} {
		require.Equal(t, suspicious, SuspiciousName(key), key)
	}
}
