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
	"strings"
	"unicode"
)

// credentialWords are the words of a key's name that name a credential, lowercased.
var credentialWords = map[string]bool{
	"password": true, "passwd": true, "pass": true, "passphrase": true, "pwd": true, "secret": true, "token": true,
	"apikey": true, "credential": true, "credentials": true, "privatekey": true, "accesskey": true, "auth": true,
}

// SuspiciousName says whether a key's name alone looks like a credential's: one of its words, lowercased, or two
// neighbours joined, is a word that names a credential, as in DB_PASSWORD, api-token, apiKey or client.secret. The
// words of a name are split at _, - and ., and where a word starts within a run of letters and digits: at an upper
// case letter after a lower case one or a digit, as in apiKey, and at the last upper case letter of an acronym that a
// word follows, as in AWSSecretKey.
func SuspiciousName(key string) bool {
	words := nameWords(key)
	for i, word := range words {
		if credentialWords[word] || (i > 0 && credentialWords[words[i-1]+word]) {
			return true
		}
	}
	return false
}

// nameWords returns the words of a key's name, lowercased.
func nameWords(key string) []string {
	var words []string
	for _, part := range strings.FieldsFunc(key, func(r rune) bool { return r == '_' || r == '-' || r == '.' }) {
		runes := []rune(part)
		start := 0
		for i := 1; i < len(runes); i++ {
			if !unicode.IsUpper(runes[i]) {
				continue
			}
			afterLower := unicode.IsLower(runes[i-1]) || unicode.IsDigit(runes[i-1])
			endsAcronym := unicode.IsUpper(runes[i-1]) && i+1 < len(runes) && unicode.IsLower(runes[i+1])
			if afterLower || endsAcronym {
				words = append(words, strings.ToLower(string(runes[start:i])))
				start = i
			}
		}
		words = append(words, strings.ToLower(string(runes[start:])))
	}
	return words
}
