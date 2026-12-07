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

package cases

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"k8s.io/apimachinery/pkg/types"
)

// Handle returns the handle of one hand-out of a case: its Assessment's name, the first eight hex digits of the
// Assessment's UID without its dashes, and the attempt, each after a dot. The UID keeps the handle of a deleted
// Assessment from naming one that is created again under its name.
func Handle(assessment string, uid types.UID, attempt int32) string {
	short := strings.ToLower(strings.ReplaceAll(string(uid), "-", ""))
	return assessment + "." + short[:min(len(short), uidDigits)] + "." + strconv.FormatInt(int64(attempt), 10)
}

// uidDigits is how many hex digits of the Assessment's UID a handle holds.
const uidDigits = 8

// uidPart matches a handle's part of the UID, as Handle writes it.
var uidPart = regexp.MustCompile(`^[0-9a-f]{8}$`)

// ParseHandle returns the Assessment's name, the part of its UID and the attempt of a handle. It parses from the right,
// since a name may hold dots. The UID's part is eight hex digits, and the attempt a positive number, written as Handle
// writes them, and nothing follows the attempt.
func ParseHandle(handle string) (assessment, uid string, attempt int32, err error) {
	rest, text, found := cutLast(handle)
	if !found {
		return "", "", 0, fmt.Errorf("the handle %q holds no assessment, UID and attempt", handle)
	}
	assessment, uid, found = cutLast(rest)
	if !found || assessment == "" || !uidPart.MatchString(uid) {
		return "", "", 0, fmt.Errorf("the handle %q holds no assessment and eight hex digits of its UID", handle)
	}
	n, err := strconv.ParseInt(text, 10, 32)
	if err != nil || n < 1 || strconv.FormatInt(n, 10) != text {
		return "", "", 0, fmt.Errorf("the handle %q holds no attempt, a positive number, after its last dot", handle)
	}
	return assessment, uid, int32(n), nil
}

// cutLast cuts s at its last dot.
func cutLast(s string) (before, after string, found bool) {
	i := strings.LastIndexByte(s, '.')
	if i < 0 {
		return s, "", false
	}
	return s[:i], s[i+1:], true
}
