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
	"strconv"
	"strings"
)

// Handle returns the handle of one hand-out of a case: its Assessment's name, a dot and the attempt.
func Handle(assessment string, attempt int32) string {
	return assessment + "." + strconv.FormatInt(int64(attempt), 10)
}

// ParseHandle returns the Assessment's name and the attempt of a handle. The attempt is a positive number, written as
// Handle writes it, and nothing follows it.
func ParseHandle(handle string) (assessment string, attempt int32, err error) {
	i := strings.LastIndexByte(handle, '.')
	if i <= 0 {
		return "", 0, fmt.Errorf("the handle %q holds no assessment and attempt", handle)
	}
	assessment, text := handle[:i], handle[i+1:]
	n, err := strconv.ParseInt(text, 10, 32)
	if err != nil || n < 1 || strconv.FormatInt(n, 10) != text {
		return "", 0, fmt.Errorf("the handle %q holds no attempt, a positive number, after its last dot", handle)
	}
	return assessment, int32(n), nil
}
