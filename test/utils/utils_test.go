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

package utils

import (
	"os/exec"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRunStdoutReturnsStdoutOnly(t *testing.T) {
	out, err := RunStdout(exec.Command("sh", "-c", "echo warning >&2; echo data"))
	require.NoError(t, err)
	require.Equal(t, "data\n", out)
}

func TestRunStdoutFailureCarriesStderr(t *testing.T) {
	_, err := RunStdout(exec.Command("sh", "-c", "echo broken >&2; exit 1"))
	require.ErrorContains(t, err, "broken")
}
