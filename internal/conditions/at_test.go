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

package conditions_test

import (
	"testing"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	"github.com/bedag/vexplain/internal/conditions"
)

func TestAt(t *testing.T) {
	other := ready(metav1.ConditionTrue, "Valid")
	other.Type = configv1beta1.ConditionTriageValid
	conds := []metav1.Condition{other, ready(metav1.ConditionFalse, "Invalid")}

	require.Nil(t, conditions.At(conds, configv1beta1.ConditionStalled, generation), "missing")
	require.Nil(t, conditions.At(conds, configv1beta1.ConditionReady, generation+1), "older than the object")
	require.Equal(t, &conds[1], conditions.At(conds, configv1beta1.ConditionReady, generation))
}
