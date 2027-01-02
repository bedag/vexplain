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

package conditions

import (
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// At returns the condition of conds of the type as its controller wrote it for the generation, or nil while it is
// missing or older.
func At(conds []metav1.Condition, conditionType string, generation int64) *metav1.Condition {
	if c := meta.FindStatusCondition(conds, conditionType); c != nil && c.ObservedGeneration == generation {
		return c
	}
	return nil
}
