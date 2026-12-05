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

package evidence

import (
	"context"
	"errors"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
)

// Unserved is a Reader that serves no type. vexplain-mcp reads through it until the hub's catalog and records are
// read, so a case is served only for a playbook that names no evidence.
type Unserved struct{}

var _ Reader = Unserved{}

// Records is an error for every type: a hub that holds no record would answer with none, and Unserved reads no hub.
func (Unserved) Records(context.Context, string, fleetv1alpha1.ObjectRef) ([]Record, error) {
	return nil, errors.New("no evidence is served")
}

// Type says of every type that nothing produces it.
func (Unserved) Type(string) (Type, bool) { return Type{}, false }
