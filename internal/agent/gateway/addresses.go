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

package gateway

import (
	"encoding/json"
	"fmt"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
)

// Addresses returns every string value in the JSON of data, for the check that an address comes from the case. A key
// is no value, and data that is no JSON holds none.
func Addresses(data json.RawMessage) map[string]bool {
	held := map[string]bool{}
	var doc any
	if json.Unmarshal(data, &doc) == nil {
		collect(doc, held)
	}
	return held
}

// collect adds the string values of node to held.
func collect(node any, held map[string]bool) {
	switch n := node.(type) {
	case string:
		held[n] = true
	case []any:
		for _, element := range n {
			collect(element, held)
		}
	case map[string]any:
		for _, member := range n {
			collect(member, held)
		}
	}
}

// checkAddresses refuses a call of the tool whose argument that the MCPServer names as an address holds anything but
// an address of the case, character for character. An argument that the call leaves out sends the tool nowhere. One
// that is no string, such as a list, is refused: nobody says which of its parts the tool would follow.
func checkAddresses(server *configv1alpha1.MCPServer, tool string, arguments map[string]json.RawMessage,
	fromCase func(string) bool) error {
	for _, named := range server.Spec.AddressArguments {
		raw, given := arguments[named.Argument]
		if named.Tool != tool || !given || string(raw) == "null" {
			continue
		}
		var address string
		if err := json.Unmarshal(raw, &address); err != nil {
			return fmt.Errorf("the argument %s of %s holds an address, and is no string", named.Argument, tool)
		}
		if !fromCase(address) {
			return fmt.Errorf("the argument %s of %s holds an address that no evidence of the case holds: "+
				"a tool is sent only to an address that the case's finding or one of its records names", named.Argument, tool)
		}
	}
	return nil
}
