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
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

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

// errNoObject refuses arguments that are not one JSON object.
var errNoObject = errors.New("the arguments are not one JSON object")

// Object returns the members of raw, the arguments of a call, which must be one JSON object that names each member
// once: of a name that is there twice a decoder may take either, so what was checked of such arguments need not be
// what a server reads. No arguments at all are an object without members.
func Object(raw json.RawMessage) (map[string]json.RawMessage, error) {
	members := map[string]json.RawMessage{}
	if len(bytes.TrimSpace(raw)) == 0 {
		return members, nil
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if opening, err := decoder.Token(); err != nil || opening != json.Delim('{') {
		return nil, errNoObject
	}
	for decoder.More() {
		token, err := decoder.Token()
		name, isName := token.(string)
		if err != nil || !isName {
			return nil, errNoObject
		}
		if _, twice := members[name]; twice {
			return nil, fmt.Errorf("the arguments name %q more than once, and nobody knows which of the two a tool reads", name)
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, errNoObject
		}
		members[name] = value
	}
	// The object ends, and nothing follows it.
	if _, err := decoder.Token(); err != nil {
		return nil, errNoObject
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, errNoObject
	}
	return members, nil
}

// checkAddresses refuses a call of the tool whose argument that the MCPServer names as an address holds anything but
// an address of the case, character for character. An argument that the call leaves out sends the tool nowhere. One
// that is no string, such as a list, is refused: nobody says which of its parts the tool would follow. And so is a
// call with an argument whose name differs from an address argument's only in its letters' case: a server may read
// its arguments without regard to case, as one written with Go's encoding/json does, and would take the address
// from the name that wasn't checked.
func checkAddresses(server *configv1alpha1.MCPServer, tool string, arguments map[string]json.RawMessage,
	fromCase func(string) bool) error {
	for _, named := range server.Spec.AddressArguments {
		if named.Tool != tool {
			continue
		}
		for name := range arguments {
			if name != named.Argument && strings.EqualFold(name, named.Argument) {
				return fmt.Errorf("the argument %q of %s could be read as %s, which holds an address: write the name as %s",
					name, tool, named.Argument, named.Argument)
			}
		}
		raw, given := arguments[named.Argument]
		if !given {
			continue
		}
		// null decodes into a string without an error, as "", and is no address.
		var address string
		if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) || json.Unmarshal(raw, &address) != nil {
			return fmt.Errorf("the argument %s of %s holds an address, and is no string", named.Argument, tool)
		}
		if !fromCase(address) {
			return fmt.Errorf("the argument %s of %s holds an address that no evidence of the case holds: "+
				"a tool is sent only to an address that the case's finding or one of its records names", named.Argument, tool)
		}
		// The server gets the value that was checked, written anew, so that the two can't differ.
		checked, err := json.Marshal(address)
		if err != nil {
			return err
		}
		arguments[named.Argument] = checked
	}
	return nil
}
