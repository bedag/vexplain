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

package mcpserver

import (
	"cmp"
	"encoding/json"
	"maps"
	"slices"

	"k8s.io/utils/ptr"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
)

const (
	// maxMessages is the most messages that a group or a case shows, and maxValues the most values of a property.
	maxMessages, maxValues = 3, 5
	// maxDetails is the most bytes of JSON that the texts of one group or case take, the names of its properties among
	// them, so that one with long texts leaves room for what comes after it.
	maxDetails = 4000
	// ofMessage is where texts counts messages. No property has that name.
	ofMessage = ""
)

// texts counts results by the texts that rules, records and people wrote into them: how many hold each message, and by
// property each value.
type texts map[string]map[string]int

// add counts the texts of r.
func (t texts) add(r fleetv1alpha1.Result) {
	if m := ptr.Deref(r.Message, ""); m != "" {
		t.count(ofMessage, m, 1)
	}
	for property, value := range r.Properties {
		t.count(property, value, 1)
	}
}

// join adds what o counted.
func (t texts) join(o texts) {
	for of, counts := range o {
		for text, n := range counts {
			t.count(of, text, n)
		}
	}
}

func (t texts) count(of, text string, n int) {
	if t[of] == nil {
		t[of] = map[string]int{}
	}
	t[of][text] += n
}

// details are the texts that a group shows, the most common first, and how many more there are. Rules are those that the
// group names, whose descriptions show with its texts.
type details struct {
	Messages       any `json:"messages,omitempty"`
	MessagesLeft   int `json:"messagesLeft,omitempty"`
	Properties     any `json:"properties,omitempty"`
	PropertiesLeft any `json:"propertiesLeft,omitempty"`
	// PropertyNamesLeft counts the properties that there was no room to name.
	PropertyNamesLeft int `json:"propertyNamesLeft,omitempty"`
	rules             []string
}

// detail returns d. A group embeds its details, so it is how one takes them out of an answer that they don't fit.
func (d *details) detail() *details { return d }

// details returns the texts to show, in at most limit bytes of JSON, as others shows what others wrote.
func (t texts) details(limit int, others func(any) any) *details {
	common := func(of string, most int) (kept []string, left int) {
		all := slices.SortedFunc(maps.Keys(t[of]), func(a, b string) int {
			return cmp.Or(cmp.Compare(t[of][b], t[of][a]), cmp.Compare(a, b))
		})
		for _, text := range all[:min(len(all), most)] {
			raw, _ := json.Marshal(text)
			if len(raw)+1 > limit {
				break
			}
			limit -= len(raw) + 1
			kept = append(kept, text)
		}
		return kept, len(all) - len(kept)
	}
	d := &details{}
	messages, left := common(ofMessage, maxMessages)
	if d.MessagesLeft = left; len(messages) > 0 {
		d.Messages = others(messages)
	}
	properties, more := map[string][]string{}, map[string]int{}
	for _, property := range slices.Sorted(maps.Keys(t)) {
		if property == ofMessage {
			continue
		}
		// A name stands beside its values, beside the count of those left, or both, and takes its room each time.
		name, _ := json.Marshal(property)
		counted := len(name) + len(`:999999,`)
		if counted > limit {
			d.PropertyNamesLeft++
			continue
		}
		limit -= counted
		before := limit
		limit -= len(name) + len(`:[],`)
		values, left := common(property, maxValues)
		if len(values) > 0 {
			properties[property] = values
		} else {
			limit = before
		}
		if left > 0 {
			more[property] = left
		} else {
			limit += counted
		}
	}
	if len(properties) > 0 {
		d.Properties = others(properties)
	}
	if len(more) > 0 {
		d.PropertiesLeft = others(more)
	}
	return d
}

// into writes d into a case's results, whose property values it stands in for, and returns the bytes of JSON that it
// takes.
func (d *details) into(results map[string]any) int {
	results["propertyValues"] = d.Properties
	if d.Properties == nil {
		results["propertyValues"] = map[string]any{}
	}
	if d.PropertiesLeft != nil {
		results["propertyValuesLeft"] = d.PropertiesLeft
	}
	if d.PropertyNamesLeft > 0 {
		results["propertyNamesLeft"] = d.PropertyNamesLeft
	}
	if d.Messages != nil {
		results["messages"] = d.Messages
	}
	if d.MessagesLeft > 0 {
		results["messagesLeft"] = d.MessagesLeft
	}
	raw, _ := json.Marshal(d)
	return len(raw)
}

// groupDetails returns the texts that a group of find_cases shows, with the rules that it names: the one that settled
// its cases, "" for none, and those that rated its results.
func (t texts) groupDetails(rule string) *details {
	d := t.details(maxDetails, func(v any) any { return quote(v) })
	d.rules = slices.Sorted(maps.Keys(t[fleetv1alpha1.PropertyUrgencyRule]))
	if rule != "" {
		d.rules = append(d.rules, rule)
	}
	return d
}
