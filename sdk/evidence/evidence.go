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

// Package evidence names the evidence that collectors and vexplain exchange, and later holds the data
// of the built-in types.
package evidence

import "regexp"

// TypeCollector is vexplain's own type: each Collector's declaration and heartbeat. No collector
// declares it.
const TypeCollector = "ch.bedag.vexplain.collector.v1alpha1"

// TypePattern is what the name of a type of evidence looks like, as a regular expression: reverse-DNS, and versioned,
// such as ch.bedag.vexplain.presence.v1alpha1 or com.example.hello.v2beta1. The version is a v and a number, and
// may go on with alpha or beta and a number. It is the pattern of Go's regexp and of a CRD's validation alike, so
// that the conformance suite, which checks the types that a collector produces, and whatever else checks the name
// of a type, such as a CRD's validation, use one text. A change to it changes what every collector may name its
// types.
const TypePattern = `^[a-z0-9-]+(\.[a-z0-9-]+)+\.v[0-9]+((alpha|beta)[0-9]+)?$`

var typePattern = regexp.MustCompile(TypePattern)

// ValidType reports whether s is a valid name for a type of evidence: it matches TypePattern.
func ValidType(s string) bool { return typePattern.MatchString(s) }
