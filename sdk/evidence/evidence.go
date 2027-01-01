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

import (
	"regexp"
	"time"
)

// TypePattern is what the name of a type of evidence looks like, as a regular expression: reverse-DNS, and versioned,
// such as ch.bedag.vexplain.presence.v1 or com.example.hello.v2beta1. The version is a v and a number, and may go on
// with alpha or beta and a number. The number counts the type's schemas: it changes when a rule that reads the type
// would break, and not for a new optional field or a text. It is the pattern of Go's regexp and of a CRD's validation
// alike, so that the conformance suite, which checks the types that a collector produces, and whatever else checks the
// name of a type, such as a CRD's validation, use one text. A change to it changes what every collector may name its
// types.
const TypePattern = `^[a-z0-9-]+(\.[a-z0-9-]+)+\.v[0-9]+((alpha|beta)[0-9]+)?$`

// MaxAhead is how far ahead of a reader's clock a record of a type with a maximum age may be dated, since no two clocks
// agree. A record that is dated further ahead would stay current past that age: vexplain refuses it from the collector,
// and the hub reads one that it holds as out of date until its own clock is this close. Without a maximum age, a record
// may have any date. It is what Kerberos allows two clocks to differ by default.
const MaxAhead = 5 * time.Minute

var typePattern = regexp.MustCompile(TypePattern)

// ValidType reports whether s is a valid name for a type of evidence: it matches TypePattern.
func ValidType(s string) bool { return typePattern.MatchString(s) }
