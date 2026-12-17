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

package registry

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/duration"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"k8s.io/utils/ptr"
)

// EvidenceForm returns what is wrong with how a record of either group holds its data: exactly one of data and
// binaryData, and binaryData exactly with the encoding gzip. The servers never decode binaryData.
func EvidenceForm(data runtime.RawExtension, binaryData []byte, encoding *string) field.ErrorList {
	var errs field.ErrorList
	switch hasData, hasBinary := len(data.Raw) > 0, len(binaryData) > 0; {
	case hasData && hasBinary:
		errs = append(errs, field.Forbidden(field.NewPath("binaryData"), "a record holds data or binaryData, never both"))
	case !hasData && !hasBinary:
		errs = append(errs, field.Required(field.NewPath("data"), "a record holds data or binaryData"))
	}
	switch hasBinary, path := len(binaryData) > 0, field.NewPath("dataContentEncoding"); {
	case hasBinary && encoding == nil:
		errs = append(errs, field.Required(path, "binaryData is gzipped: set gzip"))
	case !hasBinary && encoding != nil:
		errs = append(errs, field.Forbidden(path, "only binaryData has an encoding"))
	}
	return errs
}

// EvidenceIdentity returns what is wrong with a record's name and labels of either group: the name is the given one,
// and each derived label is present with its value, where other labels are free.
func EvidenceIdentity(name, want string, labels, derived map[string]string) field.ErrorList {
	var errs field.ErrorList
	if name != want {
		errs = append(errs, field.Invalid(field.NewPath("metadata", "name"), name,
			"must be "+want+", as the record's type, subject, source and cluster give it"))
	}
	return append(errs, DerivedLabels(labels, derived, "record")...)
}

// DerivedLabels returns what is wrong with the labels of an object, which its kind calls what: each derived label is
// present with its value, where other labels are free.
func DerivedLabels(labels, derived map[string]string, what string) field.ErrorList {
	var errs field.ErrorList
	path := field.NewPath("metadata", "labels")
	for _, key := range slices.Sorted(maps.Keys(derived)) {
		detail := "must be " + derived[key] + ", as the " + what + "'s fields give it"
		switch value, ok := labels[key]; {
		case !ok:
			errs = append(errs, field.Required(path.Key(key), detail))
		case value != derived[key]:
			errs = append(errs, field.Invalid(path.Key(key), value, detail))
		}
	}
	return errs
}

// UnderivedLabels returns what is wrong with the labels of an object, which its kind calls what, that start with one of
// prefixes: each is forbidden unless derived holds it, so that a label that the object's fields give none can't make a
// reader list it under a value that its fields don't hold.
func UnderivedLabels(labels, derived map[string]string, what string, prefixes ...string) field.ErrorList {
	var errs field.ErrorList
	path := field.NewPath("metadata", "labels")
	for _, key := range slices.Sorted(maps.Keys(labels)) {
		_, given := derived[key]
		forbidden := slices.ContainsFunc(prefixes, func(p string) bool { return strings.HasPrefix(key, p) })
		if !given && forbidden {
			errs = append(errs, field.Forbidden(path.Key(key), "the "+what+"'s fields give no such label; remove it"))
		}
	}
	return errs
}

// SubjectCell writes a subject for a table, as Kind.group/namespace/name: without the group where it has none, and
// without the namespace where it has none.
func SubjectCell(group *string, kind string, namespace *string, name string) string {
	s := kind
	if g := ptr.Deref(group, ""); g != "" {
		s += "." + g
	}
	if ns := ptr.Deref(namespace, ""); ns != "" {
		s += "/" + ns
	}
	return s + "/" + name
}

// AgeCell writes how long before now t was.
func AgeCell(t, now time.Time) string { return duration.HumanDuration(now.Sub(t)) }

// CoverageCell writes a record's coverage as a percentage; nil without one.
func CoverageCell(percent *int32) any {
	if percent == nil {
		return nil
	}
	return fmt.Sprintf("%d%%", *percent)
}
