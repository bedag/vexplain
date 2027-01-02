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

package rules

import (
	apiservercel "k8s.io/apiserver/pkg/cel"
	"k8s.io/apiserver/pkg/cel/common"
	"k8s.io/apiserver/pkg/cel/environment"
)

// base is Kubernetes' CEL environment. A rule compiles in its StoredExpressions environment, which has every library
// of the Kubernetes version that vexplain is built with, so that a rule that compiled once still compiles after an
// upgrade.
var base = environment.MustBaseEnvSet(environment.DefaultCompatibilityVersion())

// RefType is a Kubernetes object as the hub names it, in a record's subject and resources.
var RefType = ObjectType("vexplain.Ref", map[string]*apiservercel.DeclType{
	"cluster":   apiservercel.StringType,
	"group":     apiservercel.StringType,
	"kind":      apiservercel.StringType,
	"namespace": apiservercel.StringType,
	"name":      apiservercel.StringType,
})

// envelopeType is meta.<input>: the envelope of the input's record, which vexplain fills, without its data.
var envelopeType = ObjectType("vexplain.Envelope", map[string]*apiservercel.DeclType{
	"source":          apiservercel.StringType,
	"time":            apiservercel.TimestampType,
	"coveragePercent": apiservercel.IntType,
	"subject":         RefType,
	"resources":       apiservercel.NewListType(RefType, -1),
})

// ObjectType declares an object of the fields, each optional. An expression that reads another field doesn't compile.
func ObjectType(name string, fields map[string]*apiservercel.DeclType) *apiservercel.DeclType {
	declared := make(map[string]*apiservercel.DeclField, len(fields))
	for field, t := range fields {
		declared[field] = apiservercel.NewDeclField(field, t, false, nil, nil)
	}
	return apiservercel.NewObjectType(name, declared)
}

// typeOf gives the type that schema declares, its objects named after name, and the schema that binds a value of
// that type. Without a schema, or with one that gives CEL no type, such as {}, a value is dyn and binds as JSON
// decoded it.
func typeOf(schema common.Schema, name string) (*apiservercel.DeclType, common.Schema) {
	if t := common.SchemaDeclType(schema, false); t != nil {
		return t.MaybeAssignTypeName(name), schema
	}
	return apiservercel.DynType, nil
}
