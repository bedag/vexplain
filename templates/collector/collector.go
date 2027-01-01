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

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/utils/ptr"

	"github.com/bedag/vexplain/sdk/collector"
)

const (
	// recordType is the type of the records that this collector produces. It is named in reverse-DNS by whoever
	// defines it, which is you: use a domain of your own, and a version. Its number counts the type's schemas: it
	// changes when a rule that reads the type would break.
	recordType = "com.example.hello.v1alpha1"
	// defaultGreeting and defaultNamespace are what the collector says, and about which Namespace, when its
	// settings don't say otherwise.
	defaultGreeting  = "Hello"
	defaultNamespace = "team-a"
)

// helloSchema is the JSON Schema of the data of a hello record. Whoever writes a rule about the type reads it, and
// the conformance suite checks every record against it. Say in each description what the field means.
const helloSchema = `{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["greeting"],
  "properties": {
    "greeting": {
      "description": "What the collector says about the namespace.",
      "type": "string",
      "minLength": 1
    }
  }
}`

// settingsSchema is the JSON Schema of the collector's settings, which the admin who installs the collector writes
// in the spec of its Collector. The SDK checks every setting against it before the collector sees it. The schema
// stands alone: it refers to nothing outside itself.
const settingsSchema = `{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "greeting": {
      "description": "What the collector says. It is Hello when the settings don't say.",
      "type": "string",
      "minLength": 1,
      "maxLength": 64
    },
    "namespace": {
      "description": "The Namespace that the collector greets. It is team-a when the settings don't say.",
      "type": "string",
      "maxLength": 63,
      "pattern": "^[a-z0-9]([-a-z0-9]*[a-z0-9])?$"
    }
  }
}`

// version is the version of the collector, which GetInfo reports and the Collector's status shows. The build sets
// it: see the Makefile.
var version = "0.1.0"

// settings are the collector's settings, as the schema above describes them.
type settings struct {
	Greeting  string `json:"greeting"`
	Namespace string `json:"namespace"`
}

// helloData is the data of a hello record, as helloSchema describes it.
type helloData struct {
	Greeting string `json:"greeting"`
}

// hello is the collector. Every collector implements collector.Collector, which describes it: Info and
// Capabilities. One that streams records also implements collector.Watcher, as this one does. One with operations
// would implement collector.Invoker, one with schedules collector.Firer, one with feeds of its own
// collector.Feeder, and one that checks its settings beyond their schema collector.SettingsValidator.
type hello struct{}

func (h *hello) Info() collector.Info {
	return collector.Info{Name: "hello", Version: version}
}

// Capabilities say what the collector does. The SDK reads them once, when it starts, and holds the collector to
// them: it refuses to start a collector whose capabilities contradict themselves, and it ends a stream that sends
// a record of a type that they don't list.
func (h *hello) Capabilities() collector.Capabilities {
	return collector.Capabilities{
		// Roles say where the collector runs: in a cluster, next to its workloads (the spoke), or on the hub.
		Roles: []collector.Role{collector.RoleSpoke},
		// Produces lists the types of records. Each has the kinds that its records are about (Subjects), the
		// schema of its data, and, when its records go stale, a MaxAge. The kinds of the objects that a record
		// names besides its subject go in Resources.
		Produces: []collector.EvidenceType{{
			Type:     recordType,
			Subjects: []schema.GroupKind{{Kind: "Namespace"}},
			Schema:   []byte(helloSchema),
		}},
		Watches: true,
		// Permissions list what the collector needs from the Kubernetes API, as RBAC rules. This one needs none.
		SettingsSchema: []byte(settingsSchema),
	}
}

// Watch sends the collector's records, and then each change, until ctx ends. Every Watch has a stream of its own,
// and starts with the current records, so that vexplain can reconnect at any time.
func (h *hello) Watch(ctx context.Context, req collector.WatchRequest, sink collector.Sink) error {
	var s settings
	if err := json.Unmarshal(req.Settings, &s); err != nil {
		return fmt.Errorf("reading the settings: %w", err)
	}
	if s.Greeting == "" {
		s.Greeting = defaultGreeting
	}
	if s.Namespace == "" {
		s.Namespace = defaultNamespace
	}
	data, err := json.Marshal(helloData{Greeting: s.Greeting})
	if err != nil {
		return err
	}

	// A record is the current state of one fact: its type, about one subject, from this collector. The subject is
	// of a kind that the type declares, and a newer record of the same type and subject replaces it.
	greeting := collector.Record{
		Type:    recordType,
		Subject: collector.Ref{Kind: "Namespace", Name: s.Namespace},
		Time:    time.Now(),
		// The coverage says how much of the subject the collector looked at, as a percentage that the type's
		// documentation explains. This collector looks at all of what it says something about.
		CoveragePercent: ptr.To[int32](100),
		Data:            data,
	}

	// The records that exist now go first, each with Put, and Synced ends them. Only a stream that got this far
	// is complete, so vexplain takes nothing of it before.
	if err := sink.Put(greeting); err != nil {
		return err
	}
	if err := sink.Synced(); err != nil {
		return err
	}

	// Changes come after Synced: Put for a record that is new or changed, and Delete for one that is gone. The
	// SDK sends a bookmark now and then to say that the stream is alive. This collector has nothing to watch, so
	// it waits until vexplain ends the stream.
	<-ctx.Done()
	return ctx.Err()
}
