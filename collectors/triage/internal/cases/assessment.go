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

// Package cases builds the triage record of one subject from the hub's Assessments.
package cases

import (
	"encoding/json"
	"fmt"

	"github.com/bedag/vexplain/sdk/collector"
)

// Assessment is what the collector reads of an Assessment. A collector doesn't import the operator's module, so
// Decode picks these fields out of the object's JSON and leaves the rest.
type Assessment struct {
	Name       string
	Deleting   bool
	Playbook   string
	Subject    collector.Ref
	FindingKey map[string]string
	// Ready is the reason of the Ready condition, and ReadyMessage its message.
	Ready        string
	ReadyMessage string
	InForce      Condition
	Proposal     *Decision
	NoVerdict    *NoVerdict
	Verdict      *Verdict
}

// Condition is the status and the reason of one condition.
type Condition struct{ Status, Reason string }

// Decision is the agent's proposal.
type Decision struct {
	Outcome    string
	Message    string
	Properties map[string]string
}

// NoVerdict is why a run ended without a proposal.
type NoVerdict struct{ Reason, Message string }

// Verdict is the person's decision that counts for an Assessment.
type Verdict struct {
	Name       string
	Outcome    string
	Message    string
	Properties map[string]string
}

type wireDecision struct {
	Outcome    string            `json:"outcome"`
	Message    string            `json:"message"`
	Properties map[string]string `json:"properties"`
}

type wire struct {
	Metadata struct {
		Name              string  `json:"name"`
		DeletionTimestamp *string `json:"deletionTimestamp"`
	} `json:"metadata"`
	Spec struct {
		PlaybookRef struct {
			Name string `json:"name"`
		} `json:"playbookRef"`
		Subject struct {
			Group     string  `json:"group"`
			Kind      string  `json:"kind"`
			Cluster   *string `json:"cluster"`
			Namespace *string `json:"namespace"`
			Name      string  `json:"name"`
		} `json:"subject"`
		FindingKey map[string]string `json:"findingKey"`
	} `json:"spec"`
	Status struct {
		Conditions []struct {
			Type    string `json:"type"`
			Status  string `json:"status"`
			Reason  string `json:"reason"`
			Message string `json:"message"`
		} `json:"conditions"`
		Proposal  *wireDecision `json:"proposal"`
		NoVerdict *struct {
			Reason  string `json:"reason"`
			Message string `json:"message"`
		} `json:"noVerdict"`
		Verdict *struct {
			Name string `json:"name"`
			wireDecision
		} `json:"verdict"`
	} `json:"status"`
}

// Decode reads an Assessment from its JSON.
func Decode(data []byte) (Assessment, error) {
	var w wire
	if err := json.Unmarshal(data, &w); err != nil {
		return Assessment{}, fmt.Errorf("decoding an Assessment: %w", err)
	}
	s := w.Spec.Subject
	a := Assessment{
		Name:     w.Metadata.Name,
		Deleting: w.Metadata.DeletionTimestamp != nil,
		Playbook: w.Spec.PlaybookRef.Name,
		Subject: collector.Ref{
			Cluster: deref(s.Cluster), Group: s.Group, Kind: s.Kind, Namespace: deref(s.Namespace), Name: s.Name,
		},
		FindingKey: w.Spec.FindingKey,
	}
	for _, c := range w.Status.Conditions {
		switch c.Type {
		case "Ready":
			a.Ready, a.ReadyMessage = c.Reason, c.Message
		case "InForce":
			a.InForce = Condition{Status: c.Status, Reason: c.Reason}
		}
	}
	if p := w.Status.Proposal; p != nil {
		a.Proposal = &Decision{Outcome: p.Outcome, Message: p.Message, Properties: p.Properties}
	}
	if n := w.Status.NoVerdict; n != nil {
		a.NoVerdict = &NoVerdict{Reason: n.Reason, Message: n.Message}
	}
	if v := w.Status.Verdict; v != nil {
		a.Verdict = &Verdict{Name: v.Name, Outcome: v.Outcome, Message: v.Message, Properties: v.Properties}
	}
	return a, nil
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
