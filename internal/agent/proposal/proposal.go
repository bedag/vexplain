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

// Package proposal holds what an agent submits at the end of a run, a proposal or no verdict, as the JSON of the tools
// submit_proposal and submit_no_verdict, and the JSON Schemas of their arguments. The ledger, the check of a proposal
// and the tools share them.
package proposal

import "encoding/json"

// Claim is a statement of a submission, with the IDs of the ledger's entries that it rests on.
type Claim struct {
	Text        string   `json:"text"`
	EvidenceIDs []string `json:"evidenceIDs"`
}

// Proposal is what submit_proposal takes: an outcome, and what it rests on.
type Proposal struct {
	Outcome     string            `json:"outcome"`
	Message     string            `json:"message"`
	Summary     string            `json:"summary"`
	Claims      []Claim           `json:"claims"`
	Remediation string            `json:"remediation,omitempty"`
	Properties  map[string]string `json:"properties,omitempty"`
}

// NoVerdict is what submit_no_verdict takes, and how a run ends without a proposal. Reason is vexplain's, such as a
// second rejection of a proposal, and never the agent's: its schema leaves it out.
type NoVerdict struct {
	Reason          string   `json:"reason,omitempty"`
	Message         string   `json:"message"`
	Claims          []Claim  `json:"claims,omitempty"`
	MissingEvidence []string `json:"missingEvidence,omitempty"`
}

// claimsSchema bounds a submission's claims: at most 32, each of 1-1024 characters citing at most 32 entries.
const claimsSchema = `{
  "type": "array",
  "maxItems": 32,
  "items": {
    "type": "object",
    "required": ["text", "evidenceIDs"],
    "additionalProperties": false,
    "properties": {
      "text": {"type": "string", "minLength": 1, "maxLength": 1024},
      "evidenceIDs": {
        "type": "array", "maxItems": 32,
        "items": {"type": "string", "maxLength": 16, "pattern": "^ev-[1-9][0-9]*$"}
      }
    }
  }
}`

const schema = `{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "required": ["outcome", "message", "summary", "claims"],
  "additionalProperties": false,
  "properties": {
    "outcome": {"type": "string", "enum": ["Pass", "Fail", "Warn", "Skip"]},
    "message": {"type": "string", "minLength": 1, "maxLength": 256},
    "summary": {"type": "string", "minLength": 1, "maxLength": 2048},
    "claims": ` + claimsSchema + `,
    "remediation": {"type": "string", "minLength": 1, "maxLength": 2048},
    "properties": {
      "type": "object", "maxProperties": 16,
      "propertyNames": {"maxLength": 63, "pattern": "^[A-Za-z0-9]([-A-Za-z0-9_.]*[A-Za-z0-9])?$"},
      "additionalProperties": {"type": "string", "maxLength": 1024}
    }
  }
}`

// Every bound of the two schemas is at most the Assessment's status's, which records what a run submitted. The claims
// of no verdict have no place in that status, and stay in the ledger with the bounds of a proposal's.
const noVerdictSchema = `{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "required": ["message"],
  "additionalProperties": false,
  "properties": {
    "message": {"type": "string", "minLength": 1, "maxLength": 256},
    "claims": ` + claimsSchema + `,
    "missingEvidence": {"type": "array", "maxItems": 16, "items": {"type": "string", "minLength": 1, "maxLength": 512}}
  }
}`

// Schema returns the JSON Schema of submit_proposal's arguments.
func Schema() json.RawMessage { return json.RawMessage(schema) }

// NoVerdictSchema returns the JSON Schema of submit_no_verdict's arguments.
func NoVerdictSchema() json.RawMessage { return json.RawMessage(noVerdictSchema) }
