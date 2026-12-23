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

package v1alpha1

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
)

// The labels of an Assessment, which a Verdict selects by.
const (
	// LabelPlaybook holds the name of the case's playbook.
	LabelPlaybook = "triage.vexplain.bedag.ch/playbook"
	// LabelOutcome holds the outcome of the proposal, or OutcomeLabelNoVerdict.
	LabelOutcome = "triage.vexplain.bedag.ch/outcome"
	// LabelSubject holds the subject's label value, as a Result's subject label does.
	LabelSubject = "triage.vexplain.bedag.ch/subject"
	// LabelCase holds the case's digest, CaseDigest.
	LabelCase = "triage.vexplain.bedag.ch/case"

	// OutcomeLabelNoVerdict is the value of LabelOutcome for an Assessment whose run ended without a proposal.
	OutcomeLabelNoVerdict = "NoVerdict"
)

// TriageType is the type of the evidence that the triage collector delivers: what the triage plane decides about each
// subject. A playbook's triage rule is the rule whose inputs read it.
const TriageType = "ch.bedag.vexplain.triage.v1alpha1"

// AnnotationAuthor holds who wrote an Investigation or a Verdict, as the API server's admission policy records it: who
// created an Investigation, and who last changed what a Verdict says. An object without it reads as unknown.
const AnnotationAuthor = "triage.vexplain.bedag.ch/author"

// The conditions of the triage plane's records besides kstatus's, and their reasons.
const (
	// ConditionInForce says whether something of an Assessment counts, and why.
	ConditionInForce = "InForce"

	// ReasonProposedFail is InForce's reason when the proposal is a fail and no Verdict selects the Assessment.
	ReasonProposedFail = "ProposedFail"
	// ReasonVerdict is InForce's reason when a Verdict decides the Assessment.
	ReasonVerdict = "Verdict"
	// ReasonAwaitingVerdict is InForce's reason when the proposal waits for a person: a pass, a skip or a warn.
	ReasonAwaitingVerdict = "AwaitingVerdict"
	// ReasonSuperseded is InForce's reason when the case's evidence is no longer what the Assessment was made on.
	ReasonSuperseded = "Superseded"
	// ReasonNoProposal is InForce's reason when the run ended without a proposal and no Verdict selects the
	// Assessment.
	ReasonNoProposal = "NoProposal"

	// ReasonQueued is the reason of an Assessment's Ready while its case waits for the agent.
	ReasonQueued = "Queued"
	// ReasonRunning is the reason of an Assessment's Ready while the agent works on its case.
	ReasonRunning = "Running"
	// ReasonJudged is the reason of an Assessment's Ready once its run ended.
	ReasonJudged = "Judged"

	// ReasonAgentDisabled is the reason of an Investigation's Ready while the agent is disabled.
	ReasonAgentDisabled = "AgentDisabled"
	// ReasonEvidenceTypeNotServed is the reason of an Investigation's Ready while a type of evidence that its playbook's
	// triage reads isn't served.
	ReasonEvidenceTypeNotServed = "EvidenceTypeNotServed"
	// ReasonTriageNotEnabled is the reason of an Investigation's Ready while its playbook has no triage section.
	ReasonTriageNotEnabled = "TriageNotEnabled"
)

// digestLength is the number of hex digits of a digest: short enough for a label value and a name.
const digestLength = 40

// digest returns the first digestLength hex digits of the SHA-256 of b.
func digest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])[:digestLength]
}

// CaseDigest returns the digest of the case of playbook on subject with findingKey: the first 40 hex digits of the
// SHA-256 of the JSON of the three. The JSON is canonical, since a struct's fields keep their order and a map's keys
// are sorted, so the same case always has the same digest. An empty findingKey is left out, as an absent one is, and so
// are an empty cluster and namespace, so that a subject from a reference that sets them to "" names the same case.
func CaseDigest(playbook string, subject Subject, findingKey map[string]string) string {
	if subject.Cluster != nil && *subject.Cluster == "" {
		subject.Cluster = nil
	}
	if subject.Namespace != nil && *subject.Namespace == "" {
		subject.Namespace = nil
	}
	b, _ := json.Marshal(struct { // strings, a subject of strings and a map of strings cannot fail to marshal
		Playbook   string            `json:"playbook"`
		Subject    Subject           `json:"subject"`
		FindingKey map[string]string `json:"findingKey,omitempty"`
	}{playbook, subject, findingKey})
	return digest(b)
}

// CaseName returns the name of the Assessment of the case: the playbook, a dash and CaseDigest.
func CaseName(playbook string, subject Subject, findingKey map[string]string) string {
	return playbook + "-" + CaseDigest(playbook, subject, findingKey)
}
