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

package mcpserver_test

import (
	"encoding/json"
	"regexp"
	"slices"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/require"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/bedag/vexplain/internal/agent/mcpserver"
	"github.com/bedag/vexplain/internal/agent/mcpserver/mcpservertest"
)

// absent is the name of nothing: whoever has the rights reads that there is no such object.
const absent = "absent"

// Whoever may not record a Verdict learns the right that they lack, vexplain's role for it, and what happens meanwhile.
func TestARefusalNamesTheRoleAndWhatHappensMeanwhile(t *testing.T) {
	s := persons(t, open)
	grant(t, user(t), lookupRights...)
	require.Equal(t, "You may not create verdicts.triage.vexplain.bedag.ch nor list verdicts.triage.vexplain.bedag.ch, "+
		"which recording a Verdict needs, so nobody was asked and nothing was written. vexplain's roles for it are "+
		"soc-decider (vexplain-soc-decider as vexplain installs it) and soc-reader (vexplain-hub-soc-reader as vexplain "+
		"installs it): ask whoever grants roles at your site. Until then, somebody who may decide has to record the "+
		"Verdict. The proposals that wait for one are in list_assessments with awaitingVerdict.",
		refused(t, s.Session(t, userOf(t)), recordVerdict, confirmPass()))
	require.Equal(t, "You may not get assessments.triage.vexplain.bedag.ch, which this tool reads. vexplain's role for it "+
		"is soc-reader (vexplain-hub-soc-reader as vexplain installs it): ask whoever grants roles at your site.",
		refused(t, s.Session(t, "nobody-"+flat(t)), getAssessment, map[string]any{argName: absent}))
}

// The roles that a refusal names are enough, as vexplain ships them: whoever gets them is not refused again.
func TestTheRolesThatARefusalNamesAreEnough(t *testing.T) {
	inNamespace := map[string]any{argName: absent, argNamespace: ownerTeam}
	for tool, args := range map[string]map[string]any{
		findCases:          {argValue: defaultCVE},
		getAssessment:      {argName: absent},
		listAssessments:    {},
		listVerdicts:       {},
		getLedger:          {argAssessment: absent, argAttempt: 1},
		getEvidence:        {argType: mcpservertest.SBOMType, argSubject: image("sha256:aa11")},
		getInvestigation:   inNamespace,
		startInvestigation: {argValue: defaultCVE, argNamespace: ownerTeam},
		stopInvestigation:  inNamespace,
		recordVerdict:      confirmPass(),
		withdrawVerdict:    {argName: absent},
		takeCase:           theInvestigation(),
	} {
		t.Run(tool, func(t *testing.T) {
			mcpserver.ShortenTheWait(t, 5*time.Millisecond)
			s := persons(t, interactive)
			handOut(t, s)
			person := s.Session(t, userOf(t))
			var roles []string
			for _, named := range regexp.MustCompile(`(soc-[a-z]+) \(vexplain-`).FindAllStringSubmatch(
				refused(t, person, tool, args), -1) {
				roles = append(roles, named[1])
			}
			require.NotEmpty(t, roles)
			for _, role := range roles {
				require.NoError(t, apiServer(t).Create(t.Context(), &rbacv1.ClusterRoleBinding{
					ObjectMeta: metav1.ObjectMeta{Name: role + "-" + flat(t)}, Subjects: []rbacv1.Subject{user(t)},
					RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: clusterRole, Name: role}}))
			}
			var text string
			require.Eventually(t, func() bool {
				text, _ = call(t, person, tool, args)
				return !regexp.MustCompile("^You may not").MatchString(text)
			}, wait, tick, "with %s: %s", roles, text)
		})
	}
}

// By what a tool says of itself, a client lets a read through and asks before a write. A new tool has to say it too.
func TestEachToolSaysWhetherItWrites(t *testing.T) {
	const (
		reads     = `{"readOnlyHint": true, "idempotentHint": false, "openWorldHint": false}`
		adds      = `{"readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": false}`
		takesAway = `{"readOnlyHint": false, "destructiveHint": true, "idempotentHint": false, "openWorldHint": false}`
	)
	of := map[string]string{fetchTool: `{"title": "Fetch", "readOnlyHint": true, "idempotentHint": true}`}
	for hints, tools := range map[string][]string{
		reads: {findCases, getAssessment, listAssessments, listVerdicts, getLedger, getEvidence, getInvestigation,
			getCase, queryEvidence, searchEvidence, readEvidence},
		adds:      {startInvestigation, recordVerdict, takeCase, submitProposal, submitNoVerdict},
		takesAway: {stopInvestigation, withdrawVerdict, returnCase},
	} {
		for _, tool := range tools {
			of[tool] = hints
		}
	}
	forwarder := &forwards{offers: map[string][]string{mcpservertest.Default().Profile.Name: {fetchTool}},
		hints: &mcp.ToolAnnotations{Title: "Fetch", ReadOnlyHint: true, IdempotentHint: true}}
	through := func(c *mcpservertest.Setup) {
		previous := c.Options
		c.Options = func(o *mcpserver.Options) { previous(o); o.Forwarder = forwarder }
	}
	person, runner := persons(t, interactive, through), persons(t, through)
	for name, session := range map[string]*mcp.ClientSession{
		"a person": person.Session(t, userOf(t)), "a runner": runner.Session(t, mcpservertest.BuiltinRunner)} {
		t.Run(name, func(t *testing.T) {
			listed, err := session.ListTools(t.Context(), nil)
			require.NoError(t, err)
			require.True(t, slices.ContainsFunc(listed.Tools, func(tool *mcp.Tool) bool { return tool.Name == fetchTool }))
			for _, tool := range listed.Tools {
				require.Contains(t, of, tool.Name, "a tool that this test doesn't know")
				hints, err := json.Marshal(tool.Annotations)
				require.NoError(t, err)
				require.JSONEq(t, of[tool.Name], string(hints), tool.Name)
			}
		})
	}
}
