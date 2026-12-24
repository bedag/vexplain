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
	"encoding/base64"
	"encoding/json"
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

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
	// soc-investigator alone grants both rights of a stop, so no second role is named.
	require.Equal(t, "You may not patch investigations.triage.vexplain.bedag.ch in team-a nor get "+
		"investigations.triage.vexplain.bedag.ch in team-a, which stopping an Investigation needs, so nobody was asked and "+
		"nothing was written. vexplain's role for it is soc-investigator (vexplain-soc-investigator as vexplain installs "+
		"it): ask whoever grants roles at your site.", refused(t, s.Session(t, "nobody-"+flat(t)), stopInvestigation,
		map[string]any{argName: absent, argNamespace: ownerTeam}))
}

// The roles that a refusal names are enough, as vexplain ships them and the sample binds them, soc-investigator in the
// namespace of the Investigations: whoever gets them is not refused again.
func TestTheRolesThatARefusalNamesAreEnough(t *testing.T) {
	inNamespace := map[string]any{argName: absent, argNamespace: ownerTeam}
	// A page of a group that no case is in: the rights are asked before the group is looked for.
	page := base64.RawURLEncoding.EncodeToString([]byte(`{"v":1,"value":"` + defaultCVE + `","playbook":"` +
		mcpservertest.Playbook + `"}`))
	for name, tc := range map[string]struct {
		tool string
		args map[string]any
		// then is the role of a second refusal, where a tool can't ask for every right before it has read something.
		then string
	}{
		findCases:       {tool: findCases, args: map[string]any{argValue: defaultCVE}},
		"a page":        {tool: findCases, args: map[string]any{argCursor: page}},
		getAssessment:   {tool: getAssessment, args: map[string]any{argName: absent}},
		listAssessments: {tool: listAssessments, args: map[string]any{}},
		listVerdicts:    {tool: listVerdicts, args: map[string]any{}},
		getLedger:       {tool: getLedger, args: map[string]any{argAssessment: absent, argAttempt: 1}},
		getEvidence: {tool: getEvidence,
			args: map[string]any{argType: mcpservertest.SBOMType, argSubject: image("sha256:aa11")}},
		getInvestigation:   {tool: getInvestigation, args: inNamespace},
		startInvestigation: {tool: startInvestigation, args: map[string]any{argValue: defaultCVE, argNamespace: ownerTeam}},
		stopInvestigation:  {tool: stopInvestigation, args: inNamespace},
		recordVerdict:      {tool: recordVerdict, args: confirmPass()},
		withdrawVerdict:    {tool: withdrawVerdict, args: map[string]any{argName: absent}},
		takeCase:           {tool: takeCase, args: theInvestigation()},
		// Where the Investigation is, the case says, which only who may read is told.
		"a named case": {tool: takeCase, args: map[string]any{argAssessment: mcpservertest.Default().Assessment.Name},
			then: investigator},
	} {
		t.Run(name, func(t *testing.T) {
			mcpserver.ShortenTheWait(t, 5*time.Millisecond)
			s := persons(t, interactive)
			handOut(t, s)
			err := apiServer(t).Create(t.Context(), &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ownerTeam}})
			require.True(t, err == nil || apierrors.IsAlreadyExists(err), "%v", err)
			person := s.Session(t, userOf(t))
			// bind gives the person each role that the refusal names, as the sample binds it.
			bind := func(refusal string) {
				named := regexp.MustCompile(`(soc-[a-z]+) \(vexplain-`).FindAllStringSubmatch(refusal, -1)
				require.NotEmpty(t, named, refusal)
				for _, match := range named {
					meta := metav1.ObjectMeta{Name: match[1] + "-" + flat(t)}
					role := rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: clusterRole, Name: match[1]}
					var binding client.Object = &rbacv1.ClusterRoleBinding{ObjectMeta: meta,
						Subjects: []rbacv1.Subject{user(t)}, RoleRef: role}
					if match[1] == investigator {
						meta.Namespace = ownerTeam
						binding = &rbacv1.RoleBinding{ObjectMeta: meta, Subjects: []rbacv1.Subject{user(t)}, RoleRef: role}
					}
					require.NoError(t, apiServer(t).Create(t.Context(), binding))
				}
			}
			var text string
			bind(refused(t, person, tc.tool, tc.args))
			if tc.then != "" {
				require.Eventually(t, func() bool {
					text, _ = call(t, person, tc.tool, tc.args)
					return strings.Contains(text, tc.then+" (vexplain-")
				}, wait, tick, "no second refusal: %s", text)
				bind(text)
			}
			require.Eventually(t, func() bool {
				text, _ = call(t, person, tc.tool, tc.args)
				return !strings.HasPrefix(text, "You may not")
			}, wait, tick, "still: %s", text)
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
			var names []string
			for _, tool := range listed.Tools {
				names = append(names, tool.Name)
				require.Contains(t, of, tool.Name, "a tool that this test doesn't know")
				hints, err := json.Marshal(tool.Annotations)
				require.NoError(t, err)
				require.JSONEq(t, of[tool.Name], string(hints), tool.Name)
			}
			if name == "a person" { // who is listed every tool, so one that drops out is noticed
				require.ElementsMatch(t, slices.Collect(maps.Keys(of)), names)
			}
		})
	}
}
