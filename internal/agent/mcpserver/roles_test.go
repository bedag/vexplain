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
	"regexp"
	"testing"
	"time"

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
