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
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	fleetv1beta1 "github.com/bedag/vexplain/api/fleet/v1beta1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/cases"
	"github.com/bedag/vexplain/internal/agent/evidence"
	"github.com/bedag/vexplain/internal/agent/identity"
	"github.com/bedag/vexplain/internal/agent/mcpserver"
	"github.com/bedag/vexplain/internal/agent/mcpserver/mcpservertest"
)

// The tools that start, follow and stop Investigations, and what they take.
const (
	startInvestigation = "start_investigation"
	getInvestigation   = "get_investigation"
	stopInvestigation  = "stop_investigation"

	argNote      = "note"
	argMaxCases  = "maxCases"
	argNamespace = "namespace"

	// authorKey is the annotation that the author's policy writes.
	authorKey = "triage.vexplain.bedag.ch/author"
	// resInvestigations is the resource of the Investigations.
	resInvestigations = "investigations"
	// investigator is the people's role that may start and stop Investigations, as config/triage/people names it.
	investigator = "soc-investigator"
	// http2 is the note of the tests.
	http2 = "Only images that serve HTTP/2."
)

// open adds three open cases of lookedUp, on three images, beside a case that a rule settled and one that a Verdict
// decided.
func open(c *mcpservertest.Setup) {
	key := keyOf(lookedUp)
	c.Objects = append(c.Objects, warns("sha256:0001", lookedUp, "web", "api")...)
	c.Objects = append(c.Objects, warns("sha256:0002", lookedUp, "web")...)
	c.Objects = append(c.Objects, warns("sha256:0003", lookedUp, "web")...)
	c.Objects = append(c.Objects,
		ruled(found(mcpservertest.Playbook, "sha256:0004", key, fleetv1beta1.OutcomePass, "web", nil), fixAvailable),
		found(mcpservertest.Playbook, "sha256:0005", key, fleetv1beta1.OutcomeFail, "web", nil),
		assessed("sha256:0005", inForce(metav1.ConditionTrue, triagev1alpha1.ReasonVerdict),
			func(st *triagev1alpha1.AssessmentStatus) {
				st.Verdict = &triagev1alpha1.DecidingVerdict{Name: "cve-2026-0009-x7k2p",
					Outcome: triagev1alpha1.OutcomeFail, Message: "Exposed."}
			}))
}

// settledOnly adds a case of lookedUp that a rule settled, and nothing open.
func settledOnly(c *mcpservertest.Setup) {
	c.Objects = append(c.Objects, ruled(found(mcpservertest.Playbook, "sha256:0004", keyOf(lookedUp),
		fleetv1beta1.OutcomePass, "web", nil), fixAvailable))
}

// ran returns an Assessment of the default playbook, labelled as the triage controller labels it, whose run is judged
// or still runs, with the tokens that it counted, if any.
func ran(name string, judged bool, tokens ...int64) *triagev1alpha1.Assessment {
	reason := triagev1alpha1.ReasonRunning
	if judged {
		reason = triagev1alpha1.ReasonJudged
	}
	a := &triagev1alpha1.Assessment{
		ObjectMeta: metav1.ObjectMeta{Name: name,
			Labels: map[string]string{triagev1alpha1.LabelPlaybook: mcpservertest.Playbook}},
		Spec: triagev1alpha1.AssessmentSpec{PlaybookRef: triagev1alpha1.PlaybookReference{Name: mcpservertest.Playbook},
			Subject: imageSubject(name)},
		Status: triagev1alpha1.AssessmentStatus{Conditions: []metav1.Condition{{Type: configv1beta1.ConditionReady,
			Status: metav1.ConditionFalse, Reason: reason, LastTransitionTime: metav1.NewTime(mcpservertest.Start)}}},
	}
	if len(tokens) == 2 {
		a.Status.Usage = &triagev1alpha1.AssessmentUsage{InputTokens: &tokens[0], OutputTokens: &tokens[1]}
	}
	return a
}

// writesAs makes the server write as the user of cfg, into the namespace unless a call names another.
func writesAs(cfg *rest.Config, namespace string) func(*mcpservertest.Setup) {
	return func(setup *mcpservertest.Setup) {
		previous := setup.Options
		setup.Options = func(o *mcpserver.Options) {
			if previous != nil {
				previous(o)
			}
			o.Config, o.Mapper, o.InvestigationNamespace = cfg, cluster.mapper, namespace
			o.Reader = liveInvestigations{o.Reader}
		}
	}
}

// liveInvestigations lists the Investigations and the Verdicts in the API server, where the tools write them, reads a
// Verdict there, and reads everything else as its Reader does.
type liveInvestigations struct{ client.Reader }

func (r liveInvestigations) Get(ctx context.Context, key client.ObjectKey, obj client.Object,
	opts ...client.GetOption) error {
	if _, ok := obj.(*triagev1alpha1.Verdict); ok {
		return cluster.api.Get(ctx, key, obj, opts...)
	}
	return r.Reader.Get(ctx, key, obj, opts...)
}

func (r liveInvestigations) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	switch list.(type) {
	case *triagev1alpha1.InvestigationList, *triagev1alpha1.VerdictList:
		return cluster.api.List(ctx, list, opts...)
	}
	return r.Reader.List(ctx, list, opts...)
}

// investigatorsIn makes the namespace in the API server, where the SOC holds the role that may start and stop
// Investigations.
func investigatorsIn(t *testing.T, namespace string) {
	t.Helper()
	api := apiServer(t)
	require.NoError(t, api.Create(t.Context(), &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace}}))
	require.NoError(t, api.Create(t.Context(), &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: investigator},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: clusterRole, Name: investigator},
		Subjects:   []rbacv1.Subject{{Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: soc}}}))
	require.Eventually(t, func() bool {
		ok, err := identity.Allowed(t.Context(), api, identity.Caller{Name: alice, Groups: []string{soc}}, "create",
			triageGroup, resInvestigations, namespace, "")
		return err == nil && ok
	}, wait, tick)
}

// investigationsOf makes a namespace of the test's own in the API server, where the SOC holds the role that may start
// and stop Investigations, lets the SOC look values up, and serves vexplain-mcp writing as cfg's user into it.
func investigationsOf(t *testing.T, cfg func() *rest.Config, prepare ...func(*mcpservertest.Setup)) (
	*mcpservertest.Served, string) {
	t.Helper()
	namespace := flat(t)
	namespace = namespace[:min(len(namespace), 57)]
	investigatorsIn(t, namespace)
	grant(t, rbacv1.Subject{Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: soc}, lookupRights...)
	return persons(t, append([]func(*mcpservertest.Setup){writesAs(cfg(), namespace)}, prepare...)...), namespace
}

// asMCP and asBare are vexplain-mcp's users, with and without the component's role.
func asMCP() *rest.Config  { return cluster.mcp }
func asBare() *rest.Config { return cluster.bare }

// investigationsIn returns the Investigations in the namespace, as the API server holds them.
func investigationsIn(t *testing.T, namespace string) []triagev1alpha1.Investigation {
	t.Helper()
	var list triagev1alpha1.InvestigationList
	require.NoError(t, apiServer(t).List(t.Context(), &list, client.InNamespace(namespace)))
	return list.Items
}

// askedFor calls the tool with the arguments, which must ask, and returns the question and the state to send back.
func askedFor(t *testing.T, session *mcp.ClientSession, tool string, args map[string]any) (string, string) {
	t.Helper()
	result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: tool, Arguments: args})
	require.NoError(t, err)
	if !result.NeedsInput() {
		require.Len(t, result.Content, 1)
		require.True(t, result.NeedsInput(), "the call asks, and answered %s", result.Content[0].(*mcp.TextContent).Text)
	}
	return result.InputRequests[confirmKey].(*mcp.ElicitParams).Message, result.RequestState
}

// answeredFor calls the tool with the arguments and the person's yes to the state, and returns the text of what it
// answered, which must be no error.
func answeredFor(t *testing.T, session *mcp.ClientSession, tool string, args map[string]any, state string) string {
	t.Helper()
	result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: tool, Arguments: args, RequestState: state,
		InputResponses: mcp.InputResponseMap{confirmKey: &mcp.ElicitResult{Action: accept}}})
	require.NoError(t, err)
	require.False(t, result.NeedsInput())
	require.Len(t, result.Content, 1)
	text := result.Content[0].(*mcp.TextContent).Text
	require.False(t, result.IsError, text)
	return text
}

// auditEvent is what the tests read of an event of the API server's audit log.
type auditEvent struct {
	Stage            string `json:"stage"`
	Verb             string `json:"verb"`
	RequestURI       string `json:"requestURI"`
	User             struct{ Username string }
	ImpersonatedUser *struct{ Username string }
	ObjectRef        struct{ Resource, Namespace string }
	ResponseStatus   struct{ Code int }
}

// audited returns the events of the audit log that completed.
func audited(t *testing.T) []auditEvent {
	t.Helper()
	file, err := os.Open(cluster.auditLog)
	require.NoError(t, err)
	defer func() { _ = file.Close() }()
	var events []auditEvent
	scanner := bufio.NewScanner(file)
	scanner.Buffer(nil, 1<<20)
	for scanner.Scan() {
		var e auditEvent
		if json.Unmarshal(scanner.Bytes(), &e) == nil && e.Stage == "ResponseComplete" {
			events = append(events, e)
		}
	}
	require.NoError(t, scanner.Err())
	return events
}

// After the analyst's yes, the Investigation is in the namespace in their name: the API server records them as its
// author, and its audit log names vexplain-mcp beside them. It picks the value's results by the label of the field
// that found it, runs once, and carries the note.
func TestStartAnInvestigationAsTheAnalyst(t *testing.T) {
	s, namespace := investigationsOf(t, asMCP, open)
	session := asks(t, s, alice, accept, "", nil)
	args := map[string]any{argValue: lookedUp, argNote: http2}

	_, state := askedFor(t, session, startInvestigation, args)
	require.Empty(t, investigationsIn(t, namespace), "the dry run and the question write nothing")
	text := answeredFor(t, session, startInvestigation, args, state)

	written := investigationsIn(t, namespace)
	require.Len(t, written, 1)
	inv := written[0]
	require.Contains(t, text, inv.Name)
	require.True(t, strings.HasPrefix(inv.Name, "cve-2026-0009-"), inv.Name)
	require.Equal(t, alice, inv.Annotations[authorKey])
	require.Equal(t, triagev1alpha1.InvestigationSpec{
		PlaybookRef: triagev1alpha1.PlaybookReference{Name: mcpservertest.Playbook},
		ResultSelector: &metav1.LabelSelector{MatchLabels: map[string]string{
			fleetv1beta1.FindingLabelPrefix + vulnerabilityID: lookedUp}},
		Trigger:  &triagev1alpha1.InvestigationTrigger{Type: triagev1alpha1.TriggerOnce},
		State:    ptr.To(triagev1alpha1.InvestigationEnabled),
		MaxCases: 50,
		Context:  ptr.To(http2),
	}, inv.Spec)

	require.Eventually(t, func() bool {
		for _, e := range audited(t) {
			if e.Verb == "create" && e.ObjectRef.Resource == resInvestigations && e.ObjectRef.Namespace == namespace &&
				e.ResponseStatus.Code == 201 && !strings.Contains(e.RequestURI, "dryRun") &&
				e.User.Username == mcpUser && e.ImpersonatedUser != nil && e.ImpersonatedUser.Username == alice {
				return true
			}
		}
		return false
	}, wait, tick, "the audit log names vexplain-mcp beside alice")
}

// The question counts as the hub picks: the open cases that go to the model, up to maxCases, those that a rule settled
// or a decision decided already, and the mean tokens of the playbook's judged runs that counted them. Its third line is
// the start of the note.
func TestTheQuestionCountsWhatTheHubWouldPick(t *testing.T) {
	s, namespace := investigationsOf(t, asMCP, open, func(c *mcpservertest.Setup) {
		c.Objects = append(c.Objects, ran("judged-1", true, 1000, 200), ran("judged-2", true, 3000, 400),
			ran("judged-without-usage", true), ran("running", false, 5000, 5000))
	})
	session := asks(t, s, alice, accept, "", nil)

	message, _ := askedFor(t, session, startInvestigation, map[string]any{argValue: lookedUp, argMaxCases: 2})
	require.Equal(t, "Start an investigation in "+namespace+": up to 2 open cases of container-cves go to the model.\n"+
		"container-cves: 1 settled and 1 decided already; a run took 2300 tokens on average, and one that fails is "+
		"repeated.\nNote for the agent: none.", message)

	long := strings.Repeat("é", 150)
	message, _ = askedFor(t, session, startInvestigation, map[string]any{argValue: lookedUp, argNote: long})
	lines := strings.Split(message, "\n")
	require.Len(t, lines, 3)
	require.True(t, strings.HasPrefix(lines[0], "Start an investigation in "+namespace+": up to 3 open cases"),
		lines[0])
	require.Equal(t, "Note for the agent: "+strings.Repeat("é", 100)+"…", lines[2])
	require.Empty(t, investigationsIn(t, namespace))
}

// Where the playbook's profile leaves its cases to people's agents, the question says that they take them, and no
// model gets them.
func TestTheQuestionSaysThatPeoplesAgentsTakeTheCases(t *testing.T) {
	s, namespace := investigationsOf(t, asMCP, open, func(c *mcpservertest.Setup) {
		c.Profile.Spec.Runner = configv1alpha1.AgentRunner{Type: configv1alpha1.RunnerInteractive}
	})
	session := asks(t, s, alice, accept, "", nil)

	message, _ := askedFor(t, session, startInvestigation, map[string]any{argValue: lookedUp, argMaxCases: 2})
	first := strings.Split(message, "\n")[0]
	require.Equal(t, "Start an investigation in "+namespace+": up to 2 open cases of container-cves wait for "+
		"people's agents, which take them.", first)
	require.NotContains(t, message, "the model")
}

// What needs action at once is picked by its label, and the question counts its cases read whole.
func TestStartWhatNeedsActionAtOnce(t *testing.T) {
	now := map[string]string{fleetv1beta1.PropertyUrgency: string(configv1beta1.RuleUrgencyImmediate)}
	key := keyOf(lookedUp)
	s, namespace := investigationsOf(t, asMCP, func(c *mcpservertest.Setup) {
		c.Objects = append(c.Objects,
			// Open: one of its results needs action, and the other is read with it.
			found(mcpservertest.Playbook, "sha256:0001", key, fleetv1beta1.OutcomeWarn, "web", now),
			found(mcpservertest.Playbook, "sha256:0001", key, fleetv1beta1.OutcomeWarn, "api", nil),
			// Decided by a Verdict.
			found(mcpservertest.Playbook, "sha256:0005", key, fleetv1beta1.OutcomeFail, "web", now),
			assessed("sha256:0005", inForce(metav1.ConditionTrue, triagev1alpha1.ReasonVerdict), nil))
	})
	session := asks(t, s, alice, accept, "", nil)
	args := map[string]any{argNeedsAction: immediate}

	message, state := askedFor(t, session, startInvestigation, args)
	require.Equal(t, "Start an investigation in "+namespace+": up to 1 open cases of container-cves go to the model.\n"+
		"container-cves: 0 settled and 1 decided already; no earlier run counted its tokens.\n"+
		"Note for the agent: none.", message)
	answeredFor(t, session, startInvestigation, args, state)
	written := investigationsIn(t, namespace)
	require.Len(t, written, 1)
	require.True(t, strings.HasPrefix(written[0].Name, "needs-action-immediate-"), written[0].Name)
	require.Equal(t, map[string]string{fleetv1beta1.LabelNeedsAction: immediate},
		written[0].Spec.ResultSelector.MatchLabels)
}

// Where no playbook has a case to hand to the agent, nothing is started and nobody is asked: the answer says why for
// each playbook where the value is found, and gives the lookup.
func TestNothingOpenStartsNothing(t *testing.T) {
	const untriaged = "untriaged-cves"
	s, namespace := investigationsOf(t, asMCP, settledOnly, func(c *mcpservertest.Setup) {
		second := c.Playbook.DeepCopy()
		second.Name, second.Spec.Triage = untriaged, nil
		c.Objects = append(c.Objects, second,
			found(untriaged, "sha256:0001", keyOf(lookedUp), fleetv1beta1.OutcomeWarn, "web", nil))
	})
	session := asks(t, s, alice, accept, "", nil)

	got := answer(t, session, startInvestigation, map[string]any{argValue: lookedUp})
	require.Equal(t, false, got["written"])
	require.Contains(t, got["note"], "nothing was started and nobody was asked")
	why := map[string]string{}
	for _, n := range got["notStarted"].([]any) {
		why[n.(map[string]any)["playbook"].(string)] = n.(map[string]any)["why"].(string)
	}
	require.Contains(t, why[mcpservertest.Playbook], "none of its cases is open")
	require.Contains(t, why[untriaged], "no agent investigates its cases")
	lookup := got["lookup"].(map[string]any)
	require.Equal(t, lookedUp, lookup["value"])
	require.NotEmpty(t, lookup["playbooks"])
	require.Empty(t, investigationsIn(t, namespace))
}

// argNeedsAction is the argument of start_investigation that stands in place of a value.
const argNeedsAction = "needsAction"

// What needs action in a playbook whose cases no agent investigates starts nothing, and says why.
func TestWhatNoAgentInvestigatesStartsNothing(t *testing.T) {
	s, namespace := investigationsOf(t, asMCP, withSecrets)
	session := asks(t, s, alice, accept, "", nil)

	got := answer(t, session, startInvestigation, map[string]any{argNeedsAction: immediate})
	require.Equal(t, []any{map[string]any{argPlaybook: secrets,
		"why": "no agent investigates its cases: it has no triage section"}}, got["notStarted"])
	require.Empty(t, investigationsIn(t, namespace))
}

// A playbook without a findings line that has a triage section starts like any other, a case for each subject.
func TestWhatNeedsActionStartsWithoutAFindingsLine(t *testing.T) {
	s, namespace := investigationsOf(t, asMCP, withSecrets, func(c *mcpservertest.Setup) {
		for _, o := range c.Objects {
			if pb, ok := o.(*configv1beta1.Playbook); ok && pb.Name == secrets {
				pb.Spec.Triage = c.Playbook.Spec.Triage.DeepCopy()
			}
		}
		// Only a warn is open. It stands without a finding, on the subject that is its own resource.
		c.Objects = append(c.Objects, found(secrets, "sha256:0001", nil, fleetv1beta1.OutcomeWarn, "web",
			map[string]string{fleetv1beta1.PropertyUrgency: immediate}))
	})
	session := asks(t, s, alice, accept, "", nil)
	args := map[string]any{argNeedsAction: immediate, argPlaybook: secrets}

	message, state := askedFor(t, session, startInvestigation, args)
	require.Equal(t, "Start an investigation in "+namespace+": up to 1 open cases of config-secrets go to the model.\n"+
		"config-secrets: 1 settled and 0 decided already; no earlier run counted its tokens.\n"+
		"Note for the agent: none.", message)
	answeredFor(t, session, startInvestigation, args, state)
	started := investigationsIn(t, namespace)
	require.Len(t, started, 1)
	require.Equal(t, secrets, started[0].Spec.PlaybookRef.Name)
}

// neverAsked connects as the person with a client that can ask, and fails the test when it is asked.
func neverAsked(t *testing.T, s *mcpservertest.Served, person string) *mcp.ClientSession {
	t.Helper()
	token := s.Token(t, person)
	return s.Connect(t, func() string { return token }, &mcp.ClientOptions{
		MultiRoundTrip: &mcp.MultiRoundTripOptions{Disabled: true},
		ElicitationHandler: func(context.Context, *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
			t.Errorf("%s is asked", person)
			return &mcp.ElicitResult{Action: "cancel"}, nil
		},
	}, nil)
}

// replied calls start_investigation with the arguments and the person's yes to the state, and returns its result.
func replied(t *testing.T, session *mcp.ClientSession, args map[string]any, state string) *mcp.CallToolResult {
	t.Helper()
	result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: startInvestigation, Arguments: args, RequestState: state,
		InputResponses: mcp.InputResponseMap{confirmKey: &mcp.ElicitResult{Action: accept}}})
	require.NoError(t, err)
	return result
}

// unwrittenOf returns what a result that wrote nothing and asked nothing says.
func unwrittenOf(t *testing.T, result *mcp.CallToolResult) map[string]any {
	t.Helper()
	require.False(t, result.NeedsInput(), "nobody is asked")
	require.Len(t, result.Content, 1)
	var got map[string]any
	require.NoError(t, json.Unmarshal([]byte(result.Content[0].(*mcp.TextContent).Text), &got))
	require.Equal(t, false, got["written"], got)
	require.Equal(t, command, got["command"])
	require.Contains(t, got["manifest"], "kind: Investigation")
	return got
}

// The dry run comes before every question, also one asked again from a call that answers: once vexplain-mcp may no
// longer act for the person, a yes to a changed question or a state too old to hold gets the manifest, and nobody is
// asked. A client that can't ask gets the manifest and its command also when its call carries an answer.
func TestTheDryRunComesBeforeEveryQuestion(t *testing.T) {
	writer := rest.CopyConfig(cluster.mcp)
	s, namespace := investigationsOf(t, func() *rest.Config { return writer }, open)
	session := asks(t, s, alice, accept, "", nil)
	args := map[string]any{argValue: lookedUp}
	_, state := askedFor(t, session, startInvestigation, args)

	plain := s.Session(t, alice, soc)
	require.Contains(t, unwrittenOf(t, replied(t, plain, args, state))["note"], "can't ask")

	*writer = *rest.CopyConfig(cluster.bare) // the component is gone
	gone := "the component that lets vexplain-mcp act for people is missing"
	changed := maps.Clone(args)
	changed[argMaxCases] = 49
	require.Contains(t, unwrittenOf(t, replied(t, session, changed, state))["note"], gone)
	s.Clock.SetTime(s.Clock.Now().Add(11 * time.Minute))
	require.Contains(t, unwrittenOf(t, replied(t, session, args, state))["note"], gone)
	require.Contains(t, unwrittenOf(t, replied(t, plain, args, state))["note"], gone)
	require.Empty(t, investigationsIn(t, namespace))
}

// A note is at most 500 characters, not bytes: a longer one is refused before anybody is asked.
func TestANoteOfMoreThan500CharactersIsRefused(t *testing.T) {
	s, namespace := investigationsOf(t, asMCP, open)
	session := asks(t, s, alice, accept, "", nil)

	require.Contains(t, refused(t, session, startInvestigation,
		map[string]any{argValue: lookedUp, argNote: strings.Repeat("é", 501)}), "schema")
	askedFor(t, session, startInvestigation, map[string]any{argValue: lookedUp, argNote: strings.Repeat("é", 500)})
	require.Empty(t, investigationsIn(t, namespace))
}

// Without the component, the dry run is refused for acting for the person: the tool returns the manifest and the
// command, says why, and writes nothing.
func TestWithoutTheComponentComesTheManifest(t *testing.T) {
	s, namespace := investigationsOf(t, asBare, open)
	session := asks(t, s, alice, accept, "", nil)

	got := answer(t, session, startInvestigation, map[string]any{argValue: lookedUp, argNote: http2})
	require.Equal(t, false, got["written"])
	require.Equal(t, command, got["command"])
	manifest := got["manifest"].(string)
	for _, part := range []string{"kind: Investigation", "generateName: cve-2026-0009-", "namespace: " + namespace,
		"context: " + http2, "type: Once"} {
		require.Contains(t, manifest, part)
	}
	require.Contains(t, got["note"], "the component that lets vexplain-mcp act for people is missing")
	require.Empty(t, investigationsIn(t, namespace))
}

// Somebody without the right to create Investigations in the namespace is told which right they lack, and is never
// asked.
func TestSomebodyWithoutTheRoleIsNotAsked(t *testing.T) {
	s, namespace := investigationsOf(t, asMCP, open)
	grant(t, user(t), lookupRights...)
	session := neverAsked(t, s, userOf(t))

	require.Contains(t, refused(t, session, startInvestigation, map[string]any{argValue: lookedUp}),
		"create investigations.triage.vexplain.bedag.ch in "+namespace)
	require.Empty(t, investigationsIn(t, namespace))
}

// The question counts the namespace's Investigations of the same cases, so starting needs the right to list them
// there: somebody who may only create them is told so, and is never asked.
func TestStartingNeedsTheRightToListTheNamespacesInvestigations(t *testing.T) {
	api := apiServer(t)
	s, namespace := investigationsOf(t, asMCP, open)
	grant(t, user(t), lookupRights...)
	name := "create-only-" + namespace[:min(len(namespace), 40)]
	require.NoError(t, api.Create(t.Context(), &rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
		Rules: []rbacv1.PolicyRule{{APIGroups: []string{triageGroup}, Resources: []string{resInvestigations},
			Verbs: []string{"create"}}}}))
	require.NoError(t, api.Create(t.Context(), &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: name},
		Subjects:   []rbacv1.Subject{user(t)}}))
	require.Eventually(t, func() bool {
		ok, err := identity.Allowed(t.Context(), api, identity.Caller{Name: userOf(t)}, "create", triageGroup,
			resInvestigations, namespace, "")
		return err == nil && ok
	}, wait, tick)
	session := neverAsked(t, s, userOf(t))

	text := refused(t, session, startInvestigation, map[string]any{argValue: lookedUp})
	require.Contains(t, text, "list investigations.triage.vexplain.bedag.ch in "+namespace)
	require.NotContains(t, text, "create investigations")
	require.Empty(t, investigationsIn(t, namespace))
}

// After the analyst's yes, the Investigation that they name is Disabled, and nothing else of it changes.
func TestStopAnInvestigation(t *testing.T) {
	api := apiServer(t)
	s, namespace := investigationsOf(t, asMCP)
	// The server reads it through its cache, the fixture, and stops it in the API server: both hold it, with one UID.
	running := &triagev1alpha1.Investigation{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: brotli},
		Spec: triagev1alpha1.InvestigationSpec{PlaybookRef: triagev1alpha1.PlaybookReference{Name: mcpservertest.Playbook},
			MaxCases: 50, Context: ptr.To(http2)}}
	require.NoError(t, api.Create(t.Context(), running))
	cached := running.DeepCopy()
	cached.ResourceVersion = ""
	require.NoError(t, s.Client.Create(t.Context(), cached))
	require.NoError(t, s.Client.Get(t.Context(), client.ObjectKeyFromObject(cached), cached))
	require.Equal(t, running.UID, cached.UID)
	session := asks(t, s, alice, accept, "", nil)
	args := map[string]any{argNamespace: namespace, argName: running.Name}

	message, state := askedFor(t, session, stopInvestigation, args)
	require.True(t, strings.HasPrefix(message, "Stop the investigation "+namespace+"/brotli of container-cves"),
		message)
	require.Equal(t, triagev1alpha1.InvestigationEnabled, *investigationsIn(t, namespace)[0].Spec.State)
	first := answeredFor(t, session, stopInvestigation, args, state)

	stopped := investigationsIn(t, namespace)[0]
	require.Equal(t, triagev1alpha1.InvestigationDisabled, *stopped.Spec.State)
	require.Equal(t, running.Spec.Context, stopped.Spec.Context)
	require.Equal(t, running.Spec.MaxCases, stopped.Spec.MaxCases)

	// Once the cache holds the stop, a repeat of the yes gets the first answer, not "stopped already".
	cached.Spec.State = ptr.To(triagev1alpha1.InvestigationDisabled)
	require.NoError(t, s.Client.Update(t.Context(), cached))
	require.Equal(t, first, answeredFor(t, session, stopInvestigation, args, state))
	require.Contains(t, refused(t, session, stopInvestigation, args), "stopped already")
}

// Two yeses to the same numbers, asked twice, start one Investigation: the one that the first wrote counts in the
// question, so the second is asked again.
func TestTwoYesesToTheSameNumbersStartOne(t *testing.T) {
	s, namespace := investigationsOf(t, asMCP, open)
	session := asks(t, s, alice, accept, "", nil)
	args := map[string]any{argValue: lookedUp}
	_, first := askedFor(t, session, startInvestigation, args)
	s.Clock.SetTime(s.Clock.Now().Add(time.Second))
	_, second := askedFor(t, session, startInvestigation, args)
	require.NotEqual(t, first, second)

	answeredFor(t, session, startInvestigation, args, first)
	result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: startInvestigation, Arguments: args,
		RequestState: second, InputResponses: mcp.InputResponseMap{confirmKey: &mcp.ElicitResult{Action: accept}}})
	require.NoError(t, err)
	require.True(t, result.NeedsInput(), "the second yes is asked again")
	require.Contains(t, result.InputRequests[confirmKey].(*mcp.ElicitParams).Message,
		"1 such investigation exists already.")
	require.Len(t, investigationsIn(t, namespace), 1)
}

// A yes holds for the whole start: an edit after it of any argument, also of the note's tail that the question
// doesn't show or of maxCases where the count stays, asks again and writes nothing. A repeat of the yes as it was
// writes once and gets the first answer.
func TestAYesHoldsForTheWholeStart(t *testing.T) {
	const other, otherValue = "other-cves", "CVE-2026-0010"
	s, namespace := investigationsOf(t, asMCP, open, func(c *mcpservertest.Setup) {
		second := c.Playbook.DeepCopy()
		second.Name = other
		c.Objects = append(c.Objects, second,
			found(other, "sha256:0001", keyOf(lookedUp), fleetv1beta1.OutcomeWarn, "web", nil))
		c.Objects = append(c.Objects, warns("sha256:0006", otherValue, "web")...)
	})
	elsewhere := namespace + "-other"
	investigatorsIn(t, elsewhere)
	session := asks(t, s, alice, accept, "", nil)
	note := strings.Repeat("a", 120)
	asked := map[string]any{argValue: lookedUp, argPlaybook: mcpservertest.Playbook, argNote: note + "x",
		argMaxCases: 50, argNamespace: namespace}
	edit := func(key string, value any) map[string]any {
		edited := maps.Clone(asked)
		edited[key] = value
		return edited
	}

	for name, edited := range map[string]map[string]any{
		"the note's tail": edit(argNote, note+"y"),
		"maxCases":        edit(argMaxCases, 49),
		"the namespace":   edit(argNamespace, elsewhere),
		"the playbook":    edit(argPlaybook, other),
		"the value":       edit(argValue, otherValue),
	} {
		_, state := askedFor(t, session, startInvestigation, asked)
		result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: startInvestigation, Arguments: edited,
			RequestState: state, InputResponses: mcp.InputResponseMap{confirmKey: &mcp.ElicitResult{Action: accept}}})
		require.NoError(t, err, name)
		require.True(t, result.NeedsInput(), "%s: asked again", name)
		require.Empty(t, investigationsIn(t, namespace), name)
		require.Empty(t, investigationsIn(t, elsewhere), name)
	}

	_, state := askedFor(t, session, startInvestigation, asked)
	first := answeredFor(t, session, startInvestigation, asked, state)
	require.Equal(t, first, answeredFor(t, session, startInvestigation, asked, state))
	require.Len(t, investigationsIn(t, namespace), 1)
}

// get_investigation tells how far an Investigation is, with the Assessments that it handed out in short rows, and its
// author, which reads unknown where the API server recorded none.
func TestGetAnInvestigation(t *testing.T) {
	s := persons(t, func(c *mcpservertest.Setup) {
		mine, other := ran("of-brotli", true), ran("of-another", true)
		mine.Status.InvestigationRef = &triagev1alpha1.InvestigationReference{Namespace: c.Investigation.Namespace,
			Name: c.Investigation.Name, UID: string(c.Investigation.UID)}
		other.Status.InvestigationRef = &triagev1alpha1.InvestigationReference{Namespace: c.Investigation.Namespace,
			Name: c.Investigation.Name, UID: "an-earlier-one"}
		c.Objects = append(c.Objects, mine, other)
	})
	grant(t, user(t), right{verbGet, triageGroup, resInvestigations}, right{verbList, triageGroup, resAssessments})
	person := s.Session(t, userOf(t))

	got := answer(t, person, getInvestigation, map[string]any{argNamespace: "team-a", argName: brotli})
	require.Equal(t, brotli, got["name"])
	require.Equal(t, "unknown", got["author"])
	require.Equal(t, mcpservertest.Context, got["note"].(map[string]any)["quoted"])
	rows := got["assessments"].([]any)
	require.Len(t, rows, 1)
	require.Equal(t, "of-brotli", rows[0].(map[string]any)["name"])

	require.Contains(t, refused(t, s.Session(t, "nobody-"+flat(t)), getInvestigation,
		map[string]any{argNamespace: "team-a", argName: brotli}), "get investigations")
}

// A caller without a name is refused before anything is written in its name: a request that names nobody would run
// as vexplain-mcp itself.
func TestNobodyIsActedForWithoutAName(t *testing.T) {
	apiServer(t)
	server := mcpserver.New(mcpserver.Options{Config: cluster.mcp, Mapper: cluster.mapper})
	for _, nobody := range []identity.Caller{{}, {Groups: []string{soc}}} {
		_, err := server.ActingFor(nobody)
		require.ErrorContains(t, err, "names no caller")
	}
	_, err := server.ActingFor(identity.Caller{Name: alice, Groups: []string{soc}})
	require.NoError(t, err)
}

// A match condition that reads a withheld field and fails refuses the start, names the condition and leaves the value
// out, though CEL's own error quotes what it read.
func TestAFailingConditionQuotesNoFinding(t *testing.T) {
	const secret = "AKIA-not-for-a-model"
	s, _ := investigationsOf(t, asMCP, open, func(c *mcpservertest.Setup) {
		c.Playbook.Spec.Triage.MatchConditions = []configv1beta1.MatchCondition{
			{Name: "ours", Expression: "ip(case.finding.match).family() == 4"}}
		kind := c.Types[mcpservertest.FindingsType]
		kind.Withheld = []string{"/vulnerabilities/*/match"}
		c.Types[mcpservertest.FindingsType] = kind
		c.Playbook.Spec.Findings.Key = []string{vulnerabilityID} // the key of the cases that open makes
		data, err := json.Marshal(map[string]any{"vulnerabilities": []any{map[string]any{
			vulnerabilityID: lookedUp, "match": secret}}})
		require.NoError(t, err)
		c.Records = append(c.Records, evidence.Record{Name: "found", Type: mcpservertest.FindingsType,
			Source: mcpservertest.Source, Subject: cases.Ref(imageSubject("sha256:0001")), Time: mcpservertest.Start,
			Data: data})
	})
	session := asks(t, s, alice, accept, "", nil)

	result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: startInvestigation,
		Arguments: map[string]any{argValue: lookedUp}})
	require.NoError(t, err)
	require.False(t, result.NeedsInput())
	require.Len(t, result.Content, 1)
	text := result.Content[0].(*mcp.TextContent).Text
	require.Contains(t, text, "matchConditions[ours]: failed")
	require.NotContains(t, text, secret)
}

// The note and what didn't start stand around the lookup, which gives way to them.
func TestNothingStartedFitsAnAnswer(t *testing.T) {
	const n = 300
	s, _ := investigationsOf(t, asMCP, settledOnly, func(c *mcpservertest.Setup) {
		for i := range n { // a rule each, so a group each
			c.Objects = append(c.Objects, ruled(found(mcpservertest.Playbook, fmt.Sprintf("sha256:9%03d", i),
				keyOf(lookedUp), fleetv1beta1.OutcomePass, "web", nil), fmt.Sprintf("rule-%03d", i)))
		}
		for i := range 8 { // and playbooks that no agent investigates, which notStarted names one by one
			untriaged := c.Playbook.DeepCopy()
			untriaged.Name, untriaged.Spec.Triage = fmt.Sprintf("untriaged-%d", i), nil
			c.Objects = append(c.Objects, untriaged,
				found(untriaged.Name, "sha256:0001", keyOf(lookedUp), fleetv1beta1.OutcomeWarn, "web", nil))
		}
	})

	text, isError := call(t, asks(t, s, alice, accept, "", nil), startInvestigation, map[string]any{argValue: lookedUp})
	require.False(t, isError, text)
	require.Contains(t, text, "nothing was started")
	require.NotContains(t, text, `"groupsLeft":0`)
	require.LessOrEqual(t, len(text), maxAnswer)
}

// A playbook whose triage section isn't valid starts nothing, and nobody is asked: the answer says what is wrong. One
// that isn't checked yet starts all the same, and its Investigation waits for the check.
func TestStartTellsThatThePlaybooksTriageSectionIsWrong(t *testing.T) {
	for name, tc := range sectionChecks {
		t.Run(name, func(t *testing.T) {
			s, namespace := investigationsOf(t, asMCP, open, func(c *mcpservertest.Setup) { tc.change(c.Playbook) })
			session, args := asks(t, s, alice, accept, "", nil), map[string]any{argValue: lookedUp}
			if tc.answer == notCheckedYet {
				_, state := askedFor(t, session, startInvestigation, args)
				answeredFor(t, session, startInvestigation, args, state)
				require.Len(t, investigationsIn(t, namespace), 1)
				return
			}
			got := answer(t, session, startInvestigation, args)
			require.Equal(t, false, got["written"])
			require.Equal(t, []any{map[string]any{argPlaybook: mcpservertest.Playbook,
				"why": "its triage section isn't valid, so none of its cases is handed out: " + wrongSection}}, got["notStarted"])
			require.Empty(t, investigationsIn(t, namespace))
		})
	}
}
