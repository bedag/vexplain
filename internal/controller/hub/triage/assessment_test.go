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

package triage_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr/funcr"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation/field"
	testingclock "k8s.io/utils/clock/testing"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	fleetv1beta1 "github.com/bedag/vexplain/api/fleet/v1beta1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/a2a"
	"github.com/bedag/vexplain/internal/agent/cases"
	"github.com/bedag/vexplain/internal/agent/evidence"
	"github.com/bedag/vexplain/internal/agent/identity"
	"github.com/bedag/vexplain/internal/agent/ledger"
	"github.com/bedag/vexplain/internal/agent/proposal"
	"github.com/bedag/vexplain/internal/controller/hub/triage"
	"github.com/bedag/vexplain/internal/settings"
)

const (
	// runnerAudience is the audience, and the ServiceAccount, of the foreign runners of the tests.
	runnerAudience = "runner"
	// runnerURL is the address of a foreign runner that no test serves.
	runnerURL = "https://runner.example/a2a"
	// nothingToGoOn is the message of an agent's giving up.
	nothingToGoOn = "Nothing to go on."
	// mcpURL and agentURL are the addresses of vexplain-mcp and vexplain-agent that the controller under test hands out.
	mcpURL   = "https://mcp.example"
	agentURL = "https://agent.example"
	// hash is an input hash, as vexplain-mcp writes one.
	hash = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

// fakeRunner is an A2A client whose answers a test sets, and which records what it was asked.
type fakeRunner struct {
	mu      sync.Mutex
	sends   []string // the handles, in the order of the calls
	targets []a2a.Target
	asked   int      // the questions after a task
	cancels []string // the cancelled tasks
	send    func(ctx context.Context, handle string) (taskID, contextID string, err error)
	state   a2a.State
	// silent is the URL of a runner that never answers a question after a task.
	silent string
}

var _ a2a.Client = (*fakeRunner)(nil)

// reset forgets the calls, and answers again as a runner that takes each case at once and works on it.
func (f *fakeRunner) reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sends, f.targets, f.asked, f.cancels, f.state, f.silent = nil, nil, 0, nil, a2a.StateWorking, ""
	f.send = func(_ context.Context, handle string) (string, string, error) { return "task-" + handle, handle, nil }
}

// answer sets how the runner answers a Send.
func (f *fakeRunner) answer(send func(ctx context.Context, handle string) (string, string, error)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.send = send
}

// tasks sets the state that the runner gives every task.
func (f *fakeRunner) tasks(state a2a.State) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.state = state
}

func (f *fakeRunner) Send(ctx context.Context, to a2a.Target, handle, _ string) (string, string, error) {
	f.mu.Lock()
	f.sends, f.targets = append(f.sends, handle), append(f.targets, to)
	send := f.send
	f.mu.Unlock()
	return send(ctx, handle)
}

// silence makes the runner at the URL never answer a question after a task.
func (f *fakeRunner) silence(url string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.silent = url
}

func (f *fakeRunner) Task(ctx context.Context, to a2a.Target, _ string) (a2a.State, error) {
	f.mu.Lock()
	f.asked++
	state, silent := f.state, f.silent
	f.mu.Unlock()
	if silent != "" && to.URL == silent {
		<-ctx.Done()
		return "", ctx.Err()
	}
	return state, nil
}

// sentTo returns the targets that the runner was sent the cases to.
func (f *fakeRunner) sentTo() []a2a.Target {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.targets)
}

func (f *fakeRunner) Cancel(_ context.Context, _ a2a.Target, taskID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cancels = append(f.cancels, taskID)
	return nil
}

// handles returns the handles that the runner was sent.
func (f *fakeRunner) handles() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.sends)
}

// cancelled returns the tasks that were cancelled.
func (f *fakeRunner) cancelled() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.cancels)
}

// questions returns how often the runner was asked after a task.
func (f *fakeRunner) questions() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.asked
}

// agentProfile returns a ready profile of vexplain's runner, with the limits.
func agentProfile(name string, maxConcurrentCases, timeoutSeconds int32) *configv1alpha1.AgentProfile {
	return &configv1alpha1.AgentProfile{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: configv1alpha1.AgentProfileSpec{
			Runner: configv1alpha1.AgentRunner{Type: configv1alpha1.RunnerBuiltin, Builtin: &configv1alpha1.BuiltinRunner{
				ModelRef: configv1alpha1.ModelConfigReference{Name: "default"}}},
			Limits: &configv1alpha1.AgentLimits{MaxConcurrentCases: &maxConcurrentCases, TimeoutSeconds: &timeoutSeconds},
		},
		Status: configv1alpha1.AgentProfileStatus{Conditions: []metav1.Condition{{Type: configv1beta1.ConditionReady,
			Status: metav1.ConditionTrue, Reason: "Valid", Message: "Valid.", LastTransitionTime: metav1.Now()}}},
	}
}

// newProfile creates a ready profile of vexplain's runner that runs two cases at a time, each for at most timeoutSeconds,
// and returns its name.
func newProfile(timeoutSeconds int32) string {
	GinkgoHelper()
	p := agentProfile(apiName("profile"), 2, timeoutSeconds)
	ready := p.Status
	createObject(p)
	p.Status = ready
	Expect(k8sClient.Status().Update(ctx, p)).To(Succeed())
	return p.Name
}

// newExternalProfile creates a ready profile of a foreign runner at the URL, that runs two cases at a time, each for at
// most timeoutSeconds, and returns its name.
func newExternalProfile(url string, timeoutSeconds int32) string {
	GinkgoHelper()
	p := agentProfile(apiName("profile"), 2, timeoutSeconds)
	p.Spec.Runner = configv1alpha1.AgentRunner{Type: configv1alpha1.RunnerExternal, External: &configv1alpha1.ExternalRunner{
		URL: url, Audience: runnerAudience, ServiceAccountRef: runnerAccount}}
	ready := p.Status
	createObject(p)
	p.Status = ready
	Expect(k8sClient.Status().Update(ctx, p)).To(Succeed())
	return p.Name
}

// handleOf returns the handle of the attempt of the Assessment of the name, once the Assessment exists.
func handleOf(name string, attempt int32) string {
	GinkgoHelper()
	var a triagev1alpha1.Assessment
	Eventually(func() error { return k8sClient.Get(ctx, client.ObjectKey{Name: name}, &a) }, waiting, polling).
		Should(Succeed())
	return cases.Handle(name, a.UID, attempt)
}

// handles returns the handles of the case's first n hand-outs.
func handles(name string, n int32) []string {
	out := make([]string, 0, n)
	for attempt := int32(1); attempt <= n; attempt++ {
		out = append(out, handleOf(name, attempt))
	}
	return out
}

// failedQueued waits until the Assessment waits for its next hand-out with the failed hand-outs of its run.
func failedQueued(name string, failed int32) {
	GinkgoHelper()
	Eventually(func(g Gomega) {
		got := assessment(g, name)
		g.Expect(readyOf(got)).NotTo(BeNil())
		g.Expect(readyOf(got).Reason).To(Equal(triagev1alpha1.ReasonQueued))
		g.Expect(ptr.Deref(got.Status.FailedAttempts, 0)).To(Equal(failed))
	}, waiting, polling).Should(Succeed())
}

// handedTo makes the playbook hand its cases to the profile.
func handedTo(profile string) func(*configv1beta1.Playbook) {
	return func(pb *configv1beta1.Playbook) { pb.Spec.Triage.AgentProfileRef.Name = profile }
}

// submit writes the run's submission into l, as vexplain-mcp ends a run.
func submit(l ledger.Ledger, name string, attempt int32, s ledger.Submission) error {
	out, err := json.Marshal(s)
	if err != nil {
		return err
	}
	_, err = l.Append(context.Background(), name, attempt, ledger.Entry{Kind: fleetv1alpha1.LedgerEntrySubmission,
		Tool: "submit_proposal", OK: true, Output: out, Time: time.Now()})
	return err
}

// assessment reads the Assessment of the name.
func assessment(g Gomega, name string) *triagev1alpha1.Assessment {
	var a triagev1alpha1.Assessment
	g.Expect(k8sClient.Get(ctx, client.ObjectKey{Name: name}, &a)).To(Succeed())
	return &a
}

// readyOf returns the Ready condition of the Assessment.
func readyOf(a *triagev1alpha1.Assessment) *metav1.Condition {
	return meta.FindStatusCondition(a.Status.Conditions, configv1beta1.ConditionReady)
}

// runningAt waits until the Assessment runs its attempt, and the runner has its task.
func runningAt(name string, attempt int32) *triagev1alpha1.Assessment {
	GinkgoHelper()
	var got *triagev1alpha1.Assessment
	Eventually(func(g Gomega) {
		got = assessment(g, name)
		g.Expect(readyOf(got)).NotTo(BeNil())
		g.Expect(readyOf(got).Reason).To(Equal(triagev1alpha1.ReasonRunning))
		g.Expect(got.Status.Attempt).To(HaveValue(Equal(attempt)))
		g.Expect(runner.handles()).To(ContainElement(handleOf(name, attempt)))
	}, waiting, polling).Should(Succeed())
	return got
}

// queuedAt waits until the Assessment waits for its next hand-out after the attempt.
func queuedAt(name string, attempt int32) {
	GinkgoHelper()
	Eventually(func(g Gomega) {
		got := assessment(g, name)
		g.Expect(readyOf(got)).NotTo(BeNil())
		g.Expect(readyOf(got).Reason).To(Equal(triagev1alpha1.ReasonQueued))
		g.Expect(ptr.Deref(got.Status.Attempt, 0)).To(Equal(attempt))
	}, waiting, polling).Should(Succeed())
}

// poke changes the Assessment, which makes the controller look at it now, at the clock's time.
func poke(name string) {
	GinkgoHelper()
	Eventually(func(g Gomega) {
		a := assessment(g, name)
		if a.Annotations == nil {
			a.Annotations = map[string]string{}
		}
		a.Annotations["test.vexplain.bedag.ch/look"] = strconv.FormatInt(nameCounter.Add(1), 10)
		g.Expect(k8sClient.Update(ctx, a)).To(Succeed())
	}, waiting, polling).Should(Succeed())
}

// setAgent sets the agent's switch in the OperatorConfig, which the spec creates.
func setAgent(state configv1beta1.AgentState) {
	GinkgoHelper()
	Eventually(func(g Gomega) {
		var config configv1beta1.OperatorConfig
		err := k8sClient.Get(ctx, client.ObjectKey{Name: settings.ConfigName}, &config)
		if apierrors.IsNotFound(err) {
			createObject(&configv1beta1.OperatorConfig{ObjectMeta: metav1.ObjectMeta{Name: settings.ConfigName},
				Spec: configv1beta1.OperatorConfigSpec{Agent: &configv1beta1.AgentSettings{State: &state}}})
			return
		}
		g.Expect(err).NotTo(HaveOccurred())
		config.Spec.Agent = &configv1beta1.AgentSettings{State: &state}
		g.Expect(k8sClient.Update(ctx, &config)).To(Succeed())
	}, waiting, polling).Should(Succeed())
}

var _ = Describe("The Assessment controller", func() {
	BeforeEach(func() {
		runner.reset()
		// The clock runs ahead of the API server's, so that a hand-out's start, which the clock tells, is later than the
		// creation of its Assessment, which the API server stamps.
		if behind := time.Minute - time.Until(fakeClock.Now()); behind > 0 {
			fakeClock.Step(behind)
		}
	})

	It("hands out at most maxConcurrentCases of a profile at a time", func() {
		s := newScene(handedTo(newProfile(900)), sbomType)
		// The order of a hand-out: b has 3 warn resources, c 2 and a 1.
		s.open("a", 1)
		s.open("b", 3)
		s.open("c", 2)
		s.investigate(5, continuous)
		a, b, c := s.caseName("a", nil), s.caseName("b", nil), s.caseName("c", nil)

		Eventually(runner.handles, waiting, polling).Should(ConsistOf(handleOf(b, 1), handleOf(c, 1)))
		Consistently(runner.handles, 2*time.Second, polling).Should(HaveLen(2))
		queuedAt(a, 0)

		Expect(submit(hubLedger, b, 1, ledger.Submission{InputHash: s.hash("b"), Proposal: &proposal.Proposal{Outcome: "Fail",
			Message: "The fix isn't installed.", Summary: "The package is older than the fix."}})).To(Succeed())
		got := runningAt(a, 1)
		Expect(runner.handles()).To(HaveLen(3))
		Expect(got.Status.StartTime.After(got.CreationTimestamp.Time)).To(BeTrue(),
			"the start %s is the hand-out's, after the creation %s", got.Status.StartTime, got.CreationTimestamp)
	})

	It("writes the status before it sends", func() {
		profile := newProfile(900)
		s := newScene(handedTo(profile), sbomType)
		s.open("a", 1)
		type seen struct {
			reason  string
			attempt int32
			profile string
		}
		found := make(chan seen, 1)
		runner.answer(func(_ context.Context, handle string) (string, string, error) {
			name, _, _, err := cases.ParseHandle(handle)
			if err != nil {
				return "", "", err
			}
			var a triagev1alpha1.Assessment
			if err := k8sClient.Get(ctx, client.ObjectKey{Name: name}, &a); err != nil {
				return "", "", err
			}
			found <- seen{reason: readyOf(&a).Reason, attempt: ptr.Deref(a.Status.Attempt, 0),
				profile: ptr.Deref(a.Status.AgentProfile, "")}
			return "task-1", "", nil
		})
		s.investigate(5)

		var got seen
		Eventually(found, waiting, polling).Should(Receive(&got))
		Expect(got).To(Equal(seen{reason: triagev1alpha1.ReasonRunning, attempt: 1, profile: profile}))
		runner.mu.Lock()
		defer runner.mu.Unlock()
		Expect(runner.targets).To(Equal([]a2a.Target{{URL: agentURL, Audience: identity.AudienceAgent}}))
	})

	It("records a proposal from the ledger", func() {
		s := newScene(handedTo(newProfile(900)), sbomType)
		s.open("a", 1)
		s.investigate(5)
		name := s.caseName("a", nil)
		runningAt(name, 1)

		Expect(submit(hubLedger, name, 1, ledger.Submission{
			Proposal: &proposal.Proposal{Outcome: "Pass", Message: "The fix is installed.", Summary: "It holds the fix.",
				Claims: []proposal.Claim{{Text: "The image installs the fixed version.", EvidenceIDs: []string{"ev-1"}}}},
			InputHash: s.hash("a"), Repairs: 1, Usage: &ledger.Usage{Steps: 4, InputTokens: 1000, OutputTokens: 200},
			Model: "model-a",
		})).To(Succeed())

		Eventually(func(g Gomega) {
			got := assessment(g, name)
			g.Expect(readyOf(got)).NotTo(BeNil())
			g.Expect(readyOf(got).Status).To(Equal(metav1.ConditionTrue))
			g.Expect(readyOf(got).Reason).To(Equal(triagev1alpha1.ReasonJudged))
			g.Expect(got.Status.Proposal).To(Equal(&triagev1alpha1.Proposal{Outcome: triagev1alpha1.OutcomePass,
				Message: "The fix is installed.", Summary: "It holds the fix.",
				Claims: []triagev1alpha1.Claim{{Text: "The image installs the fixed version.", EvidenceIDs: []string{"ev-1"}}}}))
			g.Expect(got.Status.NoVerdict).To(BeNil())
			g.Expect(got.Status.InputHash).To(HaveValue(Equal(s.hash("a"))))
			g.Expect(got.Status.Repairs).To(HaveValue(BeEquivalentTo(1)))
			g.Expect(got.Status.Model).To(HaveValue(Equal("model-a")))
			g.Expect(got.Status.Usage).NotTo(BeNil())
			g.Expect(got.Status.Usage.Steps).To(HaveValue(BeEquivalentTo(4)))
			g.Expect(got.Status.Usage.InputTokens).To(HaveValue(BeEquivalentTo(1000)))
			g.Expect(got.Status.Usage.OutputTokens).To(HaveValue(BeEquivalentTo(200)))
			g.Expect(got.Status.CompletionTime).NotTo(BeNil())
			g.Expect(got.Labels).To(HaveKeyWithValue(triagev1alpha1.LabelOutcome, "Pass"))
		}, waiting, polling).Should(Succeed())
	})

	It("records a no-verdict from the ledger", func() {
		s := newScene(handedTo(newProfile(900)), sbomType)
		s.open("a", 1)
		s.investigate(5)
		name := s.caseName("a", nil)
		runningAt(name, 1)

		Expect(submit(hubLedger, name, 1, ledger.Submission{InputHash: s.hash("a"), NoVerdict: &proposal.NoVerdict{
			Reason: string(triagev1alpha1.NoVerdictMaxSteps), Message: "The steps ran out.",
			MissingEvidence: []string{"the vendor's advisory"}}})).To(Succeed())

		Eventually(func(g Gomega) {
			got := assessment(g, name)
			g.Expect(readyOf(got).Reason).To(Equal(triagev1alpha1.ReasonJudged))
			g.Expect(got.Status.Proposal).To(BeNil())
			g.Expect(got.Status.NoVerdict).To(Equal(&triagev1alpha1.NoVerdict{Reason: triagev1alpha1.NoVerdictMaxSteps,
				Message: "The steps ran out.", MissingEvidence: []string{"the vendor's advisory"}}))
			g.Expect(got.Labels).To(HaveKeyWithValue(triagev1alpha1.LabelOutcome, triagev1alpha1.OutcomeLabelNoVerdict))
		}, waiting, polling).Should(Succeed())
	})

	It("hands a failed run out again after a pause, five times at most, and five times again on new evidence", func() {
		runner.answer(func(context.Context, string) (string, string, error) {
			return "", "", errors.New("the runner is away")
		})
		s := newScene(handedTo(newProfile(900)), sbomType)
		s.open("a", 1)
		s.investigate(5, continuous)
		name := s.caseName("a", nil)
		Eventually(runner.handles, waiting, polling).Should(Equal(handles(name, 1)))
		failedQueued(name, 1)

		// Each failed hand-out is followed by a pause from its start: 15, 30, 60 and 120 seconds.
		for i, pause := range []time.Duration{15, 30, 60, 120} {
			fakeClock.Step(pause*time.Second - time.Second)
			poke(name)
			Consistently(runner.handles, time.Second, polling).Should(HaveLen(i+1), "before the pause of %ds", pause)
			fakeClock.Step(time.Second)
			poke(name)
			Eventually(runner.handles, waiting, polling).Should(Equal(handles(name, int32(i+2))))
		}
		Eventually(func(g Gomega) {
			got := assessment(g, name)
			g.Expect(readyOf(got).Reason).To(Equal(triagev1alpha1.ReasonJudged))
			g.Expect(got.Status.Attempt).To(HaveValue(BeEquivalentTo(5)))
			g.Expect(got.Status.FailedAttempts).To(HaveValue(BeEquivalentTo(5)))
			g.Expect(got.Status.NoVerdict).NotTo(BeNil())
			g.Expect(got.Status.NoVerdict.Reason).To(Equal(triagev1alpha1.NoVerdictRunnerError))
			g.Expect(got.Status.NoVerdict.Message).To(HavePrefix("5 hand-outs failed: 5 runner errors; the last: "))
			g.Expect(got.Status.NoVerdict.Message).To(ContainSubstring("the runner is away"))
			// The run left no hash, so the case's evidence at its end is what it was judged on.
			g.Expect(got.Status.InputHash).To(HaveValue(Equal(s.hash("a"))))
		}, waiting, polling).Should(Succeed())
		Consistently(runner.handles, 2*time.Second, polling).Should(Equal(handles(name, 5)))

		// On new evidence the case is a new run, with its five hand-outs: the first failure queues it again.
		handedOutAgainOnlyOnNewEvidence(s, name, handles(name, 5))
		failedQueued(name, 1)
	})

	It("hands a case that the agent's switch cancelled out again without counting a failed hand-out", func() {
		var sent atomic.Int32
		runner.answer(func(_ context.Context, handle string) (string, string, error) {
			if sent.Add(1) <= 4 {
				return "", "", errors.New("the runner is away")
			}
			return "task-" + handle, handle, nil
		})
		s := newScene(handedTo(newProfile(900)), sbomType)
		s.open("a", 1)
		s.investigate(5, continuous)
		name := s.caseName("a", nil)
		for i, pause := range []time.Duration{15, 30, 60, 120} {
			failedQueued(name, int32(i+1))
			fakeClock.Step(pause * time.Second)
			poke(name)
		}
		Eventually(func(g Gomega) {
			g.Expect(runningAt(name, 5).Status.Task).NotTo(BeNil())
			g.Expect(assessment(g, name).Status.FailedAttempts).To(HaveValue(BeEquivalentTo(4)))
		}, waiting, polling).Should(Succeed())

		setAgent(configv1beta1.AgentStateDisabled)
		Eventually(runner.cancelled, waiting, polling).Should(Equal([]string{"task-" + handleOf(name, 5)}))
		failedQueued(name, 4)

		// Enabled again, the agent gets the case at once, as its fifth try; its task fails, which is the fifth failure.
		runner.tasks(a2a.StateFailed)
		setAgent(configv1beta1.AgentStateEnabled)
		Eventually(func(g Gomega) {
			got := assessment(g, name)
			g.Expect(readyOf(got).Reason).To(Equal(triagev1alpha1.ReasonJudged))
			g.Expect(got.Status.Attempt).To(HaveValue(BeEquivalentTo(6)))
			g.Expect(got.Status.FailedAttempts).To(HaveValue(BeEquivalentTo(5)))
			g.Expect(got.Status.NoVerdict.Message).To(HavePrefix(
				"5 hand-outs failed: 4 runner errors, 1 failed task; the last: the runner's task failed"))
		}, waiting, polling).Should(Succeed())
		Expect(runner.handles()).To(Equal(handles(name, 6)))
	})

	It("records another profile's case while a runner doesn't answer, and ends the silent run at its deadline", func() {
		const silentURL = "https://silent.example/a2a"
		runner.silence(silentURL)
		quiet := newScene(handedTo(newExternalProfile(silentURL, 60)), sbomType)
		quiet.open("a", 1)
		quiet.investigate(5)
		a := quiet.caseName("a", nil)
		Eventually(func(g Gomega) {
			g.Expect(runningAt(a, 1).Status.Task).NotTo(BeNil())
			g.Expect(runner.questions()).To(BeNumerically(">", 0))
		}, waiting, polling).Should(Succeed())

		other := newScene(handedTo(newProfile(900)), sbomType)
		other.open("b", 1)
		other.investigate(5)
		b := other.caseName("b", nil)
		runningAt(b, 1)
		Expect(submit(hubLedger, b, 1, ledger.Submission{InputHash: other.hash("b"), NoVerdict: &proposal.NoVerdict{
			Reason: string(triagev1alpha1.NoVerdictGaveUp), Message: nothingToGoOn}})).To(Succeed())
		// Well within the time that the silent runner holds a question.
		Eventually(func(g Gomega) {
			g.Expect(readyOf(assessment(g, b)).Reason).To(Equal(triagev1alpha1.ReasonJudged))
		}, 3*time.Second, polling).Should(Succeed())

		fakeClock.Step(61 * time.Second)
		poke(a)
		// Its hand-out failed at the deadline, and its pause is over, so it is out again as its second attempt.
		Eventually(func(g Gomega) {
			got := assessment(g, a)
			g.Expect(got.Status.FailedAttempts).To(HaveValue(BeEquivalentTo(1)))
			g.Expect(got.Status.Attempt).To(HaveValue(BeEquivalentTo(2)))
		}, 3*time.Second, polling).Should(Succeed())
	})

	It("doesn't hand out again a case whose no-verdict came before get_case, until its evidence changes", func() {
		s := newScene(handedTo(newProfile(900)), sbomType)
		s.open("a", 1)
		s.investigate(5, continuous)
		name := s.caseName("a", nil)
		runningAt(name, 1)

		Expect(submit(hubLedger, name, 1, ledger.Submission{NoVerdict: &proposal.NoVerdict{
			Reason: string(triagev1alpha1.NoVerdictGaveUp), Message: nothingToGoOn}})).To(Succeed())
		Eventually(func(g Gomega) {
			got := assessment(g, name)
			g.Expect(readyOf(got).Reason).To(Equal(triagev1alpha1.ReasonJudged))
			g.Expect(got.Status.NoVerdict).NotTo(BeNil())
			g.Expect(got.Status.InputHash).To(HaveValue(Equal(s.hash("a"))))
		}, waiting, polling).Should(Succeed())
		handedOutAgainOnlyOnNewEvidence(s, name, []string{handleOf(name, 1)})
	})

	It("ends a finished task without a submission as RunnerNoSubmission, after its grace", func() {
		for _, finished := range []struct {
			what   string
			answer func(ctx context.Context, handle string) (string, string, error)
			// done waits until the controller knows that the runner is done.
			done func(name string)
		}{{
			what: "a task that the runner says is completed",
			done: func(name string) {
				Eventually(func(g Gomega) {
					g.Expect(assessment(g, name).Status.Task).NotTo(BeNil())
					g.Expect(runner.questions()).To(BeNumerically(">", 0))
				}, waiting, polling).Should(Succeed())
			},
		}, {
			what:   "a call that the runner answered without a task, once the agent was done",
			answer: func(context.Context, string) (string, string, error) { return "", "", nil },
			done: func(name string) {
				Eventually(func(g Gomega) {
					g.Expect(readyOf(assessment(g, name)).Message).To(ContainSubstring("answered attempt 1 without a task"))
				}, waiting, polling).Should(Succeed())
			},
		}} {
			By(finished.what)
			runner.reset()
			runner.tasks(a2a.StateCompleted)
			if finished.answer != nil {
				runner.answer(finished.answer)
			}
			s := newScene(handedTo(newProfile(900)), sbomType)
			s.open("a", 1)
			s.investigate(5)
			name := s.caseName("a", nil)
			runningAt(name, 1)
			finished.done(name)

			fakeClock.Step(29 * time.Second)
			poke(name)
			Consistently(func(g Gomega) {
				g.Expect(readyOf(assessment(g, name)).Reason).To(Equal(triagev1alpha1.ReasonRunning))
			}, time.Second, polling).Should(Succeed())

			fakeClock.Step(2 * time.Second)
			poke(name)
			Eventually(func(g Gomega) {
				got := assessment(g, name)
				g.Expect(readyOf(got).Reason).To(Equal(triagev1alpha1.ReasonJudged))
				g.Expect(got.Status.NoVerdict).NotTo(BeNil())
				g.Expect(got.Status.NoVerdict.Reason).To(Equal(triagev1alpha1.NoVerdictRunnerNoSubmission))
			}, waiting, polling).Should(Succeed())
			Expect(runner.handles()).To(HaveLen(1))
		}
	})

	It("waits for the deadline of a run it knows nothing about, then hands it out again", func() {
		profile := newProfile(60)
		s := newScene(handedTo(profile), sbomType)
		// The Investigation selects nothing, so the case is the one that a manager before a restart handed out.
		inv := s.investigate(5, continuous)
		name := s.caseName("x", nil)
		createObject(&triagev1alpha1.Assessment{
			ObjectMeta: metav1.ObjectMeta{Name: name, Labels: map[string]string{triagev1alpha1.LabelPlaybook: s.playbook}},
			Spec: triagev1alpha1.AssessmentSpec{PlaybookRef: triagev1alpha1.PlaybookReference{Name: s.playbook},
				Subject: triagev1alpha1.Subject{Group: subjectGroup, Kind: subjectKind, Name: "x"}},
		})
		Eventually(func(g Gomega) {
			a := assessment(g, name)
			a.Status = runStatus(profile, inv, fakeClock.Now())
			g.Expect(k8sClient.Status().Update(ctx, a)).To(Succeed())
		}, waiting, polling).Should(Succeed())

		Consistently(runner.handles, time.Second, polling).Should(BeEmpty())
		fakeClock.Step(59 * time.Second)
		poke(name)
		Consistently(runner.handles, time.Second, polling).Should(BeEmpty())

		fakeClock.Step(2 * time.Second)
		poke(name)
		runningAt(name, 2)
		Expect(runner.handles()).To(Equal([]string{handleOf(name, 2)}))
	})

	It("cancels the running cases when the agent is disabled, and queues them again", func() {
		s := newScene(handedTo(newProfile(900)), sbomType)
		s.open("a", 1)
		s.investigate(5)
		name := s.caseName("a", nil)
		Eventually(func(g Gomega) { g.Expect(runningAt(name, 1).Status.Task).NotTo(BeNil()) }, waiting, polling).Should(Succeed())

		setAgent(configv1beta1.AgentStateDisabled)
		Eventually(runner.cancelled, waiting, polling).Should(Equal([]string{"task-" + handleOf(name, 1)}))
		queuedAt(name, 1)
		Consistently(runner.handles, 2*time.Second, polling).Should(HaveLen(1))

		// Enabled again, the agent gets the case as its next attempt, whose ledger is its own.
		setAgent(configv1beta1.AgentStateEnabled)
		runningAt(name, 2)
	})

	It("cancels a running case that its only Investigation no longer wants", func() {
		s := newScene(handedTo(newProfile(900)), sbomType)
		s.open("a", 1)
		inv := s.investigate(5)
		name := s.caseName("a", nil)
		Eventually(func(g Gomega) { g.Expect(runningAt(name, 1).Status.Task).NotTo(BeNil()) }, waiting, polling).Should(Succeed())

		Eventually(func(g Gomega) {
			var got triagev1alpha1.Investigation
			g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(inv), &got)).To(Succeed())
			got.Spec.State = ptr.To(triagev1alpha1.InvestigationDisabled)
			g.Expect(k8sClient.Update(ctx, &got)).To(Succeed())
		}, waiting, polling).Should(Succeed())

		Eventually(runner.cancelled, waiting, polling).Should(Equal([]string{"task-" + handleOf(name, 1)}))
		// It had no earlier run, so the withdrawal deletes it.
		Eventually(s.assessments, waiting, polling).Should(BeEmpty())
		Expect(runner.handles()).To(HaveLen(1))
	})

	It("sums an Investigation's cases and usage", func() {
		s := newScene(handedTo(newProfile(900)), sbomType)
		s.open("a", 1)
		s.open("b", 2)
		inv := s.investigate(5, continuous)
		a, b := s.caseName("a", nil), s.caseName("b", nil)
		runningAt(a, 1)
		runningAt(b, 1)
		status(inv, func(g Gomega, got *triagev1alpha1.Investigation) {
			g.Expect(got.Status.Cases.Running).To(HaveValue(BeEquivalentTo(2)))
			g.Expect(got.Status.Cases.Judged).To(HaveValue(BeEquivalentTo(0)))
		})

		for image, tokens := range map[string]int64{"a": 100, "b": 200} {
			Expect(submit(hubLedger, s.caseName(image, nil), 1, ledger.Submission{InputHash: s.hash(image),
				NoVerdict: &proposal.NoVerdict{Reason: string(triagev1alpha1.NoVerdictGaveUp), Message: "Not enough."},
				Usage:     &ledger.Usage{Steps: 1, InputTokens: tokens, OutputTokens: tokens / 10}})).To(Succeed())
		}
		status(inv, func(g Gomega, got *triagev1alpha1.Investigation) {
			g.Expect(got.Status.Cases.Running).To(HaveValue(BeEquivalentTo(0)))
			g.Expect(got.Status.Cases.Judged).To(HaveValue(BeEquivalentTo(2)))
			g.Expect(got.Status.Usage).To(Equal(&triagev1alpha1.Usage{InputTokens: ptr.To[int64](300),
				OutputTokens: ptr.To[int64](30)}))
		})
	})

	It("deletes a deleted Assessment's ledger entries, of every attempt, before it goes", func() {
		s := newScene(handedTo(newProfile(900)), sbomType)
		s.open("a", 1)
		s.investigate(1)
		name, other := s.caseName("a", nil), s.caseName("other", nil)
		runningAt(name, 1)
		for _, run := range []struct {
			name    string
			attempt int32
		}{{name, 1}, {name, 2}, {other, 1}} {
			_, err := hubLedger.Append(ctx, run.name, run.attempt, ledger.Entry{Kind: fleetv1alpha1.LedgerEntryContext,
				OK: true, Output: []byte("context"), Time: time.Now()})
			Expect(err).NotTo(HaveOccurred())
		}
		entriesOf := func(assessment string) []string {
			var list fleetv1alpha1.LedgerEntryList
			Expect(hub.List(ctx, &list, client.MatchingLabels{fleetv1alpha1.LabelAssessment: fleetv1alpha1.LedgerEntry{
				Assessment: assessment}.DerivedLabels()[fleetv1alpha1.LabelAssessment]})).To(Succeed())
			names := make([]string, 0, len(list.Items))
			for _, e := range list.Items {
				names = append(names, e.Name)
			}
			return names
		}
		Expect(entriesOf(name)).To(HaveLen(2))
		DeferCleanup(func() {
			for _, e := range entriesOf(other) {
				Expect(hub.Delete(ctx, &fleetv1alpha1.LedgerEntry{ObjectMeta: metav1.ObjectMeta{Name: e}})).To(Succeed())
			}
		})

		first := handleOf(name, 1)
		Expect(k8sClient.Delete(ctx, &triagev1alpha1.Assessment{ObjectMeta: metav1.ObjectMeta{Name: name}})).To(Succeed())
		Eventually(func() bool {
			return apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKey{Name: name}, &triagev1alpha1.Assessment{}))
		}, waiting, polling).Should(BeTrue())
		// The entries were gone before the Assessment was.
		Expect(entriesOf(name)).To(BeEmpty())
		Expect(entriesOf(other)).To(HaveLen(1))
		Expect(runner.cancelled()).To(Equal([]string{"task-" + first}))
	})
})

// handedOutAgainOnlyOnNewEvidence checks that the Investigation's next pass leaves the judged case of the image a alone
// while its evidence is the same, the runner having been sent before, and hands it out again once its evidence changed.
func handedOutAgainOnlyOnNewEvidence(s *scene, name string, before []string) {
	GinkgoHelper()
	tick(tickEach)
	Consistently(runner.handles, 2*time.Second, polling).Should(Equal(before))

	s.reset()
	s.record(sbomType, "a", `{"packages":["a","another"]}`)
	tick(tickEach)
	Eventually(runner.handles, waiting, polling).Should(ContainElement(handleOf(name, int32(len(before)+1))))
}

// runStatus is the status of a case that a manager handed to the profile at start, as its write before the Send left it.
func runStatus(profile string, inv *triagev1alpha1.Investigation, start time.Time) triagev1alpha1.AssessmentStatus {
	return triagev1alpha1.AssessmentStatus{
		Attempt: ptr.To[int32](1), StartTime: &metav1.Time{Time: start}, AgentProfile: &profile,
		InvestigationRef: &triagev1alpha1.InvestigationReference{Namespace: inv.Namespace, Name: inv.Name, UID: string(inv.UID)},
		Conditions: []metav1.Condition{{Type: configv1beta1.ConditionReady, Status: metav1.ConditionFalse,
			Reason: triagev1alpha1.ReasonRunning, Message: "Running.", LastTransitionTime: metav1.Now()}},
	}
}

// A run's ledger is its own: the controller over a fake API server, with a ledger in memory, whose clock a test moves.
type runs struct {
	c          client.WithWatch
	reconciler reconcile.Reconciler
	ledger     ledger.Ledger
	runner     *fakeRunner
	clock      *testingclock.FakeClock
	name       string
	inv        *triagev1alpha1.Investigation
}

// runUID is the UID of the Assessment of newRuns, and runInvestigationUID that of its Investigation.
const (
	runUID              = "c0ffee00-0000-4000-8000-000000000003"
	runInvestigationUID = "5b0c1f8e-0000-4000-8000-000000000002"
)

// handle returns the handle of the attempt of the Assessment of newRuns.
func (r *runs) handle(attempt int32) string { return cases.Handle(r.name, runUID, attempt) }

// runsSetup is what a test changes of the world of newRuns before it starts: the controller's options, the objects
// besides the Assessment, the profile and its playbook and Investigation, what fails, and the ledger that the
// controller reads.
type runsSetup struct {
	o       triage.Options
	profile *configv1alpha1.AgentProfile
	objects []client.Object
	funcs   interceptor.Funcs
	ledger  func(ledger.Ledger) ledger.Ledger
}

// newRuns returns a fake API server with a ready profile whose runs time out after a minute, its playbook, an enabled
// Investigation, and the Assessment of one of its cases with the status that status gives it, as configure changes the
// setup.
func newRuns(t *testing.T, status func(inv *triagev1alpha1.Investigation, now time.Time) triagev1alpha1.AssessmentStatus,
	configure ...func(*runsSetup)) *runs {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		configv1alpha1.AddToScheme, configv1beta1.AddToScheme, triagev1alpha1.AddToScheme, fleetv1alpha1.AddToScheme, fleetv1beta1.AddToScheme,
	} {
		require.NoError(t, add(scheme))
	}
	r := &runs{ledger: ledger.NewMemory(), runner: &fakeRunner{}, clock: testingclock.NewFakeClock(time.Now()),
		inv: investigationOf()}
	r.runner.reset()
	r.inv.UID = runInvestigationUID
	subject := triagev1alpha1.Subject{Group: subjectGroup, Kind: subjectKind, Name: "a"}
	r.name = triagev1alpha1.CaseName(playbookName, subject, nil)
	a := &triagev1alpha1.Assessment{
		ObjectMeta: metav1.ObjectMeta{Name: r.name, UID: runUID, Labels: map[string]string{triagev1alpha1.LabelPlaybook: playbookName},
			Finalizers: []string{ledgerFinalizer}},
		Spec:   triagev1alpha1.AssessmentSpec{PlaybookRef: triagev1alpha1.PlaybookReference{Name: playbookName}, Subject: subject},
		Status: status(r.inv, r.clock.Now()),
	}
	setup := &runsSetup{
		o: triage.Options{
			Evidence: &evidence.Fake{}, A2A: r.runner, MCPURL: mcpURL, AgentURL: agentURL,
			OperatorNamespace: "vexplain-system", Clock: r.clock,
		},
		profile: agentProfile("default", 2, 60),
		ledger:  func(l ledger.Ledger) ledger.Ledger { return l },
	}
	for _, f := range configure {
		f(setup)
	}
	objects := append([]client.Object{setup.profile, triagePlaybook(playbookName), r.inv, a}, setup.objects...)
	r.c = fake.NewClientBuilder().WithScheme(scheme).WithObjects(objects...).
		WithStatusSubresource(&configv1alpha1.AgentProfile{}, &triagev1alpha1.Investigation{}, &triagev1alpha1.Assessment{}).
		WithInterceptorFuncs(setup.funcs).Build()
	setup.o.Hub, setup.o.Ledger = r.c, setup.ledger(r.ledger)
	r.reconciler = triage.NewAssessmentReconciler(r.c, setup.o, func(string) {})
	return r
}

// look looks at the Assessment once, and returns the error of the look.
func (r *runs) look(t *testing.T) error {
	t.Helper()
	_, err := r.reconciler.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKey{Name: r.name}})
	return err
}

// reconcile looks at the Assessment once, which must succeed.
func (r *runs) reconcile(t *testing.T) {
	t.Helper()
	require.NoError(t, r.look(t))
}

// until looks at the Assessment until holds says yes of it: a call that the controller made outside its look has
// returned and been seen.
func (r *runs) until(t *testing.T, holds func(*triagev1alpha1.Assessment) bool) {
	t.Helper()
	require.Eventually(t, func() bool {
		r.reconcile(t)
		return holds(r.get(t))
	}, waiting, 10*time.Millisecond)
}

// get reads the Assessment.
func (r *runs) get(t *testing.T) *triagev1alpha1.Assessment {
	t.Helper()
	var a triagev1alpha1.Assessment
	require.NoError(t, r.c.Get(t.Context(), client.ObjectKey{Name: r.name}, &a))
	return &a
}

// submit writes the attempt's submission into the ledger.
func (r *runs) submit(t *testing.T, attempt int32, outcome string) {
	t.Helper()
	require.NoError(t, submit(r.ledger, r.name, attempt, ledger.Submission{InputHash: hash, Proposal: &proposal.Proposal{
		Outcome: outcome, Message: "Attempt " + strconv.Itoa(int(attempt)) + ".", Summary: "What it found."}}))
}

// queuedBy is the status of a case that the Investigation queued.
func queuedBy(inv *triagev1alpha1.Investigation, _ time.Time) triagev1alpha1.AssessmentStatus {
	return triagev1alpha1.AssessmentStatus{
		InvestigationRef: &triagev1alpha1.InvestigationReference{Namespace: inv.Namespace, Name: inv.Name, UID: string(inv.UID)},
		Conditions: []metav1.Condition{{Type: configv1beta1.ConditionReady, Status: metav1.ConditionFalse,
			Reason: triagev1alpha1.ReasonQueued, Message: "Waiting for the agent.", LastTransitionTime: metav1.Now()}},
	}
}

// runningDefault is the status of a case that a manager handed to the profile default at the start of the test.
func runningDefault(inv *triagev1alpha1.Investigation, now time.Time) triagev1alpha1.AssessmentStatus {
	return runStatus("default", inv, now)
}

// failing answers every Send with an error.
func failing(context.Context, string) (string, string, error) {
	return "", "", errors.New("the runner is away")
}

// A submission of attempt 1 that arrives once attempt 2 runs, as from a runner that was given up on at its deadline,
// changes nothing: only the current attempt's submission is read, and attempt 2's is recorded.
func TestALateSubmissionOfAnEarlierAttemptIsIgnored(t *testing.T) {
	r := newRuns(t, queuedBy)

	r.reconcile(t) // hands out attempt 1
	r.until(t, func(a *triagev1alpha1.Assessment) bool { return a.Status.Task != nil })
	require.Equal(t, "task-"+r.handle(1), r.get(t).Status.Task.ID)

	r.clock.Step(61 * time.Second)
	r.reconcile(t) // the deadline passed: cancelled, queued again, and handed out as attempt 2, its pause being over
	require.Eventually(t, func() bool { return slices.Equal(r.runner.cancelled(), []string{"task-" + r.handle(1)}) },
		waiting, 10*time.Millisecond)
	require.Eventually(t, func() bool { return len(r.runner.handles()) == 2 }, waiting, 10*time.Millisecond)
	require.Equal(t, []string{r.handle(1), r.handle(2)}, r.runner.handles())
	before := r.get(t)
	require.Equal(t, ptr.To[int32](2), before.Status.Attempt)
	require.Equal(t, ptr.To[int32](1), before.Status.FailedAttempts)
	require.Equal(t, triagev1alpha1.ReasonRunning, readyOf(before).Reason)

	r.submit(t, 1, "Pass")
	r.reconcile(t)
	after := r.get(t)
	require.Equal(t, triagev1alpha1.ReasonRunning, readyOf(after).Reason)
	require.Nil(t, after.Status.Proposal)
	require.Nil(t, after.Status.NoVerdict)
	require.NotContains(t, after.Labels, triagev1alpha1.LabelOutcome)

	r.submit(t, 2, "Fail")
	r.reconcile(t)
	judged := r.get(t)
	require.Equal(t, triagev1alpha1.ReasonJudged, readyOf(judged).Reason)
	require.Equal(t, ptr.To[int32](2), judged.Status.Attempt)
	require.Nil(t, judged.Status.FailedAttempts, "a run that ended with a submission counts no failed hand-out")
	require.NotNil(t, judged.Status.Proposal)
	require.Equal(t, triagev1alpha1.OutcomeFail, judged.Status.Proposal.Outcome)
	require.Equal(t, "Attempt 2.", judged.Status.Proposal.Message)
	require.Equal(t, "Fail", judged.Labels[triagev1alpha1.LabelOutcome])
	require.Len(t, r.runner.handles(), 2)
}

// A manager that restarted while a case ran knows nothing of the call that it lost, nor its task: it waits, sends
// nothing, and records the runner's own submission once it is in the ledger.
func TestARestartFindsTheSubmissionOfACallItLost(t *testing.T) {
	r := newRuns(t, runningDefault)

	r.reconcile(t)
	require.Equal(t, triagev1alpha1.ReasonRunning, readyOf(r.get(t)).Reason)

	r.clock.Step(30 * time.Second)
	r.submit(t, 1, "Fail")
	r.reconcile(t)
	got := r.get(t)
	require.Equal(t, triagev1alpha1.ReasonJudged, readyOf(got).Reason)
	require.Equal(t, triagev1alpha1.OutcomeFail, got.Status.Proposal.Outcome)
	require.Equal(t, ptr.To(hash), got.Status.InputHash)
	require.Equal(t, ptr.To[int32](1), got.Status.Attempt)
	require.Empty(t, r.runner.handles(), "the case was sent again")
	require.Empty(t, r.runner.cancelled())

	// A later look changes nothing: the case ended once.
	r.reconcile(t)
	require.Equal(t, got.Status, r.get(t).Status)
	require.Empty(t, r.runner.handles())
}

// A Send that the runner holds past the deadline is cancelled, and the hand-out counts as failed.
func TestASendStillOpenAtTheDeadlineIsCancelled(t *testing.T) {
	r := newRuns(t, queuedBy)
	ended := make(chan error, 1)
	r.runner.answer(func(ctx context.Context, _ string) (string, string, error) {
		<-ctx.Done()
		ended <- ctx.Err()
		return "", "", ctx.Err()
	})

	r.reconcile(t)
	require.Eventually(t, func() bool { return len(r.runner.handles()) == 1 }, waiting, 10*time.Millisecond)
	r.clock.Step(61 * time.Second)
	r.reconcile(t)
	select {
	case err := <-ended:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(waiting):
		t.Fatal("the open Send wasn't cancelled")
	}
	// The hand-out failed, and its pause is over: the case is out again, as its next attempt.
	got := r.get(t)
	require.Equal(t, ptr.To[int32](1), got.Status.FailedAttempts)
	require.Equal(t, ptr.To[int32](2), got.Status.Attempt)
}

// vexplain-agent's certificate is checked against vexplain's own authority's bundle as it is at each hand-out, so that
// a renewed authority needs no restart.
func TestABuiltinTargetReadsTheAuthoritysBundleAtEachHandOut(t *testing.T) {
	var bundle atomic.Value
	bundle.Store([]byte("first bundle"))
	r := newRuns(t, queuedBy, func(s *runsSetup) {
		s.o.AgentCABundle = func(context.Context) ([]byte, error) { return bundle.Load().([]byte), nil }
	})
	r.runner.answer(failing)

	r.reconcile(t)
	r.until(t, func(a *triagev1alpha1.Assessment) bool { return ptr.Deref(a.Status.FailedAttempts, 0) == 1 })
	bundle.Store([]byte("renewed bundle"))
	r.clock.Step(15 * time.Second)
	r.until(t, func(*triagev1alpha1.Assessment) bool { return len(r.runner.sentTo()) == 2 })

	require.Equal(t, []a2a.Target{
		{URL: agentURL, Audience: identity.AudienceAgent, CABundle: []byte("first bundle")},
		{URL: agentURL, Audience: identity.AudienceAgent, CABundle: []byte("renewed bundle")},
	}, r.runner.sentTo())
}

// A foreign agent's certificate is checked against its profile's caBundle, and without one against the client's
// roots, which a target without a bundle leaves to the client.
func TestAnExternalTargetCarriesItsProfilesBundle(t *testing.T) {
	for name, caBundle := range map[string][]byte{"with a caBundle": []byte("the agent's bundle"), "without": nil} {
		t.Run(name, func(t *testing.T) {
			r := newRuns(t, queuedBy, func(s *runsSetup) {
				s.profile.Spec.Runner = configv1alpha1.AgentRunner{Type: configv1alpha1.RunnerExternal,
					External: &configv1alpha1.ExternalRunner{URL: runnerURL, Audience: runnerAudience,
						ServiceAccountRef: runnerAccount,
						CABundle:          caBundle}}
			})
			r.reconcile(t)
			require.Eventually(t, func() bool { return len(r.runner.sentTo()) == 1 }, waiting, 10*time.Millisecond)
			require.Equal(t, a2a.Target{URL: runnerURL, Audience: runnerAudience, CABundle: caBundle},
				r.runner.sentTo()[0])
		})
	}
}

// Every look of a judged case whose outcome label doesn't say what its status holds sets the label again, as after a
// label write that failed once its status was written.
func TestAJudgedCaseGetsTheLabelOfItsStatus(t *testing.T) {
	r := newRuns(t, func(inv *triagev1alpha1.Investigation, now time.Time) triagev1alpha1.AssessmentStatus {
		st := runStatus("default", inv, now)
		st.Conditions[0].Status, st.Conditions[0].Reason = metav1.ConditionTrue, triagev1alpha1.ReasonJudged
		st.NoVerdict = &triagev1alpha1.NoVerdict{Reason: triagev1alpha1.NoVerdictGaveUp, Message: nothingToGoOn}
		return st
	})
	r.reconcile(t)
	require.Equal(t, triagev1alpha1.OutcomeLabelNoVerdict, r.get(t).Labels[triagev1alpha1.LabelOutcome])
}

// With room for one case among three waiting ones, the one with the most warn resources goes first, and the hub is
// asked for the waiting subjects' results alone: not for a subject that no case waits on.
func TestTheQueuesOrderReadsTheWaitingSubjectsAlone(t *testing.T) {
	var seen []string
	warns := map[string]int{"a": 1, "b": 3, "c": 2, "d": 5}
	r := newRuns(t, queuedBy, func(s *runsSetup) {
		s.profile = agentProfile("default", 1, 60)
		inv := &triagev1alpha1.Investigation{ObjectMeta: metav1.ObjectMeta{Namespace: "soc", Name: "look",
			UID: runInvestigationUID}}
		for _, name := range []string{"b", "c"} {
			subject := triagev1alpha1.Subject{Group: subjectGroup, Kind: subjectKind, Name: name}
			s.objects = append(s.objects, &triagev1alpha1.Assessment{
				ObjectMeta: metav1.ObjectMeta{Name: triagev1alpha1.CaseName(playbookName, subject, nil), UID: types.UID("uid-" + name),
					Labels:     map[string]string{triagev1alpha1.LabelPlaybook: playbookName},
					Finalizers: []string{ledgerFinalizer}},
				Spec: triagev1alpha1.AssessmentSpec{PlaybookRef: triagev1alpha1.PlaybookReference{Name: playbookName},
					Subject: subject},
				Status: queuedBy(inv, time.Time{}),
			})
		}
		for image, n := range warns {
			for i := range n {
				res := resultOf(playbookName, imageRef(image), nil, workload(image+strconv.Itoa(i)), warn)
				res.Name, res.Labels = fleetv1beta1.ResultName(res.Playbook, res.Subject, res.Finding, res.Resource),
					res.DerivedLabels()
				s.objects = append(s.objects, &res)
			}
		}
		s.funcs.List = func(ctx context.Context, c client.WithWatch, l client.ObjectList, opts ...client.ListOption) error {
			if _, ok := l.(*fleetv1beta1.ResultList); ok {
				seen = append(seen, new(client.ListOptions).ApplyOptions(opts).LabelSelector.String())
			}
			return c.List(ctx, l, opts...)
		}
	})

	r.reconcile(t)

	var list triagev1alpha1.AssessmentList
	require.NoError(t, r.c.List(t.Context(), &list))
	running := []string{}
	for _, a := range list.Items {
		if ready := meta.FindStatusCondition(a.Status.Conditions, configv1beta1.ConditionReady); ready != nil &&
			ready.Reason == triagev1alpha1.ReasonRunning {
			running = append(running, a.Spec.Subject.Name)
		}
	}
	require.Equal(t, []string{"b"}, running)
	require.Len(t, seen, 3)
	for _, subject := range []string{"a", "b", "c"} {
		require.Contains(t, seen, labels.SelectorFromSet(labels.Set{
			fleetv1beta1.LabelPlaybook: playbookName, fleetv1beta1.LabelSubject: imageRef(subject).LabelValue(),
			fleetv1beta1.LabelFinding: fleetv1beta1.FindingNone,
		}).String())
	}
}

// failingLedger is a ledger whose reads of a submission fail with err.
type failingLedger struct {
	ledger.Ledger
	err error
}

func (l failingLedger) Submission(context.Context, string, int32) (*ledger.Submission, error) {
	return nil, l.err
}

// A submission that can't be recorded never keeps the deadline from ending its case: one that can't be recorded for
// good ends the case at once, and one whose reading fails ends it at the deadline.
func TestASubmissionThatCantBeRecordedEndsItsCase(t *testing.T) {
	refusedStatus := apierrors.NewInvalid(schema.GroupKind{Group: triagev1alpha1.GroupVersion.Group, Kind: "Assessment"},
		"a", field.ErrorList{field.Invalid(field.NewPath("status", "proposal"), "", "refused")})
	for _, tc := range []struct {
		name      string
		configure func(*runsSetup)
		submit    func(r *runs)
		// atOnce says that the case ends at the first look, and message what its no-verdict says.
		atOnce  bool
		message string
	}{{
		name: "a submission that doesn't decode",
		submit: func(r *runs) {
			_, err := r.ledger.Append(context.Background(), r.name, 1, ledger.Entry{Kind: fleetv1alpha1.LedgerEntrySubmission,
				OK: true, Output: []byte("{not json"), Time: time.Now()})
			require.NoError(t, err)
		},
		atOnce: true, message: "submission can't be read",
	}, {
		name: "a status that the API refuses",
		configure: func(s *runsSetup) {
			s.funcs.SubResourceUpdate = func(ctx context.Context, c client.Client, sub string, obj client.Object,
				opts ...client.SubResourceUpdateOption) error {
				if a, ok := obj.(*triagev1alpha1.Assessment); ok && a.Status.Proposal != nil {
					return refusedStatus
				}
				return c.SubResource(sub).Update(ctx, obj, opts...)
			}
		},
		submit:  func(r *runs) { r.submit(t, 1, "Pass") },
		atOnce:  true,
		message: "refuses attempt 1's submission",
	}, {
		name: "a read that fails",
		configure: func(s *runsSetup) {
			s.ledger = func(l ledger.Ledger) ledger.Ledger {
				return failingLedger{Ledger: l, err: errors.New("the hub API server is away")}
			}
		},
		submit:  func(*runs) {},
		message: "couldn't be recorded by its deadline",
	}} {
		t.Run(tc.name, func(t *testing.T) {
			var configure []func(*runsSetup)
			if tc.configure != nil {
				configure = append(configure, tc.configure)
			}
			r := newRuns(t, runningDefault, configure...)
			tc.submit(r)
			if !tc.atOnce {
				require.Error(t, r.look(t))
				require.Equal(t, triagev1alpha1.ReasonRunning, readyOf(r.get(t)).Reason)
				r.clock.Step(61 * time.Second)
			}
			r.reconcile(t)
			got := r.get(t)
			require.Equal(t, triagev1alpha1.ReasonJudged, readyOf(got).Reason)
			require.Nil(t, got.Status.Proposal)
			require.NotNil(t, got.Status.NoVerdict)
			require.Equal(t, triagev1alpha1.NoVerdictRunnerError, got.Status.NoVerdict.Reason)
			require.Contains(t, got.Status.NoVerdict.Message, tc.message)
		})
	}
}

// A NotFound of another object than the Assessment, such as the hub API server's, is the look's error, not a case that
// is gone.
func TestANotFoundOfAnotherObjectIsAnError(t *testing.T) {
	r := newRuns(t, runningDefault, func(s *runsSetup) {
		s.ledger = func(l ledger.Ledger) ledger.Ledger {
			return failingLedger{Ledger: l, err: apierrors.NewNotFound(
				schema.GroupResource{Group: fleetv1beta1.SchemeGroupVersion.Group, Resource: "ledgerentries"}, "")}
		}
	})
	require.True(t, apierrors.IsNotFound(r.look(t)))
}

// A run without a start has no deadline, so it ends without a verdict at once.
func TestARunWithoutAStartEndsWithoutAVerdict(t *testing.T) {
	r := newRuns(t, func(inv *triagev1alpha1.Investigation, now time.Time) triagev1alpha1.AssessmentStatus {
		st := runStatus("default", inv, now)
		st.StartTime = nil
		return st
	})
	r.reconcile(t)
	got := r.get(t)
	require.Equal(t, triagev1alpha1.ReasonJudged, readyOf(got).Reason)
	require.Equal(t, triagev1alpha1.NoVerdictRunnerError, got.Status.NoVerdict.Reason)
	require.Contains(t, got.Status.NoVerdict.Message, "no start time")
}

// The look at the queues skips a queued case that no Investigation names yet, which is still being queued, so that it
// doesn't stand for its playbook's queue.
func TestTheLooksSkipACaseThatNoInvestigationNames(t *testing.T) {
	stray := &triagev1alpha1.Assessment{
		ObjectMeta: metav1.ObjectMeta{Name: playbookName + "-" + strings.Repeat("0", 40),
			Labels: map[string]string{triagev1alpha1.LabelPlaybook: playbookName}},
		Spec: triagev1alpha1.AssessmentSpec{PlaybookRef: triagev1alpha1.PlaybookReference{Name: playbookName},
			Subject: triagev1alpha1.Subject{Group: subjectGroup, Kind: subjectKind, Name: "stray"}},
	}
	r := newRuns(t, queuedBy, func(s *runsSetup) { s.objects = append(s.objects, stray) })
	require.Equal(t, []reconcile.Request{{NamespacedName: client.ObjectKey{Name: r.name}}}, triage.Looks(r.reconciler))
}

// runnerAccount is the ServiceAccount of the foreign runners of the tests.
var runnerAccount = configv1beta1.ServiceAccountReference{Namespace: "team-a", Name: runnerAudience}

// external makes the profile's runner an External one of the audience, whose tokens the check of audiences answers
// with refused, or lets go when it is nil.
func external(audience string, refused error) func(*runsSetup) {
	return func(s *runsSetup) {
		s.profile.Spec.Runner = configv1alpha1.AgentRunner{Type: configv1alpha1.RunnerExternal,
			External: &configv1alpha1.ExternalRunner{URL: runnerURL, Audience: audience,
				ServiceAccountRef: runnerAccount}}
		s.o.Audience = func(_ context.Context, asked string) error {
			if asked != audience {
				return fmt.Errorf("asked for the audience %s", asked)
			}
			return refused
		}
	}
}

// Every reason that a queued case waits for is in its Ready condition's message, and the case is not sent.
func TestEveryReasonACaseWaitsForIsInItsReadyMessage(t *testing.T) {
	disabled := &configv1beta1.OperatorConfig{ObjectMeta: metav1.ObjectMeta{Name: settings.ConfigName},
		Spec: configv1beta1.OperatorConfigSpec{Agent: &configv1beta1.AgentSettings{
			State: ptr.To(configv1beta1.AgentStateDisabled)}}}
	for _, tc := range []struct {
		name      string
		configure func(*runsSetup)
		message   string
	}{
		{"no --mcp-url", func(s *runsSetup) { s.o.MCPURL = "" }, "the manager runs without --mcp-url"},
		{"no --agent-url", func(s *runsSetup) { s.o.AgentURL = "" }, "the manager runs without --agent-url"},
		{"the agent is disabled", func(s *runsSetup) { s.objects = append(s.objects, disabled) }, "The agent is disabled"},
		{"no profile", func(s *runsSetup) { s.profile.Name = "another" }, "The AgentProfile default doesn't exist"},
		{"a profile that isn't ready", func(s *runsSetup) {
			s.profile.Status.Conditions[0].Status, s.profile.Status.Conditions[0].Message = metav1.ConditionFalse, "No model."
		}, "The AgentProfile default isn't ready: No model."},
		{"an External runner without its settings", func(s *runsSetup) {
			s.profile.Spec.Runner = configv1alpha1.AgentRunner{Type: configv1alpha1.RunnerExternal}
		}, "names an External runner without its settings"},
		{"a runner that this version doesn't know", func(s *runsSetup) {
			s.profile.Spec.Runner = configv1alpha1.AgentRunner{Type: "Later"}
		}, `a runner of the type "Later", which this version doesn't know`},
		{"an External runner of vexplain-mcp's audience", external(identity.AudienceMCP, nil),
			"names the audience vexplain-mcp, whose token reaches vexplain's own servers as the manager"},
		{"an External runner of vexplain-agent's audience", external(identity.AudienceAgent, nil),
			"names the audience vexplain-agent, whose token reaches vexplain's own servers as the manager"},
		{"an External runner of an audience that the API server takes", external("https://kubernetes.default.svc",
			fmt.Errorf("%w https://kubernetes.default.svc, so it is never sent", identity.ErrAPIAudience)),
			"the API server itself takes a token for the audience https://kubernetes.default.svc"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRuns(t, queuedBy, tc.configure)

			r.reconcile(t)
			ready := readyOf(r.get(t))
			require.Equal(t, triagev1alpha1.ReasonQueued, ready.Reason)
			require.Contains(t, ready.Message, tc.message)
			require.Empty(t, r.runner.handles())

			// A later look says it again, and writes nothing new.
			before := r.get(t).ResourceVersion
			r.reconcile(t)
			require.Equal(t, before, r.get(t).ResourceVersion)
		})
	}
}

// A running case that is being deleted keeps its place among its profile's running cases until it is gone, so that no
// hand-out passes maxConcurrentCases before its run is cancelled.
func TestARunningCaseBeingDeletedKeepsItsPlace(t *testing.T) {
	r := newRuns(t, queuedBy, func(s *runsSetup) {
		s.profile.Spec.Limits.MaxConcurrentCases = ptr.To[int32](1)
		s.objects = append(s.objects, &triagev1alpha1.Assessment{
			ObjectMeta: metav1.ObjectMeta{Name: playbookName + "-" + strings.Repeat("1", 40),
				Labels:     map[string]string{triagev1alpha1.LabelPlaybook: playbookName},
				Finalizers: []string{ledgerFinalizer}, DeletionTimestamp: &metav1.Time{Time: time.Now()}},
			Spec: triagev1alpha1.AssessmentSpec{PlaybookRef: triagev1alpha1.PlaybookReference{Name: playbookName},
				Subject: triagev1alpha1.Subject{Group: subjectGroup, Kind: subjectKind, Name: "going"}},
			Status: runStatus("default", investigationOf(), time.Now()),
		})
	})
	r.reconcile(t)
	require.Contains(t, readyOf(r.get(t)).Message, "Waiting for a free place")
	require.Empty(t, r.runner.handles())
}

// A deleted Assessment's finalizer lists its ledger entries once more after it deleted them, and deletes what was
// written in between, before it lets the Assessment go.
func TestTheFinalizerDeletesAnEntryWrittenWhileItDeleted(t *testing.T) {
	entry := func(attempt int32, id string) *fleetv1alpha1.LedgerEntry {
		e := &fleetv1alpha1.LedgerEntry{Assessment: "", Attempt: attempt, ID: id,
			EntryKind: fleetv1alpha1.LedgerEntryContext, CallResult: fleetv1alpha1.CallSucceeded, Time: metav1.Now()}
		return e
	}
	var late *fleetv1alpha1.LedgerEntry
	r := newRuns(t, func(inv *triagev1alpha1.Investigation, now time.Time) triagev1alpha1.AssessmentStatus {
		return runStatus("default", inv, now)
	}, func(s *runsSetup) {
		s.funcs.Delete = func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			if _, isEntry := obj.(*fleetv1alpha1.LedgerEntry); isEntry && late != nil {
				written := late
				late = nil
				if err := c.Create(ctx, written); err != nil {
					return err
				}
			}
			return c.Delete(ctx, obj, opts...)
		}
	})
	for _, e := range []*fleetv1alpha1.LedgerEntry{entry(1, "ev-1"), entry(1, "ev-2")} {
		e.Assessment = r.name
		e.Identify()
		require.NoError(t, r.c.Create(t.Context(), e))
	}
	late = entry(1, "ev-3")
	late.Assessment = r.name
	late.Identify()
	require.NoError(t, r.c.Delete(t.Context(), r.get(t)))

	// A look that found entries deletes them and comes back, through the queue, to list again.
	require.Error(t, r.look(t))
	require.Error(t, r.look(t))
	r.reconcile(t)
	require.True(t, apierrors.IsNotFound(r.c.Get(t.Context(), client.ObjectKey{Name: r.name}, &triagev1alpha1.Assessment{})))
	var left fleetv1alpha1.LedgerEntryList
	require.NoError(t, r.c.List(t.Context(), &left))
	require.Empty(t, left.Items)
}

// A stream of new entries never holds the controller's only worker: each look of a deleted Assessment lists its entries
// once, and one that found some returns, for the queue to bring it back after its pause.
func TestAStreamOfEntriesDoesntHoldTheWorker(t *testing.T) {
	n := 0
	entry := func() *fleetv1alpha1.LedgerEntry {
		n++
		e := &fleetv1alpha1.LedgerEntry{Attempt: 1, ID: "ev-" + strconv.Itoa(n),
			EntryKind: fleetv1alpha1.LedgerEntryContext, CallResult: fleetv1alpha1.CallSucceeded, Time: metav1.Now()}
		return e
	}
	var name string
	r := newRuns(t, runningDefault, func(s *runsSetup) {
		s.funcs.Delete = func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			if _, isEntry := obj.(*fleetv1alpha1.LedgerEntry); isEntry {
				next := entry()
				next.Assessment = name
				next.Identify()
				if err := c.Create(ctx, next); err != nil {
					return err
				}
			}
			return c.Delete(ctx, obj, opts...)
		}
	})
	name = r.name
	first := entry()
	first.Assessment = r.name
	first.Identify()
	require.NoError(t, r.c.Create(t.Context(), first))
	require.NoError(t, r.c.Delete(t.Context(), r.get(t)))

	looked := make(chan error, 1)
	go func() { looked <- r.look(t) }()
	select {
	case err := <-looked:
		require.Error(t, err)
	case <-time.After(waiting):
		t.Fatal("the look keeps deleting a stream of entries")
	}
	require.NotNil(t, r.get(t), "the Assessment waits for a list that finds no entry")
}

// The deadline is told before the runner's answer is written, so a write of the answer that fails keeps no case
// running past its deadline: its hand-out fails at the deadline, as one without an answer does.
func TestAnAnswerThatCantBeWrittenKeepsNoCasePastItsDeadline(t *testing.T) {
	refusedStatus := apierrors.NewInvalid(schema.GroupKind{Group: triagev1alpha1.GroupVersion.Group, Kind: "Assessment"},
		"a", field.ErrorList{field.Invalid(field.NewPath("status", "task"), "", "refused")})
	r := newRuns(t, queuedBy, func(s *runsSetup) {
		s.funcs.SubResourceUpdate = func(ctx context.Context, c client.Client, sub string, obj client.Object,
			opts ...client.SubResourceUpdateOption) error {
			if a, ok := obj.(*triagev1alpha1.Assessment); ok && a.Status.Task != nil {
				return refusedStatus
			}
			return c.SubResource(sub).Update(ctx, obj, opts...)
		}
	})
	r.reconcile(t)
	require.Eventually(t, func() bool { return r.look(t) != nil }, waiting, 10*time.Millisecond,
		"the answer's write fails before the deadline")
	r.clock.Step(61 * time.Second)
	r.reconcile(t)
	// The hand-out failed, and its pause is over: the case is out again, as its next attempt.
	got := r.get(t)
	require.Equal(t, ptr.To[int32](1), got.Status.FailedAttempts)
	require.Equal(t, ptr.To[int32](2), got.Status.Attempt)
}

// A task or context ID longer than the status takes ends its hand-out as a failed one, which says why, rather than a
// status write that fails on every look.
func TestAnAnswerWithAnIDTooLongForTheStatusFailsItsHandOut(t *testing.T) {
	long := strings.Repeat("t", 257)
	for name, ids := range map[string][2]string{"task": {long, "context"}, "context": {"task", long}} {
		t.Run(name, func(t *testing.T) {
			r := newRuns(t, queuedBy)
			r.runner.answer(func(ctx context.Context, _ string) (string, string, error) { return ids[0], ids[1], ctx.Err() })
			r.reconcile(t)
			r.until(t, func(a *triagev1alpha1.Assessment) bool { return ptr.Deref(a.Status.FailedAttempts, 0) == 1 })
			got := r.get(t)
			require.Nil(t, got.Status.Task)
			require.Contains(t, readyOf(got).Message, "longer than the 256 characters that the status takes")
		})
	}
}

// A hand-out takes an attempt above every attempt that the ledger holds for the case's digest, so that an entry that a
// deleted Assessment of the same name left behind is never read as the new run's.
func TestAHandOutTakesAnAttemptAboveTheLedgers(t *testing.T) {
	r := newRuns(t, queuedBy)
	left := &fleetv1alpha1.LedgerEntry{Assessment: r.name, Attempt: 3, ID: "ev-5",
		EntryKind: fleetv1alpha1.LedgerEntryContext, CallResult: fleetv1alpha1.CallSucceeded, Time: metav1.Now()}
	left.Identify()
	require.NoError(t, r.c.Create(t.Context(), left))

	r.reconcile(t)
	require.Equal(t, ptr.To[int32](4), r.get(t).Status.Attempt)
	require.Eventually(t, func() bool { return slices.Equal(r.runner.handles(), []string{r.handle(4)}) },
		waiting, 10*time.Millisecond)
}

// The manager says once, at start, which address that the hand-outs need it runs without, and nothing when it has both.
func TestTheManagerSaysAtStartWhichAddressItLacks(t *testing.T) {
	var out strings.Builder
	log := funcr.New(func(prefix, args string) { out.WriteString(prefix + args + "\n") }, funcr.Options{})

	triage.WarnOfMissingAddresses(log, triage.Options{})
	require.Equal(t, 2, strings.Count(out.String(), "\n"), out.String())
	require.Contains(t, out.String(), "--mcp-url")
	require.Contains(t, out.String(), "--agent-url")

	out.Reset()
	triage.WarnOfMissingAddresses(log, triage.Options{MCPURL: mcpURL, AgentURL: agentURL})
	require.Empty(t, out.String())
}

// A queued case waits while the playbook's controller hasn't checked the triage section as it is now, and says nothing
// of it, and while the section isn't valid, and says why. The look at the queues asks for it all the while, so that it
// goes out once the section is valid.
func TestDispatchWaitsForThePlaybooksCheck(t *testing.T) {
	for name, tc := range sectionChecks {
		t.Run(name, func(t *testing.T) {
			r := newRuns(t, queuedBy)
			changePlaybook(t, r.c, tc.change)
			before := r.get(t)

			r.reconcile(t)
			got := r.get(t)
			if tc.says {
				require.Equal(t, triagev1alpha1.ReasonQueued, readyOf(got).Reason)
				require.Equal(t, "The triage section of the Playbook cves isn't valid: "+wrongSection, readyOf(got).Message)
			} else {
				require.Equal(t, before, got)
			}
			require.Empty(t, r.runner.handles())
			require.Equal(t, []reconcile.Request{{NamespacedName: client.ObjectKey{Name: r.name}}},
				triage.Looks(r.reconciler))

			changePlaybook(t, r.c, checkedValid)
			r.reconcile(t)
			require.Equal(t, triagev1alpha1.ReasonRunning, readyOf(r.get(t)).Reason)
			require.Eventually(t, func() bool { return slices.Equal(r.runner.handles(), []string{r.handle(1)}) },
				waiting, 10*time.Millisecond)
		})
	}
}

// A playbook whose triage section is wrong holds back its own cases alone: another playbook's case of the same profile
// still goes out. The wrong one's case is listed first.
func TestAWrongSectionHoldsItsOwnPlaybooksCasesAlone(t *testing.T) {
	const other = "licenses"
	subject := triagev1alpha1.Subject{Group: subjectGroup, Kind: subjectKind, Name: "a"}
	name := triagev1alpha1.CaseName(other, subject, nil)
	r := newRuns(t, queuedBy, func(s *runsSetup) {
		inv := investigationWith(10, nil)
		inv.Name, inv.UID, inv.Spec.PlaybookRef.Name = other, runInvestigationUID, other
		s.objects = append(s.objects, triagePlaybook(other), inv, &triagev1alpha1.Assessment{
			ObjectMeta: metav1.ObjectMeta{Name: name, UID: "uid-other",
				Labels:     map[string]string{triagev1alpha1.LabelPlaybook: other},
				Finalizers: []string{ledgerFinalizer}},
			Spec: triagev1alpha1.AssessmentSpec{PlaybookRef: triagev1alpha1.PlaybookReference{Name: other},
				Subject: subject},
			Status: queuedBy(inv, time.Time{}),
		})
	})
	require.Less(t, r.name, name)
	changePlaybook(t, r.c, sectionChecks["false"].change)

	r.reconcile(t)

	require.Equal(t, "The triage section of the Playbook cves isn't valid: "+wrongSection, readyOf(r.get(t)).Message)
	handle := cases.Handle(name, "uid-other", 1)
	require.Eventually(t, func() bool { return slices.Equal(r.runner.handles(), []string{handle}) },
		waiting, 10*time.Millisecond)
}

// An edit of a playbook wakes each of its queued cases once. None is written while the edit isn't checked, so that no
// write wakes it again, and the tick's one look then finds every case waiting for a free place as before.
func TestAnEditWakesALongQueueOnce(t *testing.T) {
	const queued = 299
	var names, written []string
	r := newRuns(t, runningDefault, func(s *runsSetup) {
		s.profile.Spec.Limits.MaxConcurrentCases = ptr.To[int32](1)
		inv := investigationWith(10, nil)
		inv.UID = runInvestigationUID
		for i := range queued {
			subject := triagev1alpha1.Subject{Group: subjectGroup, Kind: subjectKind, Name: fmt.Sprintf("queued-%d", i)}
			a := &triagev1alpha1.Assessment{
				ObjectMeta: metav1.ObjectMeta{Name: triagev1alpha1.CaseName(playbookName, subject, nil),
					Labels:     map[string]string{triagev1alpha1.LabelPlaybook: playbookName},
					Finalizers: []string{ledgerFinalizer}},
				Spec: triagev1alpha1.AssessmentSpec{PlaybookRef: triagev1alpha1.PlaybookReference{Name: playbookName},
					Subject: subject},
				Status: queuedBy(inv, time.Time{}),
			}
			names, s.objects = append(names, a.Name), append(s.objects, a)
		}
		s.funcs.SubResourceUpdate = func(ctx context.Context, c client.Client, sub string, obj client.Object,
			opts ...client.SubResourceUpdateOption) error {
			written = append(written, obj.GetName())
			return c.SubResource(sub).Update(ctx, obj, opts...)
		}
	})
	lookAt := func(name string) {
		_, err := r.reconciler.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKey{Name: name}})
		require.NoError(t, err)
	}
	lookAt(names[0])
	require.Len(t, written, queued, "each case says that it waits for a free place")

	// looks counts the looks at the cases of the names, and at each that a write wakes again, as the watch does.
	looks := 0
	settle := func(names ...string) {
		for len(names) > 0 {
			written = nil
			for _, name := range names {
				lookAt(name)
				looks++
			}
			slices.Sort(written)
			names = slices.Compact(written)
			require.LessOrEqual(t, looks, queued+1)
		}
	}
	changePlaybook(t, r.c, func(pb *configv1beta1.Playbook) { pb.Generation++ })
	settle(names...)
	changePlaybook(t, r.c, checkedValid)
	settle(names[0])
	require.Empty(t, r.runner.handles())
}
