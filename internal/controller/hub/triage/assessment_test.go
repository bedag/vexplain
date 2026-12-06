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
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-logr/logr/funcr"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	testingclock "k8s.io/utils/clock/testing"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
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
}

var _ a2a.Client = (*fakeRunner)(nil)

// reset forgets the calls, and answers again as a runner that takes each case at once and works on it.
func (f *fakeRunner) reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sends, f.targets, f.asked, f.cancels, f.state = nil, nil, 0, nil, a2a.StateWorking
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

func (f *fakeRunner) Task(context.Context, a2a.Target, string) (a2a.State, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked++
	return f.state, nil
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
		Status: configv1alpha1.AgentProfileStatus{Conditions: []metav1.Condition{{Type: configv1alpha1.ConditionReady,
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

// handedTo makes the playbook hand its cases to the profile.
func handedTo(profile string) func(*configv1alpha1.Playbook) {
	return func(pb *configv1alpha1.Playbook) { pb.Spec.Triage.AgentProfileRef.Name = profile }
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
	return meta.FindStatusCondition(a.Status.Conditions, configv1alpha1.ConditionReady)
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
		g.Expect(runner.handles()).To(ContainElement(cases.Handle(name, attempt)))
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
func setAgent(state configv1alpha1.AgentState) {
	GinkgoHelper()
	Eventually(func(g Gomega) {
		var config configv1alpha1.OperatorConfig
		err := k8sClient.Get(ctx, client.ObjectKey{Name: settings.ConfigName}, &config)
		if apierrors.IsNotFound(err) {
			createObject(&configv1alpha1.OperatorConfig{ObjectMeta: metav1.ObjectMeta{Name: settings.ConfigName},
				Spec: configv1alpha1.OperatorConfigSpec{Agent: &configv1alpha1.AgentSettings{State: &state}}})
			return
		}
		g.Expect(err).NotTo(HaveOccurred())
		config.Spec.Agent = &configv1alpha1.AgentSettings{State: &state}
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

		Eventually(runner.handles, waiting, polling).Should(ConsistOf(cases.Handle(b, 1), cases.Handle(c, 1)))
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
			name, _, err := cases.ParseHandle(handle)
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

	It("hands a failed run out again, five times at most", func() {
		runner.answer(func(context.Context, string) (string, string, error) {
			return "", "", errors.New("the runner is away")
		})
		s := newScene(handedTo(newProfile(900)), sbomType)
		s.open("a", 1)
		s.investigate(5, continuous)
		name := s.caseName("a", nil)

		Eventually(func(g Gomega) {
			got := assessment(g, name)
			g.Expect(readyOf(got).Reason).To(Equal(triagev1alpha1.ReasonJudged))
			g.Expect(got.Status.Attempt).To(HaveValue(BeEquivalentTo(5)))
			g.Expect(got.Status.NoVerdict).NotTo(BeNil())
			g.Expect(got.Status.NoVerdict.Reason).To(Equal(triagev1alpha1.NoVerdictRunnerError))
			g.Expect(got.Status.NoVerdict.Message).To(ContainSubstring("the runner is away"))
			// The run left no hash, so the case's evidence at its end is what it was judged on.
			g.Expect(got.Status.InputHash).To(HaveValue(Equal(s.hash("a"))))
		}, waiting, polling).Should(Succeed())
		fiveAttempts := []string{
			cases.Handle(name, 1), cases.Handle(name, 2), cases.Handle(name, 3), cases.Handle(name, 4), cases.Handle(name, 5)}
		Consistently(runner.handles, 2*time.Second, polling).Should(Equal(fiveAttempts))
		handedOutAgainOnlyOnNewEvidence(s, name, fiveAttempts)
	})

	It("doesn't hand out again a case whose no-verdict came before get_case, until its evidence changes", func() {
		s := newScene(handedTo(newProfile(900)), sbomType)
		s.open("a", 1)
		s.investigate(5, continuous)
		name := s.caseName("a", nil)
		runningAt(name, 1)

		Expect(submit(hubLedger, name, 1, ledger.Submission{NoVerdict: &proposal.NoVerdict{
			Reason: string(triagev1alpha1.NoVerdictGaveUp), Message: "Nothing to go on."}})).To(Succeed())
		Eventually(func(g Gomega) {
			got := assessment(g, name)
			g.Expect(readyOf(got).Reason).To(Equal(triagev1alpha1.ReasonJudged))
			g.Expect(got.Status.NoVerdict).NotTo(BeNil())
			g.Expect(got.Status.InputHash).To(HaveValue(Equal(s.hash("a"))))
		}, waiting, polling).Should(Succeed())
		handedOutAgainOnlyOnNewEvidence(s, name, []string{cases.Handle(name, 1)})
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
			done:   func(string) { Consistently(runner.handles, time.Second, polling).Should(HaveLen(1)) },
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
		Expect(runner.handles()).To(Equal([]string{cases.Handle(name, 2)}))
	})

	It("cancels the running cases when the agent is disabled, and queues them again", func() {
		s := newScene(handedTo(newProfile(900)), sbomType)
		s.open("a", 1)
		s.investigate(5)
		name := s.caseName("a", nil)
		Eventually(func(g Gomega) { g.Expect(runningAt(name, 1).Status.Task).NotTo(BeNil()) }, waiting, polling).Should(Succeed())

		setAgent(configv1alpha1.AgentStateDisabled)
		Eventually(runner.cancelled, waiting, polling).Should(Equal([]string{"task-" + cases.Handle(name, 1)}))
		queuedAt(name, 1)
		Consistently(runner.handles, 2*time.Second, polling).Should(HaveLen(1))

		// Enabled again, the agent gets the case as its next attempt, whose ledger is its own.
		setAgent(configv1alpha1.AgentStateEnabled)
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

		Eventually(runner.cancelled, waiting, polling).Should(Equal([]string{"task-" + cases.Handle(name, 1)}))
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

		Expect(k8sClient.Delete(ctx, &triagev1alpha1.Assessment{ObjectMeta: metav1.ObjectMeta{Name: name}})).To(Succeed())
		Eventually(func() bool {
			return apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKey{Name: name}, &triagev1alpha1.Assessment{}))
		}, waiting, polling).Should(BeTrue())
		// The entries were gone before the Assessment was.
		Expect(entriesOf(name)).To(BeEmpty())
		Expect(entriesOf(other)).To(HaveLen(1))
		Expect(runner.cancelled()).To(Equal([]string{"task-" + cases.Handle(name, 1)}))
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
	Eventually(runner.handles, waiting, polling).Should(ContainElement(cases.Handle(name, int32(len(before)+1))))
}

// runStatus is the status of a case that a manager handed to the profile at start, as its write before the Send left it.
func runStatus(profile string, inv *triagev1alpha1.Investigation, start time.Time) triagev1alpha1.AssessmentStatus {
	return triagev1alpha1.AssessmentStatus{
		Attempt: ptr.To[int32](1), StartTime: &metav1.Time{Time: start}, AgentProfile: &profile,
		InvestigationRef: &triagev1alpha1.InvestigationReference{Namespace: inv.Namespace, Name: inv.Name, UID: string(inv.UID)},
		Conditions: []metav1.Condition{{Type: configv1alpha1.ConditionReady, Status: metav1.ConditionFalse,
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
	// returned hears of each Send that returned.
	returned chan string
	name     string
	inv      *triagev1alpha1.Investigation
}

// newRuns returns a fake API server with a ready profile whose runs time out after a minute, its playbook, an enabled
// Investigation, and the Assessment of one of its cases with the status that status gives it, under the controller's
// options as configure changes them.
func newRuns(t *testing.T, status func(inv *triagev1alpha1.Investigation, now time.Time) triagev1alpha1.AssessmentStatus,
	configure ...func(*triage.Options)) *runs {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		configv1alpha1.AddToScheme, triagev1alpha1.AddToScheme, fleetv1alpha1.AddToScheme,
	} {
		require.NoError(t, add(scheme))
	}
	r := &runs{ledger: ledger.NewMemory(), runner: &fakeRunner{}, clock: testingclock.NewFakeClock(time.Now()),
		returned: make(chan string, 16), inv: investigationOf()}
	r.runner.reset()
	r.inv.UID = "5b0c1f8e-0000-4000-8000-000000000002"
	pb := triagePlaybook(playbookName)
	subject := triagev1alpha1.Subject{Group: subjectGroup, Kind: subjectKind, Name: "a"}
	r.name = triagev1alpha1.CaseName(playbookName, subject, nil)
	a := &triagev1alpha1.Assessment{
		ObjectMeta: metav1.ObjectMeta{Name: r.name, Labels: map[string]string{triagev1alpha1.LabelPlaybook: playbookName},
			Finalizers: []string{"triage.vexplain.bedag.ch/ledger"}},
		Spec:   triagev1alpha1.AssessmentSpec{PlaybookRef: triagev1alpha1.PlaybookReference{Name: playbookName}, Subject: subject},
		Status: status(r.inv, r.clock.Now()),
	}
	r.c = fake.NewClientBuilder().WithScheme(scheme).WithObjects(agentProfile("default", 2, 60), pb, r.inv, a).
		WithStatusSubresource(&configv1alpha1.AgentProfile{}, &triagev1alpha1.Investigation{}, &triagev1alpha1.Assessment{}).
		Build()
	o := triage.Options{
		Hub: r.c, Evidence: &evidence.Fake{}, Ledger: r.ledger, A2A: r.runner, MCPURL: mcpURL, AgentURL: agentURL,
		OperatorNamespace: "vexplain-system", Clock: r.clock,
	}
	for _, f := range configure {
		f(&o)
	}
	r.reconciler = triage.NewAssessmentReconciler(r.c, o, func(name string) { r.returned <- name })
	return r
}

// reconcile looks at the Assessment once.
func (r *runs) reconcile(t *testing.T) {
	t.Helper()
	_, err := r.reconciler.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKey{Name: r.name}})
	require.NoError(t, err)
}

// sent waits until the Send of the next hand-out returned.
func (r *runs) sent(t *testing.T) {
	t.Helper()
	select {
	case <-r.returned:
	case <-time.After(waiting):
		t.Fatal("no Send returned")
	}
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
		Conditions: []metav1.Condition{{Type: configv1alpha1.ConditionReady, Status: metav1.ConditionFalse,
			Reason: triagev1alpha1.ReasonQueued, Message: "Waiting for the agent.", LastTransitionTime: metav1.Now()}},
	}
}

// A submission of attempt 1 that arrives once attempt 2 runs, as from a runner that was given up on at its deadline,
// changes nothing: only the current attempt's submission is read, and attempt 2's is recorded.
func TestALateSubmissionOfAnEarlierAttemptIsIgnored(t *testing.T) {
	r := newRuns(t, queuedBy)

	r.reconcile(t) // hands out attempt 1
	r.sent(t)
	r.reconcile(t) // writes its task
	require.Equal(t, "task-"+cases.Handle(r.name, 1), r.get(t).Status.Task.ID)

	r.clock.Step(61 * time.Second)
	r.reconcile(t) // the deadline passed: cancelled, queued again, and handed out as attempt 2
	r.sent(t)
	require.Equal(t, []string{"task-" + cases.Handle(r.name, 1)}, r.runner.cancelled())
	require.Equal(t, []string{cases.Handle(r.name, 1), cases.Handle(r.name, 2)}, r.runner.handles())
	before := r.get(t)
	require.Equal(t, ptr.To[int32](2), before.Status.Attempt)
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
	require.NotNil(t, judged.Status.Proposal)
	require.Equal(t, triagev1alpha1.OutcomeFail, judged.Status.Proposal.Outcome)
	require.Equal(t, "Attempt 2.", judged.Status.Proposal.Message)
	require.Equal(t, "Fail", judged.Labels[triagev1alpha1.LabelOutcome])
	require.Len(t, r.runner.handles(), 2)
}

// A manager that restarted while a case ran knows nothing of the call that it lost, nor its task: it waits, sends
// nothing, and records the runner's own submission once it is in the ledger.
func TestARestartFindsTheSubmissionOfACallItLost(t *testing.T) {
	r := newRuns(t, func(inv *triagev1alpha1.Investigation, now time.Time) triagev1alpha1.AssessmentStatus {
		return runStatus("default", inv, now)
	})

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

// A case that can't be handed out for want of an address says which flag the manager lacks, and is not sent: the
// address of vexplain-mcp for every runner, and the address of vexplain-agent for vexplain's own.
func TestACaseThatWaitsForAnAddressSaysWhichFlagIsMissing(t *testing.T) {
	for flag, configure := range map[string]func(*triage.Options){
		"--mcp-url":   func(o *triage.Options) { o.MCPURL = "" },
		"--agent-url": func(o *triage.Options) { o.AgentURL = "" },
	} {
		t.Run(flag, func(t *testing.T) {
			r := newRuns(t, queuedBy, configure)

			r.reconcile(t)
			ready := readyOf(r.get(t))
			require.Equal(t, triagev1alpha1.ReasonQueued, ready.Reason)
			require.Contains(t, ready.Message, "the manager runs without "+flag)
			require.Empty(t, r.runner.handles())

			// A later look says it again, and writes nothing new.
			before := r.get(t).ResourceVersion
			r.reconcile(t)
			require.Equal(t, before, r.get(t).ResourceVersion)
		})
	}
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
