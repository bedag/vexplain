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

package metrics_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	fleetv1beta1 "github.com/bedag/vexplain/api/fleet/v1beta1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/controller/hub"
	"github.com/bedag/vexplain/internal/controller/hub/clusters"
	hubmetrics "github.com/bedag/vexplain/internal/controller/hub/metrics"
)

const (
	clusterA = "cluster-a"
	clusterB = "cluster-b"
	clusterC = "cluster-c"
)

func scheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	s := runtime.NewScheme()
	require.NoError(t, configv1alpha1.AddToScheme(s))
	require.NoError(t, configv1beta1.AddToScheme(s))
	require.NoError(t, triagev1alpha1.AddToScheme(s))
	return s
}

// gather returns the series of name that m tells, by their labels, through a pedantic registry.
func gather(t *testing.T, c prometheus.Collector, name string) map[string]float64 {
	t.Helper()
	reg := prometheus.NewPedanticRegistry()
	require.NoError(t, reg.Register(c))
	families, err := reg.Gather()
	require.NoError(t, err)
	return series(families, name)
}

func series(families []*dto.MetricFamily, name string) map[string]float64 {
	out := map[string]float64{}
	for _, f := range families {
		if f.GetName() != name {
			continue
		}
		for _, m := range f.Metric {
			var key strings.Builder
			for _, l := range m.Label {
				key.WriteString(l.GetName() + "=" + l.GetValue() + ",")
			}
			out[key.String()] = m.Gauge.GetValue()
		}
	}
	return out
}

func ready(status metav1.ConditionStatus, observed int64) (*int64, []metav1.Condition) {
	return ptr.To(observed), []metav1.Condition{{Type: "Ready", Status: status}}
}

func meta(name string) metav1.ObjectMeta { return metav1.ObjectMeta{Name: name, Generation: 2} }

// states are the objects of each kind: Ready at its generation, not Ready, without a condition, Ready at the one
// before.
var states = map[string]float64{"ok": 1, "bad": 0, "none": 0, "old": 0}

func TestReadyIsOneForWhatIsInEffect(t *testing.T) {
	// Each kind has an object that is Ready at its generation, one that is not Ready, one without a condition and one
	// that is Ready for the generation before.
	objs := make([]client.Object, 0, 21)
	for n := range states {
		var gen *int64
		var conds []metav1.Condition
		switch n {
		case "ok":
			gen, conds = ready(metav1.ConditionTrue, 2)
		case "old":
			gen, conds = ready(metav1.ConditionTrue, 1)
		case "bad":
			gen, conds = ready(metav1.ConditionFalse, 2)
		}
		objs = append(objs,
			&configv1beta1.Spoke{ObjectMeta: meta(n),
				Status: configv1beta1.SpokeStatus{ObservedGeneration: gen, Conditions: conds}},
			&configv1beta1.Rule{ObjectMeta: meta(n),
				Status: configv1beta1.RuleStatus{ObservedGeneration: gen, Conditions: conds}},
			&configv1beta1.Playbook{ObjectMeta: meta(n),
				Status: configv1beta1.PlaybookStatus{ObservedGeneration: gen, Conditions: conds}},
			&configv1alpha1.ModelConfig{ObjectMeta: meta(n),
				Status: configv1alpha1.ModelConfigStatus{ObservedGeneration: gen, Conditions: conds}},
			&configv1alpha1.MCPServer{ObjectMeta: meta(n),
				Status: configv1alpha1.MCPServerStatus{ObservedGeneration: gen, Conditions: conds}},
		)
	}
	objs = append(objs, &configv1alpha1.AgentProfile{ObjectMeta: meta("default")})
	r := fake.NewClientBuilder().WithScheme(scheme(t)).WithObjects(objs...).Build()

	got := gather(t, hubmetrics.New(hubmetrics.Options{Reader: r}), "vexplain_ready")
	want := map[string]float64{}
	for _, k := range []string{"Rule", "Playbook", "ModelConfig", "MCPServer"} {
		for n, v := range states {
			want["cluster=,kind="+k+",name="+n+","] = v
		}
	}
	for n, v := range states {
		want["cluster="+n+",kind=Spoke,name="+n+","] = v
	}
	require.Equal(t, want, got)
}

func TestThePlaybooksTriageSectionHasASeries(t *testing.T) {
	// Each playbook is Ready. Its triage section is valid at its generation, invalid, unknown, without a condition or
	// valid for the generation before. The last playbook has no section, but a condition that is left from one.
	conds := map[string]metav1.Condition{
		"valid":   {Status: metav1.ConditionTrue, ObservedGeneration: 2},
		"invalid": {Status: metav1.ConditionFalse, ObservedGeneration: 2},
		"unknown": {Status: metav1.ConditionUnknown, ObservedGeneration: 2},
		"missing": {},
		"older":   {Status: metav1.ConditionTrue, ObservedGeneration: 1},
		"without": {Status: metav1.ConditionTrue, ObservedGeneration: 2},
	}
	objs := make([]client.Object, 0, len(conds))
	for n, c := range conds {
		gen, status := ready(metav1.ConditionTrue, 2)
		if c.Status != "" {
			c.Type = configv1beta1.ConditionTriageValid
			status = append(status, c)
		}
		p := &configv1beta1.Playbook{ObjectMeta: meta(n),
			Status: configv1beta1.PlaybookStatus{ObservedGeneration: gen, Conditions: status}}
		if n != "without" {
			p.Spec.Triage = &configv1beta1.PlaybookTriage{}
		}
		objs = append(objs, p)
	}
	r := fake.NewClientBuilder().WithScheme(scheme(t)).WithObjects(objs...).Build()

	got := gather(t, hubmetrics.New(hubmetrics.Options{Reader: r}), "vexplain_ready")
	want := map[string]float64{}
	for n := range conds {
		want["cluster=,kind=Playbook,name="+n+","] = 1
	}
	for n, v := range map[string]float64{"valid": 1, "invalid": 0, "unknown": 0, "missing": 0, "older": 0} {
		want["cluster=,kind=Playbook triage,name="+n+","] = v
	}
	require.Equal(t, want, got)
}

func assessment(name, playbook, reason string, completed *time.Time) *triagev1alpha1.Assessment {
	a := &triagev1alpha1.Assessment{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "team-a"}}
	a.Spec.PlaybookRef.Name = playbook
	a.Status.Conditions = []metav1.Condition{{Type: triagev1alpha1.ConditionInForce, Reason: reason}}
	if completed != nil {
		a.Status.CompletionTime = &metav1.Time{Time: *completed}
	}
	return a
}

func TestAVerdictIsAwaitedSinceTheOldestProposal(t *testing.T) {
	early, late := time.Unix(1000, 0), time.Unix(2000, 0)
	r := fake.NewClientBuilder().WithScheme(scheme(t)).WithObjects(
		assessment("late", "container-cves", triagev1alpha1.ReasonAwaitingVerdict, &late),
		assessment("early", "container-cves", triagev1alpha1.ReasonAwaitingVerdict, &early),
		assessment("fail", "other", triagev1alpha1.ReasonProposedFail, &early),
		assessment("decided", "other", triagev1alpha1.ReasonVerdict, &early),
		assessment("running", "other", triagev1alpha1.ReasonAwaitingVerdict, nil),
	).Build()

	got := gather(t, hubmetrics.New(hubmetrics.Options{Reader: r}), "vexplain_verdict_awaited_since_timestamp_seconds")
	require.Equal(t, map[string]float64{"playbook=container-cves,": 1000}, got)
}

type failingList struct {
	client.Reader
}

func (f failingList) List(ctx context.Context, l client.ObjectList, o ...client.ListOption) error {
	if _, ok := l.(*configv1alpha1.MCPServerList); ok {
		return errors.New("not synced")
	}
	return f.Reader.List(ctx, l, o...)
}

func TestAScrapeTellsWhatItCan(t *testing.T) {
	gen, conds := ready(metav1.ConditionTrue, 2)
	r := fake.NewClientBuilder().WithScheme(scheme(t)).WithObjects(
		&configv1beta1.Rule{ObjectMeta: meta("r"),
			Status: configv1beta1.RuleStatus{ObservedGeneration: gen, Conditions: conds}},
		&configv1alpha1.MCPServer{ObjectMeta: meta("m"),
			Status: configv1alpha1.MCPServerStatus{ObservedGeneration: gen, Conditions: conds}},
	).Build()

	got := gather(t, hubmetrics.New(hubmetrics.Options{Reader: failingList{Reader: r}}), "vexplain_ready")
	require.Equal(t, map[string]float64{"cluster=,kind=Rule,name=r,": 1}, got)
}

func TestTheMetricsAreTheLeadersAlone(t *testing.T) {
	has := func() bool {
		families, err := ctrlmetrics.Registry.Gather()
		require.NoError(t, err)
		for _, f := range families {
			if f.GetName() == "vexplain_ready" {
				return true
			}
		}
		return false
	}
	// One object makes the series exist.
	r := fake.NewClientBuilder().WithScheme(scheme(t)).WithObjects(&configv1beta1.Rule{ObjectMeta: meta("r")}).Build()
	m := hubmetrics.New(hubmetrics.Options{Reader: r})
	require.True(t, m.NeedLeaderElection())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error)
	go func() { done <- m.Start(ctx) }()
	require.Eventually(t, has, 5*time.Second, 10*time.Millisecond)
	cancel()
	require.NoError(t, <-done)
	require.False(t, has())
}

func TestACollectorIsToldOnceForEachCluster(t *testing.T) {
	reg := clusters.NewRegistry()
	spoke := configv1beta1.CollectorRoleSpoke
	c := func(refused int64) *configv1beta1.Collector {
		gen, conds := ready(metav1.ConditionTrue, 2)
		return &configv1beta1.Collector{ObjectMeta: meta("workloads"), Status: configv1beta1.CollectorStatus{
			ObservedGeneration: gen, Conditions: conds,
			Refusals: []configv1beta1.RefusedType{{Type: "t", Count: refused, LastReason: "TooLarge"}}}}
	}
	reg.SetCollector(clusterA, spoke, "workloads", c(3))
	reg.SetCollector(clusterB, spoke, "workloads", c(0))
	m := hubmetrics.New(hubmetrics.Options{Reader: fake.NewClientBuilder().WithScheme(scheme(t)).Build(), Registry: reg})

	require.Equal(t, map[string]float64{"cluster=cluster-a,kind=Collector,name=workloads,": 1,
		"cluster=cluster-b,kind=Collector,name=workloads,": 1}, gather(t, m, "vexplain_ready"))
	require.Equal(t, map[string]float64{"cluster=cluster-a,name=workloads,": 3, "cluster=cluster-b,name=workloads,": 0},
		counters(t, m, "vexplain_records_refused_total"))
}

// counters is gather for counters.
func counters(t *testing.T, c prometheus.Collector, name string) map[string]float64 {
	t.Helper()
	reg := prometheus.NewPedanticRegistry()
	require.NoError(t, reg.Register(c))
	families, err := reg.Gather()
	require.NoError(t, err)
	out := map[string]float64{}
	for _, f := range families {
		if f.GetName() != name {
			continue
		}
		for _, m := range f.Metric {
			var key strings.Builder
			for _, l := range m.Label {
				key.WriteString(l.GetName() + "=" + l.GetValue() + ",")
			}
			out[key.String()] = m.Counter.GetValue()
		}
	}
	return out
}

// A replica that waited for days as the standby knows each collector's last renewal from days ago, and tells its own
// start instead: no alert says that everything has been old for days.
func TestTheTimesBeginWithTheLeader(t *testing.T) {
	start := time.Unix(1_800_000_000, 0)
	renewed := start.Add(-72 * time.Hour)
	beats := []hub.Beat{{Cluster: clusterA, Collector: "workloads", Time: renewed},
		{Cluster: clusterA, Collector: "unsaid"}}
	m := hubmetrics.New(hubmetrics.Options{Reader: fake.NewClientBuilder().WithScheme(scheme(t)).Build(),
		Beats: func() []hub.Beat { return beats }, Now: func() time.Time { return start }})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error)
	go func() { done <- m.Start(ctx) }()
	t.Cleanup(func() { cancel(); require.NoError(t, <-done) })
	const name = "vexplain_up_to_date_timestamp_seconds"
	const key = "cluster=cluster-a,name=%s,part=collector,"
	told := func() map[string]float64 { return gather(t, m, name) }
	// Both series exist before Start stores the start, with the raw times: wait for the told value itself.
	require.Eventually(t, func() bool { return told()[fmt.Sprintf(key, "workloads")] == float64(start.Unix()) },
		5*time.Second, 10*time.Millisecond)
	require.Equal(t, map[string]float64{fmt.Sprintf(key, "workloads"): float64(start.Unix()),
		fmt.Sprintf(key, "unsaid"): float64(start.Unix())}, told())

	next := start.Add(time.Minute)
	beats[0].Time = next
	require.Equal(t, float64(next.Unix()), told()[fmt.Sprintf(key, "workloads")])
}

// The results and the decisions are each told as one series, once they say when they were last up to date.
func TestTheResultsAndTheDecisionsAreToldOnceKnown(t *testing.T) {
	var results, decisions time.Time
	m := hubmetrics.New(hubmetrics.Options{Reader: fake.NewClientBuilder().WithScheme(scheme(t)).Build(),
		Results: func() time.Time { return results }, Decisions: func() time.Time { return decisions }})
	const name = "vexplain_up_to_date_timestamp_seconds"
	require.Empty(t, gather(t, m, name), "nothing is told before they know")

	results, decisions = time.Unix(1_800_000_000, 0), time.Unix(1_800_000_060, 0)
	require.Equal(t, map[string]float64{"cluster=,name=,part=results,": 1_800_000_000,
		"cluster=,name=,part=decisions,": 1_800_000_060}, gather(t, m, name))
}

// Each part of each cluster that the registry knows is told, with the cluster and no name.
func TestEachPartOfEachClusterIsTold(t *testing.T) {
	reg := clusters.NewRegistry()
	reg.See(clusterB)
	evidence := time.Unix(1_800_000_000, 0)
	reg.Follow(clusterB, map[clusters.Part]func() time.Time{
		clusters.PartEvidence: func() time.Time { return evidence }})
	m := hubmetrics.New(hubmetrics.Options{Reader: fake.NewClientBuilder().WithScheme(scheme(t)).Build(), Registry: reg})
	told := gather(t, m, "vexplain_up_to_date_timestamp_seconds")
	require.Len(t, told, 2)
	require.InDelta(t, float64(time.Now().Unix()), told["cluster=cluster-b,name=,part=reports,"], 5, "when it was seen")
	require.Equal(t, float64(evidence.Unix()), told["cluster=cluster-b,name=,part=evidence,"])
}

// The known vulnerabilities are as old as the database behind them, also one from long before the leader began: its
// own time is told, under the cluster of the collector's heartbeat on the hub. A collector without such a heartbeat
// isn't told, and neither is its heartbeat from another cluster.
func TestTheVulnerabilitiesAreAsOldAsTheyAre(t *testing.T) {
	const cluster, matcher = clusterA, "vulnerabilities"
	const name = "vexplain_up_to_date_timestamp_seconds"
	start := time.Unix(1_800_000_000, 0)
	built := start.Add(-8 * 24 * time.Hour)
	renewed := start.Add(-time.Hour)
	beats := []hub.Beat{{Cluster: cluster, Collector: matcher, Role: configv1beta1.CollectorRoleHub, Time: renewed},
		{Cluster: clusterB, Collector: matcher, Role: configv1beta1.CollectorRoleSpoke, Time: renewed}}
	m := hubmetrics.New(hubmetrics.Options{Reader: fake.NewClientBuilder().WithScheme(scheme(t)).Build(),
		Beats: func() []hub.Beat { return beats }, Now: func() time.Time { return start },
		Built: func() map[string]time.Time {
			return map[string]time.Time{matcher: built, "unbeaten": built}
		}})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error)
	go func() { done <- m.Start(ctx) }()
	t.Cleanup(func() { cancel(); require.NoError(t, <-done) })
	// The collector's sign of life tells the start once Start stored it.
	alive := fmt.Sprintf("cluster=%s,name=%s,part=collector,", cluster, matcher)
	require.Eventually(t, func() bool { return gather(t, m, name)[alive] == float64(start.Unix()) },
		5*time.Second, 10*time.Millisecond)

	answers := map[string]float64{}
	for key, v := range gather(t, m, name) {
		if strings.HasSuffix(key, "part=answers,") {
			answers[key] = v
		}
	}
	told := fmt.Sprintf("cluster=%s,name=%s,part=answers,", cluster, matcher)
	require.Equal(t, map[string]float64{told: float64(built.Unix())}, answers)
}

// spoke is a Spoke that is Ready at its generation, or is not Ready.
func spoke(name string, isReady bool) *configv1beta1.Spoke {
	status := metav1.ConditionFalse
	if isReady {
		status = metav1.ConditionTrue
	}
	gen, conds := ready(status, 2)
	return &configv1beta1.Spoke{ObjectMeta: meta(name),
		Status: configv1beta1.SpokeStatus{ObservedGeneration: gen, Conditions: conds}}
}

func TestAnOutcomeWithoutAResultIsToldAsZero(t *testing.T) {
	immediate := string(configv1beta1.RuleUrgencyImmediate)
	r := fake.NewClientBuilder().WithScheme(scheme(t)).WithObjects(spoke(clusterA, true), spoke(clusterB, true)).
		Build()
	counts := func([]string) []hub.PlaybookCounts {
		return []hub.PlaybookCounts{{Playbook: "container-cves", Results: map[hub.Counted]int{
			{Cluster: clusterA, Outcome: fleetv1beta1.OutcomeFail, Rule: "fix-available"}:                     3,
			{Cluster: clusterA, Outcome: fleetv1beta1.OutcomeFail, Rule: "fix-available", Urgency: immediate}: 2,
		}}}
	}

	got := gather(t, hubmetrics.New(hubmetrics.Options{Reader: r, Counts: counts}), "vexplain_results")

	want := map[string]float64{"cluster=cluster-a,outcome=fail,playbook=container-cves,rule=fix-available,": 5}
	for _, cluster := range []string{clusterA, clusterB} {
		for _, outcome := range []string{"pass", "fail", "warn", "error", "skip"} {
			want["cluster="+cluster+",outcome="+outcome+",playbook=container-cves,rule=,"] = 0
		}
	}
	require.Len(t, got, 11)
	require.Equal(t, want, got)
}

func TestWhatNeedsActionIsMissingWhileItCantBeTrusted(t *testing.T) {
	r := fake.NewClientBuilder().WithScheme(scheme(t)).WithObjects(spoke(clusterA, true), spoke(clusterB, false),
		spoke(clusterC, true)).Build()
	immediate := hub.Counted{Cluster: clusterA, Outcome: fleetv1beta1.OutcomeFail,
		Urgency: string(configv1beta1.RuleUrgencyImmediate)}
	counts := func(asked []string) []hub.PlaybookCounts {
		require.ElementsMatch(t, []string{clusterA, clusterB, clusterC}, asked)
		return []hub.PlaybookCounts{
			{Playbook: "judged", Results: map[hub.Counted]int{immediate: 2,
				{Cluster: clusterA, Outcome: fleetv1beta1.OutcomeFail, Urgency: "OutOfCycle"}: 1,
				// A cluster whose Spoke is gone has results still, and no series.
				{Cluster: "cluster-gone", Outcome: fleetv1beta1.OutcomeFail, Urgency: "Immediate"}: 7},
				Judged: map[string]bool{clusterA: true, clusterB: true, clusterC: false}},
			// A playbook without an urgency has two zeros.
			{Playbook: "plain", Results: map[hub.Counted]int{{Cluster: clusterA, Outcome: fleetv1beta1.OutcomePass}: 4},
				Judged: map[string]bool{clusterA: true}},
		}
	}

	m := hubmetrics.New(hubmetrics.Options{Reader: r, Counts: counts})
	got := gather(t, m, "vexplain_results_needing_action")

	require.Equal(t, map[string]float64{
		"cluster=cluster-a,playbook=judged,urgency=Immediate,":  2,
		"cluster=cluster-a,playbook=judged,urgency=OutOfCycle,": 1,
		"cluster=cluster-a,playbook=plain,urgency=Immediate,":   0,
		"cluster=cluster-a,playbook=plain,urgency=OutOfCycle,":  0,
	}, got)

	// A playbook that isn't read yet has neither series, and the results of the others stay told.
	none := hubmetrics.New(hubmetrics.Options{Reader: r, Counts: func([]string) []hub.PlaybookCounts { return nil }})
	require.Empty(t, gather(t, none, "vexplain_results_needing_action"))
	require.Empty(t, gather(t, none, "vexplain_results"))
	require.Contains(t, gather(t, m, "vexplain_results"),
		"cluster=cluster-gone,outcome=fail,playbook=judged,rule=,")
}
