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

// Package metrics tells Prometheus what the hub's manager knows of its own configuration, from memory alone: a scrape
// calls no API server and waits for no cache.
package metrics

import (
	"context"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	fleetv1beta1 "github.com/bedag/vexplain/api/fleet/v1beta1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/conditions"
	"github.com/bedag/vexplain/internal/controller/hub"
	"github.com/bedag/vexplain/internal/controller/hub/clusters"
)

// Only the hub's manager reads the MCPServers, so the marker stands here and not with the agent's.
// +kubebuilder:rbac:groups=config.vexplain.bedag.ch,resources=mcpservers,verbs=list;watch

const (
	labelCluster  = "cluster"
	labelName     = "name"
	labelPlaybook = "playbook"
)

var (
	readyDesc = prometheus.NewDesc("vexplain_ready",
		"1 when the object's Ready condition, or a playbook's TriageValid, is True for its latest generation, else 0.",
		[]string{"kind", labelName, labelCluster}, nil)
	refusedDesc = prometheus.NewDesc("vexplain_records_refused_total",
		"Records of the collector that its cluster's manager refused, or that the hub didn't copy.",
		[]string{labelCluster, labelName}, nil)
	upToDateDesc = prometheus.NewDesc("vexplain_up_to_date_timestamp_seconds",
		"When the part of the picture was last up to date.", []string{"part", labelCluster, labelName}, nil)
	resultsDesc = prometheus.NewDesc("vexplain_results",
		"Results that the hub holds, by playbook, cluster, outcome and the rule that the result names.",
		[]string{labelPlaybook, labelCluster, "outcome", "rule"}, nil)
	needingActionDesc = prometheus.NewDesc("vexplain_results_needing_action",
		"Results that need action, by playbook, cluster and urgency, while everything there has been judged.",
		[]string{labelPlaybook, labelCluster, "urgency"}, nil)
	awaitedDesc = prometheus.NewDesc("vexplain_verdict_awaited_since_timestamp_seconds",
		"When the oldest proposal of the playbook that waits for a person's Verdict was made.",
		[]string{labelPlaybook}, nil)
)

// Options are what a scrape reads, all of it in memory.
type Options struct {
	// Reader is the manager's cache: Spokes, Rules, Playbooks, ModelConfigs, MCPServers and Assessments.
	Reader client.Reader
	// Registry holds what the hub last read of each cluster's Collectors, and when each part of each cluster was last up
	// to date.
	Registry *clusters.Registry
	// Beats tells the last sign of life of every collector; nil: none is told.
	Beats func() []hub.Beat
	// Results and Decisions tell when the hub's results and what triage decides were last up to date, zero while
	// they can't tell; nil: it isn't told.
	Results, Decisions func() time.Time
	// Counts tells the results of each playbook whose stored results were read whole, and for each of the clusters
	// whether everything there has been judged; nil: they aren't told.
	Counts func(clusters []string) []hub.PlaybookCounts
	// Built tells, by the collector's name, when the oldest database was built that its answers in use rest on; nil:
	// it isn't told.
	Built func() map[string]time.Time
	// Now is the clock; nil: time.Now.
	Now func() time.Time
}

// Metrics is a prometheus.Collector and a runnable of the leader.
type Metrics struct {
	o     Options
	start atomic.Pointer[time.Time] // when the leader began; nil before
}

// New returns the collector of o.
func New(o Options) *Metrics { return &Metrics{o: o} }

// SetupWithManager asks the manager's cache for the informer of each kind, so that the manager has synced them before
// it starts m, and adds m.
func (m *Metrics) SetupWithManager(mgr ctrl.Manager) error {
	for _, obj := range []client.Object{&configv1beta1.Spoke{}, &configv1beta1.Rule{}, &configv1beta1.Playbook{},
		&configv1alpha1.ModelConfig{}, &configv1alpha1.MCPServer{}, &triagev1alpha1.Assessment{}} {
		if _, err := mgr.GetCache().GetInformer(context.Background(), obj); err != nil {
			return fmt.Errorf("watch %T for the metrics: %w", obj, err)
		}
	}
	return mgr.Add(m)
}

// NeedLeaderElection makes m run on the leader alone, whose memory holds what the metrics tell.
func (m *Metrics) NeedLeaderElection() bool { return true }

// Start keeps m in controller-runtime's registry until ctx ends.
func (m *Metrics) Start(ctx context.Context) error {
	now := time.Now()
	if m.o.Now != nil {
		now = m.o.Now()
	}
	m.start.Store(&now)
	if err := ctrlmetrics.Registry.Register(m); err != nil {
		return fmt.Errorf("register the hub's metrics: %w", err)
	}
	<-ctx.Done()
	ctrlmetrics.Registry.Unregister(m)
	return nil
}

// Describe sends the descriptors of the series.
func (m *Metrics) Describe(ch chan<- *prometheus.Desc) {
	ch <- readyDesc
	ch <- awaitedDesc
	ch <- resultsDesc
	ch <- needingActionDesc
	ch <- refusedDesc
	ch <- upToDateDesc
}

// Collect reads memory alone. A kind that can't be listed is logged and left out, since controller-runtime fails the
// whole scrape when one collector errors.
func (m *Metrics) Collect(ch chan<- prometheus.Metric) {
	ctx := context.Background()
	m.ready(ctx, ch)
	m.awaited(ctx, ch)
	m.collectors(ch)
	m.clusters(ch)
	m.silent(ch)
	m.upToDate(ch, "results", m.o.Results)
	m.upToDate(ch, "decisions", m.o.Decisions)
	m.answers(ch)
	m.results(ctx, ch)
}

// list fills list from the reader without copying what it holds: nothing of it is changed.
func (m *Metrics) list(ctx context.Context, list client.ObjectList) error {
	if err := m.o.Reader.List(ctx, list, client.UnsafeDisableDeepCopy); err != nil {
		logf.FromContext(ctx).Error(err, "list for the metrics", "list", fmt.Sprintf("%T", list))
		return err
	}
	return nil
}

func (m *Metrics) ready(ctx context.Context, ch chan<- prometheus.Metric) {
	emit := func(kind, name, cluster string, o metav1.Object, observed *int64, conds []metav1.Condition) {
		v := 0.0
		if c := meta.FindStatusCondition(conds, "Ready"); c != nil && c.Status == metav1.ConditionTrue &&
			observed != nil && *observed == o.GetGeneration() {
			v = 1
		}
		ch <- prometheus.MustNewConstMetric(readyDesc, prometheus.GaugeValue, v, kind, name, cluster)
	}
	if l := (&configv1beta1.SpokeList{}); m.list(ctx, l) == nil {
		for i := range l.Items {
			o := &l.Items[i]
			emit("Spoke", o.Name, o.Name, o, o.Status.ObservedGeneration, o.Status.Conditions)
		}
	}
	if l := (&configv1beta1.RuleList{}); m.list(ctx, l) == nil {
		for i := range l.Items {
			o := &l.Items[i]
			emit("Rule", o.Name, "", o, o.Status.ObservedGeneration, o.Status.Conditions)
		}
	}
	if l := (&configv1beta1.PlaybookList{}); m.list(ctx, l) == nil {
		for i := range l.Items {
			o := &l.Items[i]
			emit("Playbook", o.Name, "", o, o.Status.ObservedGeneration, o.Status.Conditions)
			if o.Spec.Triage == nil {
				continue
			}
			v := 0.0
			if c := conditions.At(o.Status.Conditions, configv1beta1.ConditionTriageValid, o.Generation); c != nil &&
				c.Status == metav1.ConditionTrue {
				v = 1
			}
			ch <- prometheus.MustNewConstMetric(readyDesc, prometheus.GaugeValue, v, "Playbook triage", o.Name, "")
		}
	}
	if l := (&configv1alpha1.ModelConfigList{}); m.list(ctx, l) == nil {
		for i := range l.Items {
			o := &l.Items[i]
			emit("ModelConfig", o.Name, "", o, o.Status.ObservedGeneration, o.Status.Conditions)
		}
	}
	if l := (&configv1alpha1.MCPServerList{}); m.list(ctx, l) == nil {
		for i := range l.Items {
			o := &l.Items[i]
			emit("MCPServer", o.Name, "", o, o.Status.ObservedGeneration, o.Status.Conditions)
		}
	}
}

func (m *Metrics) awaited(ctx context.Context, ch chan<- prometheus.Metric) {
	l := &triagev1alpha1.AssessmentList{}
	if m.list(ctx, l) != nil {
		return
	}
	oldest := map[string]time.Time{}
	for i := range l.Items {
		a := &l.Items[i]
		c := meta.FindStatusCondition(a.Status.Conditions, triagev1alpha1.ConditionInForce)
		if c == nil || c.Reason != triagev1alpha1.ReasonAwaitingVerdict || a.Status.CompletionTime == nil {
			continue
		}
		t := a.Status.CompletionTime.Time
		if old, ok := oldest[a.Spec.PlaybookRef.Name]; !ok || t.Before(old) {
			oldest[a.Spec.PlaybookRef.Name] = t
		}
	}
	for playbook, t := range oldest {
		ch <- prometheus.MustNewConstMetric(awaitedDesc, prometheus.GaugeValue, float64(t.Unix()), playbook)
	}
}

// collectors tells each Collector that the registry holds, of every cluster, once.
func (m *Metrics) collectors(ch chan<- prometheus.Metric) {
	if m.o.Registry == nil {
		return
	}
	for _, c := range m.o.Registry.Collectors() {
		v := 0.0
		if c.Ready {
			v = 1
		}
		ch <- prometheus.MustNewConstMetric(readyDesc, prometheus.GaugeValue, v, "Collector", c.Name, c.Cluster)
		ch <- prometheus.MustNewConstMetric(refusedDesc, prometheus.CounterValue, float64(c.Refused), c.Cluster, c.Name)
	}
}

// clusters tells when each part of each cluster that the registry knows was last up to date.
func (m *Metrics) clusters(ch chan<- prometheus.Metric) {
	if m.o.Registry == nil {
		return
	}
	for cluster, parts := range m.o.Registry.UpToDate() {
		for part, t := range parts {
			if !t.IsZero() {
				ch <- prometheus.MustNewConstMetric(upToDateDesc, prometheus.GaugeValue, float64(t.Unix()), string(part),
					cluster, "")
			}
		}
	}
}

// upToDate tells when the part of the hub as a whole, which has no cluster or name, was last up to date, once it knows.
func (m *Metrics) upToDate(ch chan<- prometheus.Metric, part string, at func() time.Time) {
	if at == nil {
		return
	}
	if t := at(); !t.IsZero() {
		ch <- prometheus.MustNewConstMetric(upToDateDesc, prometheus.GaugeValue, float64(t.Unix()), part, "", "")
	}
}

// silent tells since when each collector has given no sign of life. A time from before this replica led is told as the
// start, since the replica waited as the standby and hasn't judged anything older; a beat without a time gets it too.
func (m *Metrics) silent(ch chan<- prometheus.Metric) {
	if m.o.Beats == nil {
		return
	}
	var start time.Time
	if s := m.start.Load(); s != nil {
		start = *s
	}
	for _, b := range m.o.Beats() {
		t := b.Time
		if t.Before(start) {
			t = start
		}
		ch <- prometheus.MustNewConstMetric(upToDateDesc, prometheus.GaugeValue, float64(t.Unix()), "collector",
			b.Cluster, b.Collector)
	}
}

// answers tells how old the known vulnerabilities are: for each collector whose feeds say when they were built, when
// the oldest database was built that its answers in use rest on, under the cluster of its heartbeat on the hub. The
// time is the database's own, also one from before this replica led: its age is what is told.
func (m *Metrics) answers(ch chan<- prometheus.Metric) {
	if m.o.Built == nil || m.o.Beats == nil {
		return
	}
	built := m.o.Built()
	for _, b := range m.o.Beats() {
		if t, ok := built[b.Collector]; ok && b.Role == configv1beta1.CollectorRoleHub {
			ch <- prometheus.MustNewConstMetric(upToDateDesc, prometheus.GaugeValue, float64(t.Unix()), "answers",
				b.Cluster, b.Collector)
		}
	}
}

// outcomes are every outcome that a result has, each told at 0 where no result has it without a rule.
var outcomes = []fleetv1beta1.Outcome{fleetv1beta1.OutcomePass, fleetv1beta1.OutcomeFail, fleetv1beta1.OutcomeWarn,
	fleetv1beta1.OutcomeError, fleetv1beta1.OutcomeSkip}

// urgencies are the values of the label that marks a result as in need of action, each told at 0 where none has it.
var urgencies = []string{string(configv1beta1.RuleUrgencyImmediate), string(configv1beta1.RuleUrgencyOutOfCycle)}

// results tells the results of every playbook that the hub has read whole, for the clusters of the Spokes and for any
// cluster that a result names. What needs action is told only for a Ready Spoke whose results have all been judged
// with what its collectors say now: while a cluster is out of reach, findings count as open that somebody passed.
func (m *Metrics) results(ctx context.Context, ch chan<- prometheus.Metric) {
	l := &configv1beta1.SpokeList{}
	if m.o.Counts == nil || m.list(ctx, l) != nil {
		return
	}
	spokes := make([]string, len(l.Items))
	readySpoke := map[string]bool{}
	for i := range l.Items {
		o := &l.Items[i]
		spokes[i] = o.Name
		readySpoke[o.Name] = meta.IsStatusConditionTrue(o.Status.Conditions, "Ready") &&
			o.Status.ObservedGeneration != nil && *o.Status.ObservedGeneration == o.Generation
	}
	type key struct {
		cluster string
		outcome fleetv1beta1.Outcome
		rule    string
	}
	for _, p := range m.o.Counts(spokes) {
		// The counts tell the urgency apart, which these series don't.
		sums := map[key]int{}
		needing := map[string]map[string]int{}
		for _, c := range spokes {
			needing[c] = map[string]int{}
			for _, outcome := range outcomes {
				sums[key{c, outcome, ""}] = 0
			}
		}
		for k, n := range p.Results {
			if _, ok := needing[k.Cluster]; !ok {
				needing[k.Cluster] = map[string]int{}
				for _, outcome := range outcomes {
					sums[key{k.Cluster, outcome, ""}] = 0
				}
			}
			sums[key{k.Cluster, k.Outcome, k.Rule}] += n
			needing[k.Cluster][k.Urgency] += n
		}
		for k, n := range sums {
			ch <- prometheus.MustNewConstMetric(resultsDesc, prometheus.GaugeValue, float64(n), p.Playbook, k.cluster,
				string(k.outcome), k.rule)
		}
		for _, cluster := range spokes {
			if !readySpoke[cluster] || !p.Judged[cluster] {
				continue
			}
			for _, urgency := range urgencies {
				ch <- prometheus.MustNewConstMetric(needingActionDesc, prometheus.GaugeValue,
					float64(needing[cluster][urgency]), p.Playbook, cluster, urgency)
			}
		}
	}
}
