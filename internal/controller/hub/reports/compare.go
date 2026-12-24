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

package reports

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	clusterv1alpha1 "github.com/bedag/vexplain/api/cluster/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/fleetclient"
)

// The most objects that one list of reports reads: by their metadata, in pages of 500; whole, in pages of 50, since one
// report can take 8 MiB, and a page of them would press on the spoke's server.
const (
	metadataPage = 500
	reportPage   = 50
)

// managed selects the reports that the builder writes.
var managed = client.MatchingLabels{ManagedByLabel: ManagedBy}

// compare makes the cluster's reports equal to what the hub's results say: it lists the cluster's results, builds the
// report of each of its resources, writes those that the cluster lacks or holds otherwise, and deletes a labelled
// report that two looks in a row find without results. A comparison that can't read the results, the cluster's
// discovery or its reports writes and deletes nothing, and is no look. One in which the spoke refuses a report writes
// the others and is a look all the same, since it read every list whole before it wrote: it deletes, and returns the
// refusals. One whose write fails otherwise stops there, deletes nothing, and is no look.
func (b *Builder) compare(ctx context.Context) error {
	started := time.Now()
	c := b.opts.Client
	resources, err := b.results(ctx)
	if err != nil {
		return b.failed(nil, err)
	}
	p, err := newPlan(c.RESTMapper(), resources)
	if err != nil {
		return b.failed(nil, err)
	}
	b.mu.Lock()
	w := &writer{
		cluster: b.opts.Cluster, c: c, plan: p, last: b.orphans, listed: map[client.ObjectKey]bool{},
		gone: map[client.ObjectKey]string{}, kept: map[client.ObjectKey]string{}, orphans: map[client.ObjectKey]bool{},
	}
	b.mu.Unlock()
	// It writes only once it has read the cluster's reports whole, so that a comparison that can't read them writes
	// nothing.
	if err := w.list(ctx); err != nil {
		return b.failed(nil, err)
	}
	for _, r := range w.updates {
		if err := w.update(ctx, r.metadata, r.held, r.want); err != nil {
			return b.failed(w, err)
		}
	}
	if err := w.createMissing(ctx); err != nil {
		return b.failed(w, err)
	}
	if err := w.deleteOrphans(ctx); err != nil {
		return b.failed(w, err)
	}
	w.log(ctx)
	if len(w.refused) > 0 {
		return b.refused(w, started)
	}
	b.succeeded(w, started)
	return nil
}

// results returns the rows of the hub's results about the cluster's resources, by resource, listed by their cluster
// label, which the hub API server keeps equal to their resource's cluster. It keeps only those whose resource names the
// cluster, since a store's label filter that let another cluster's result through would put it into this cluster's
// reports. It makes each result's row as the result's page comes, and keeps no result: a decoded result, with its
// metadata, managed fields and maps, takes about three times its row.
//
// shortcut: a comparison holds the rows of its cluster's results at once, as its plan holds every report before it writes one, about 200 MiB at 175,000 results; build and write one report at a time when a cluster outgrows that
func (b *Builder) results(ctx context.Context) (map[resourceRef][]row, error) {
	cluster := b.opts.Cluster
	byResource := map[resourceRef][]row{}
	if err := fleetclient.ListResults(ctx, b.opts.Results, func(page []fleetv1alpha1.Result) {
		for _, r := range page {
			if ref := refOf(r.Resource); ref.Cluster == cluster {
				byResource[ref] = append(byResource[ref], newRow(r))
			}
		}
	}, client.MatchingLabels{fleetv1alpha1.LabelCluster: cluster}); err != nil {
		return nil, fmt.Errorf("list the hub's results: %w", err)
	}
	return byResource, nil
}

// failed drops what the last successful comparison left, so that the drift check queues the cluster, and returns err.
// A failed comparison is no look, and one between two looks counts for none: it marks no orphan. One that read the
// cluster's reports, w, keeps the marks of only the orphans that it found without results again, so that a report
// whose results came back takes two more looks once they go again; one that didn't, w nil, keeps the marks as they are.
func (b *Builder) failed(w *writer, err error) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.seen = nil
	if w != nil {
		marks := make(map[client.ObjectKey]bool, len(w.gone))
		for key := range w.gone {
			marks[key] = true
		}
		b.orphans = marks
	}
	return err
}

// refused marks the orphans that the comparison of w found, as a successful comparison does, since the spoke refused a
// report only after the comparison had read every list whole. It drops what the last successful comparison left, so
// that the drift check queues the cluster, and returns the refusals, so that the rate limiter queues it again. The
// second look can then come within milliseconds, not once the results have been quiet: at worst a report whose results
// a run was writing goes, and the next comparison creates it again a few seconds later, but no report keeps a stale
// pass. Queueing the cluster after Quiet too, as a successful comparison with new orphans does, would retry a report
// refused for good every few seconds, whatever the backoff.
//
// A comparison that started at started and whose refusals are all for good, of reports invalid or too large, wrote all
// that the cluster takes, so the reports are up to date as of then. A report changed since it was read is not refused
// for good: the next comparison writes it.
func (b *Builder) refused(w *writer, started time.Time) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.seen, b.orphans = nil, w.orphans
	if !slices.ContainsFunc(w.refused, apierrors.IsConflict) {
		b.caughtUp(started)
	}
	return errors.Join(w.refused...)
}

// succeeded keeps what the comparison of w, which started at started, left, and takes its start as the time at which
// the reports were last up to date, since a result that changed during it isn't in them yet. A new orphan queues the
// cluster again once its results have been quiet, so that the second look comes soon; a report that waits for its
// namespace, once a drift has passed, so that it comes within a drift of the namespace.
func (b *Builder) succeeded(w *writer, started time.Time) {
	b.mu.Lock()
	b.seen, b.orphans = w.kept, w.orphans
	b.caughtUp(started)
	b.mu.Unlock()
	if len(w.orphans) > 0 {
		b.queue.AddAfter(w.cluster, b.opts.Quiet)
	}
	if w.skipped > 0 {
		b.queue.AddAfter(w.cluster, b.opts.Drift)
	}
}

// drifted says whether to compare the cluster's reports again: its labelled reports went, came or changed since its
// last successful comparison, it has had none, or its reports can't be listed. It lists them by their metadata. A look
// that finds none of these while no change waits and no comparison runs takes its start as the time at which the
// reports were last up to date: a comparison takes the changes over as it starts, so one that hangs would otherwise
// look like no change.
func (b *Builder) drifted(ctx context.Context) bool {
	started := time.Now()
	held, err := versions(ctx, b.opts.Client)
	if err != nil {
		logf.FromContext(ctx).Error(err, "Could not list the cluster's reports by their metadata", "cluster", b.opts.Cluster)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	drifted := err != nil || b.seen == nil || !maps.Equal(held, b.seen)
	if !drifted && b.changes == nil && !b.comparing {
		b.caughtUp(started)
	}
	return drifted
}

// DeleteManaged deletes every ResourceReport and ClusterResourceReport that c holds labelled
// app.kubernetes.io/managed-by: vexplain, listing them by their metadata, as a deleted Spoke's clean-up does. It deletes
// each at its listed version, so that one changed since, as one that lost the label, stays; one that is gone already is
// no error.
func DeleteManaged(ctx context.Context, c client.Client) error {
	held, err := versions(ctx, c)
	if err != nil {
		return fmt.Errorf("list the cluster's reports: %w", err)
	}
	for _, key := range slices.SortedFunc(maps.Keys(held), compareKeys) {
		r := newReport(metav1.ObjectMeta{Namespace: key.Namespace, Name: key.Name}, Content{})
		err := c.Delete(ctx, r, client.Preconditions{ResourceVersion: ptr.To(held[key])})
		if client.IgnoreNotFound(err) != nil && !apierrors.IsConflict(err) {
			return fmt.Errorf("delete the report %s: %w", key, err)
		}
	}
	return nil
}

// versions returns the version of each labelled report that c holds, by key, from lists of their metadata.
func versions(ctx context.Context, c client.Client) (map[client.ObjectKey]string, error) {
	held := map[client.ObjectKey]string{}
	for _, kind := range []string{"ResourceReportList", "ClusterResourceReportList"} {
		var next string
		for {
			page := &metav1.PartialObjectMetadataList{}
			page.SetGroupVersionKind(clusterv1alpha1.SchemeGroupVersion.WithKind(kind))
			if err := c.List(ctx, page, managed, client.Limit(metadataPage), client.Continue(next)); err != nil {
				return nil, err
			}
			for _, r := range page.Items {
				held[client.ObjectKey{Namespace: r.Namespace, Name: r.Name}] = r.ResourceVersion
			}
			if next = page.Continue; next == "" {
				break
			}
		}
	}
	return held, nil
}

// plan is what a comparison wants of a cluster's reports, by key: a report's namespace, empty for a
// ClusterReport, and its name.
type plan struct {
	want map[client.ObjectKey]Content // the report of each resource that discovery places
	// unplaced holds the error report of each one that it can't place, without the scope, which discovery can't give.
	unplaced map[client.ObjectKey]Content
	first    string // the first resource that it can't place, in key order
}

// resourceRef names a result's resource comparably, so that a comparison groups the results by it; an empty string is
// an absent field. It normalizes as the engine's playbook.Ref does, absent and empty fields alike, which the Results'
// names and labels depend on: the two must not diverge, or the builder would group the results otherwise than the
// engine names them.
type resourceRef struct{ Cluster, Group, Kind, Namespace, Name string }

// refOf returns r as a resourceRef.
func refOf(r fleetv1alpha1.ObjectRef) resourceRef {
	return resourceRef{
		Cluster: ptr.Deref(r.Cluster, ""), Group: ptr.Deref(r.Group, ""), Kind: r.Kind,
		Namespace: ptr.Deref(r.Namespace, ""), Name: r.Name,
	}
}

// ObjectRef returns r as the API names it, each empty field absent.
func (r resourceRef) ObjectRef() fleetv1alpha1.ObjectRef {
	absent := func(s string) *string {
		if s == "" {
			return nil
		}
		return &s
	}
	return fleetv1alpha1.ObjectRef{
		Cluster: absent(r.Cluster), Group: absent(r.Group), Kind: r.Kind, Namespace: absent(r.Namespace), Name: r.Name,
	}
}

// GroupKind returns the kind of r.
func (r resourceRef) GroupKind() schema.GroupKind {
	return schema.GroupKind{Group: r.Group, Kind: r.Kind}
}

// keyOf returns the key of the report about ref.
func keyOf(ref resourceRef) client.ObjectKey {
	return client.ObjectKey{Namespace: ref.Namespace, Name: Name(ref.Group, ref.Kind, ref.Name)}
}

// newPlan builds the report of each of resources, whose kind and scope mapper, the cluster's discovery, gives. It asks
// for each kind once, and returns the first error but a NoMatch, which says that the cluster doesn't serve the kind. It
// takes each resource's rows out of resources as it builds the resource's report, so that a comparison doesn't hold the
// rows and the reports built of them together.
func newPlan(mapper meta.RESTMapper, resources map[resourceRef][]row) (plan, error) {
	byKey := map[client.ObjectKey][]resourceRef{}
	for ref := range resources {
		key := keyOf(ref)
		byKey[key] = append(byKey[key], ref)
	}
	p := plan{want: map[client.ObjectKey]Content{}, unplaced: map[client.ObjectKey]Content{}}
	d := discovery{mapper: mapper, known: map[schema.GroupKind]*meta.RESTMapping{}}
	for _, key := range slices.SortedFunc(maps.Keys(byKey), compareKeys) {
		refs := byKey[key]
		var rows []row
		for _, ref := range refs {
			rows = append(rows, resources[ref]...)
			delete(resources, ref)
		}
		// Two resources can share a key, by a collision of 40 bits of SHA-256 or by a slash in a kind or a name: neither
		// gets a report, never one of both.
		apiVersion, reason := "", "two resources share the name of this report"
		if len(refs) == 1 {
			var err error
			if apiVersion, reason, err = d.place(refs[0]); err != nil {
				return plan{}, err
			}
		}
		if reason == "" {
			p.want[key] = build(refs[0].ObjectRef(), apiVersion, rows)
			continue
		}
		row := errorRow(firstPlaybook(rows), reason)
		p.unplaced[key] = errorReport(clusterv1alpha1.ReportScope{}, row, mostUrgent(rows))
		p.first = cmp.Or(p.first, Subject(refs[0].ObjectRef()))
	}
	return p, nil
}

// discovery asks a cluster's RESTMapper once per kind in a comparison, since the dynamic RESTMapper asks the server
// again on every miss and keeps no miss.
//
// shortcut: the manager's RESTMapper keeps a kind that it has mapped until the manager restarts, so a kind that the cluster stopped serving still maps and a changed preferred version stays in a report's scope; and a resource that discovery can't place is compared again only when a result or a report of its cluster changes; ask discovery afresh for each comparison when a live run or remote clusters show it
type discovery struct {
	mapper meta.RESTMapper
	known  map[schema.GroupKind]*meta.RESTMapping // nil: a kind that the cluster doesn't serve
}

// place returns the version at which the cluster serves ref's kind, or why discovery can't place ref.
func (d discovery) place(ref resourceRef) (apiVersion, reason string, err error) {
	kind := ref.GroupKind()
	mapping, err := d.mapping(kind)
	switch {
	case err != nil:
		return "", "", err
	case mapping == nil:
		return "", fmt.Sprintf("the kind %s isn't served by the cluster's API", kind), nil
	case mapping.Scope.Name() == meta.RESTScopeNameNamespace && ref.Namespace == "":
		return "", fmt.Sprintf("the kind %s is namespaced, and the resource names no namespace", kind), nil
	case mapping.Scope.Name() != meta.RESTScopeNameNamespace && ref.Namespace != "":
		return "", fmt.Sprintf("the kind %s is cluster-scoped, and the resource names a namespace", kind), nil
	}
	return mapping.GroupVersionKind.GroupVersion().String(), "", nil
}

// mapping returns the mapping of kind, nil when the cluster doesn't serve it. A discovery that failed can unwrap to a
// NoMatch, as for an aggregated API that is restarting: it is an error like any other, and only a NoMatch of its own
// says that the kind isn't served.
func (d discovery) mapping(kind schema.GroupKind) (*meta.RESTMapping, error) {
	if m, ok := d.known[kind]; ok {
		return m, nil
	}
	m, err := d.mapper.RESTMapping(kind)
	if err != nil {
		if errors.As(err, new(*apiutil.ErrResourceDiscoveryFailed)) || !meta.IsNoMatchError(err) {
			return nil, fmt.Errorf("discover the kind %s: %w", kind, err)
		}
		m = nil
	}
	d.known[kind] = m
	return m, nil
}

// firstPlaybook returns the first playbook of rows, which aren't empty, in name order.
func firstPlaybook(rows []row) string {
	policy := rows[0].Policy
	for _, r := range rows {
		policy = min(policy, r.Policy)
	}
	return policy
}

// errorRow returns the row that stands for the rows that a report can't hold: policy, the first playbook of those rows
// in name order, and message, which says why. It holds no rule, properties or timestamp, so that it stays the same from
// one comparison to the next.
func errorRow(policy, message string) clusterv1alpha1.ReportResult {
	return clusterv1alpha1.ReportResult{Source: Source, Policy: policy, Result: clusterv1alpha1.ResultError, Message: &message}
}

// refusalReport returns what a report that the spoke refused for reason holds in place of want: one error row, with
// the first playbook of want's rows, that names the refusal and never the server's message, which can quote a value,
// and want's urgency.
// Its scope is the one that the spoke holds, or for a report that it doesn't hold, the one that want has.
func refusalReport(scope clusterv1alpha1.ReportScope, want Content, reason metav1.StatusReason) Content {
	var policy string
	for i, r := range want.Results {
		if i == 0 || r.Policy < policy {
			policy = r.Policy
		}
	}
	row := errorRow(policy, fmt.Sprintf("the cluster's API refused the report (%s)", reason))
	return errorReport(scope, row, want.Urgency)
}

// errorReport returns what a report holds that can't hold its rows: row alone, under scope, a summary of one error,
// and urgency, the step of the results that it stands for.
func errorReport(scope clusterv1alpha1.ReportScope, row clusterv1alpha1.ReportResult, urgency string) Content {
	return Content{
		Scope: scope,
		Summary: clusterv1alpha1.ReportSummary{
			Pass: ptr.To[int32](0), Fail: ptr.To[int32](0), Warn: ptr.To[int32](0), Error: ptr.To[int32](1), Skip: ptr.To[int32](0),
		},
		Results: []clusterv1alpha1.ReportResult{row},
		Urgency: urgency,
	}
}

// writer makes one comparison's writes to a cluster, and keeps what they leave.
type writer struct {
	cluster string
	c       client.Client
	plan    plan
	last    map[client.ObjectKey]bool // the orphans that earlier comparisons marked, as Builder.orphans holds them

	listed  map[client.ObjectKey]bool   // the labelled reports that the cluster holds
	updates []rewrite                   // listed reports to write again
	gone    map[client.ObjectKey]string // orphans to delete, at their listed versions
	kept    map[client.ObjectKey]string // the reports that the cluster keeps, at their versions
	orphans map[client.ObjectKey]bool   // the reports found without results for the first time

	refused                            []error
	updated, created, deleted, skipped int
}

// rewrite is a listed report to write again: its metadata, what it holds, and what it should hold.
type rewrite struct {
	metadata   metav1.ObjectMeta
	held, want Content
}

// list lists the cluster's labelled reports, Reports of every namespace and then ClusterReports, whole,
// in pages of 50, and sorts each with found.
func (w *writer) list(ctx context.Context) error {
	var next string
	for {
		var page clusterv1alpha1.ResourceReportList
		if err := w.c.List(ctx, &page, managed, client.Limit(reportPage), client.Continue(next)); err != nil {
			return fmt.Errorf("list the cluster's Reports: %w", err)
		}
		for _, r := range page.Items {
			w.found(r.ObjectMeta, Content{Scope: r.Scope, Summary: r.Summary, Results: r.Results,
				Urgency: r.Labels[clusterv1alpha1.LabelUrgency]})
		}
		if next = page.Continue; next == "" {
			break
		}
	}
	for {
		var page clusterv1alpha1.ClusterResourceReportList
		if err := w.c.List(ctx, &page, managed, client.Limit(reportPage), client.Continue(next)); err != nil {
			return fmt.Errorf("list the cluster's ClusterReports: %w", err)
		}
		for _, r := range page.Items {
			w.found(r.ObjectMeta, Content{Scope: r.Scope, Summary: r.Summary, Results: r.Results,
				Urgency: r.Labels[clusterv1alpha1.LabelUrgency]})
		}
		if next = page.Continue; next == "" {
			return nil
		}
	}
}

// found sorts the listed report of metadata, which holds have. One that the plan wants, or whose resource discovery
// can't place, is kept when it holds what it should, and else is to be updated, keeping its other labels and its
// annotations; any other is an orphan, to be deleted when it is marked already, and else marked.
func (w *writer) found(metadata metav1.ObjectMeta, have Content) {
	key := client.ObjectKey{Namespace: metadata.Namespace, Name: metadata.Name}
	w.listed[key] = true
	want, wanted := w.plan.want[key]
	if unplaced, ok := w.plan.unplaced[key]; ok {
		unplaced.Scope = have.Scope
		want, wanted = unplaced, true
	}
	switch {
	case wanted && current(metadata, have, want):
		w.kept[key] = metadata.ResourceVersion
	case wanted:
		// What the report holds matters again only if its update is refused: its scope, and whether it holds the error
		// row of that refusal already, which a report of more rows doesn't. Their rows are left to go.
		if len(have.Results) > 1 {
			have.Results = nil
		}
		w.updates = append(w.updates, rewrite{metadata: metadata, held: have, want: want})
	case w.last[key]:
		w.gone[key] = metadata.ResourceVersion
	default:
		w.orphans[key], w.kept[key] = true, metadata.ResourceVersion
	}
}

// update writes want into the report of metadata, listed or read for adoption, which holds held, at the version that it
// was read at. A report that the spoke refuses as invalid or too large holds its error row instead, under the scope that
// it holds, unless it holds that already.
func (w *writer) update(ctx context.Context, metadata metav1.ObjectMeta, held, want Content) error {
	r := newReport(metadata, want)
	reason, err := w.settle(ctx, r, w.c.Update(ctx, r), &w.updated)
	if reason == "" {
		return err
	}
	refusal := refusalReport(held.Scope, want, reason)
	if current(metadata, held, refusal) {
		return nil
	}
	r = newReport(metadata, refusal)
	_, err = w.settle(ctx, r, w.c.Update(ctx, r), &w.updated)
	return err
}

// createMissing creates, in key order, each report that the plan wants and that the cluster doesn't hold labelled.
func (w *writer) createMissing(ctx context.Context) error {
	for _, key := range slices.SortedFunc(maps.Keys(w.plan.want), compareKeys) {
		if w.listed[key] {
			continue
		}
		if err := w.create(ctx, key, w.plan.want[key]); err != nil {
			return err
		}
	}
	return nil
}

// create creates the report of key, holding want. A report of its name without the label, which the list didn't give,
// is adopted. A namespace that is gone or ending refuses the create, and the report waits for the namespace. A report
// that the spoke refuses as invalid or too large is created as its error row instead, under want's scope.
func (w *writer) create(ctx context.Context, key client.ObjectKey, want Content) error {
	metadata := metav1.ObjectMeta{Namespace: key.Namespace, Name: key.Name}
	r := newReport(metadata, want)
	reason, err := w.settle(ctx, r, w.c.Create(ctx, r), &w.created)
	switch {
	case apierrors.IsAlreadyExists(err):
		return w.adopt(ctx, key, want)
	case namespaceGone(err):
		w.skipped++
		return nil
	case reason == "":
		return err
	}
	r = newReport(metadata, refusalReport(want.Scope, want, reason))
	_, err = w.settle(ctx, r, w.c.Create(ctx, r), &w.created)
	return err
}

// adopt reads the report of key and updates it to want, so that it gains the label, unless it holds want and the label
// already.
func (w *writer) adopt(ctx context.Context, key client.ObjectKey, want Content) error {
	metadata, have, err := get(ctx, w.c, key)
	if err != nil {
		return fmt.Errorf("read the report %s, which exists: %w", key, err)
	}
	if current(metadata, have, want) {
		w.kept[key] = metadata.ResourceVersion
		return nil
	}
	return w.update(ctx, metadata, have, want)
}

// deleteOrphans deletes, in key order, each listed orphan that was marked already. It deletes at the listed version,
// so that a report changed since, as one that lost the label, stays; one that is gone already is no error.
func (w *writer) deleteOrphans(ctx context.Context) error {
	for _, key := range slices.SortedFunc(maps.Keys(w.gone), compareKeys) {
		r := newReport(metav1.ObjectMeta{Namespace: key.Namespace, Name: key.Name}, Content{})
		err := w.c.Delete(ctx, r, client.Preconditions{ResourceVersion: ptr.To(w.gone[key])})
		if client.IgnoreNotFound(err) != nil {
			return fmt.Errorf("delete the report %s: %w", key, err)
		}
		if err == nil {
			w.deleted++
		}
	}
	return nil
}

// settle counts the create or update of r that answered err, in written when it succeeded, and keeps r's new version. A
// report that the spoke refused for what it holds is counted and logged, so that the comparison goes on with the next
// report: settle returns the reason of one found invalid or too large, which should hold its error row instead, and no
// reason for one changed since it was read, which the next comparison writes at its new version. Any other error it
// returns.
func (w *writer) settle(ctx context.Context, r client.Object, err error, written *int) (metav1.StatusReason, error) {
	key := client.ObjectKeyFromObject(r)
	switch {
	case err == nil:
		*written++
		w.kept[key] = r.GetResourceVersion()
		return "", nil
	case !apierrors.IsInvalid(err) && !apierrors.IsRequestEntityTooLargeError(err) && !apierrors.IsConflict(err):
		return "", fmt.Errorf("write the report %s: %w", key, err)
	}
	logf.FromContext(ctx).Error(err, "The cluster refused a report; the comparison goes on with the next",
		"cluster", w.cluster, "report", key)
	w.refused = append(w.refused, fmt.Errorf("write the report %s: %w", key, err))
	if apierrors.IsConflict(err) {
		return "", nil
	}
	return apierrors.ReasonForError(err), nil
}

// log writes one line about the comparison: what it wrote, what the cluster refused or left for later, and the first
// resource that discovery can't place.
func (w *writer) log(ctx context.Context) {
	logf.FromContext(ctx).Info("Compared the cluster's reports with the hub's results", "cluster", w.cluster,
		"updated", w.updated, "created", w.created, "deleted", w.deleted, "refused", len(w.refused),
		"skipped", w.skipped, "unplaced", len(w.plan.unplaced), "firstUnplaced", w.plan.first)
}

// get reads the report of key, a Report when key names a namespace and else a ClusterReport, and
// returns its metadata and what it holds.
func get(ctx context.Context, c client.Reader, key client.ObjectKey) (metav1.ObjectMeta, Content, error) {
	if key.Namespace == "" {
		var r clusterv1alpha1.ClusterResourceReport
		err := c.Get(ctx, key, &r)
		return r.ObjectMeta, Content{Scope: r.Scope, Summary: r.Summary, Results: r.Results,
			Urgency: r.Labels[clusterv1alpha1.LabelUrgency]}, err
	}
	var r clusterv1alpha1.ResourceReport
	err := c.Get(ctx, key, &r)
	return r.ObjectMeta, Content{Scope: r.Scope, Summary: r.Summary, Results: r.Results,
		Urgency: r.Labels[clusterv1alpha1.LabelUrgency]}, err
}

// newReport returns the report of metadata holding c, labelled as the builder's and with c's urgency, or without the
// label of an urgency where c has none, with its other labels and its annotations: a Report when metadata names a
// namespace, else a ClusterReport.
func newReport(metadata metav1.ObjectMeta, c Content) client.Object {
	metadata.Labels = maps.Clone(metadata.Labels)
	metav1.SetMetaDataLabel(&metadata, ManagedByLabel, ManagedBy)
	delete(metadata.Labels, clusterv1alpha1.LabelUrgency)
	if c.Urgency != "" {
		metadata.Labels[clusterv1alpha1.LabelUrgency] = c.Urgency
	}
	if metadata.Namespace == "" {
		return &clusterv1alpha1.ClusterResourceReport{ObjectMeta: metadata, Scope: c.Scope, Summary: c.Summary, Results: c.Results}
	}
	return &clusterv1alpha1.ResourceReport{ObjectMeta: metadata, Scope: c.Scope, Summary: c.Summary, Results: c.Results}
}

// current says whether a report of metadata holding have is the one that the builder wants: labelled, and holding
// want, the label of its urgency too. A nil list or map and an empty one are alike, since the server drops an empty
// one.
func current(metadata metav1.ObjectMeta, have, want Content) bool {
	return metadata.Labels[ManagedByLabel] == ManagedBy && equality.Semantic.DeepEqual(have, want)
}

// namespaceGone says whether the namespace lifecycle refused a create because the report's namespace is gone, a
// NotFound that names the kind namespaces, or ending, a cause NamespaceTerminating.
func namespaceGone(err error) bool {
	var status apierrors.APIStatus
	if apierrors.IsNotFound(err) && errors.As(err, &status) {
		if details := status.Status().Details; details != nil && details.Kind == "namespaces" {
			return true
		}
	}
	return apierrors.HasStatusCause(err, corev1.NamespaceTerminatingCause)
}

// compareKeys orders keys by namespace, then name.
func compareKeys(a, b client.ObjectKey) int {
	return cmp.Or(cmp.Compare(a.Namespace, b.Namespace), cmp.Compare(a.Name, b.Name))
}
