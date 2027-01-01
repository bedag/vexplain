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

package exposure

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/bedag/vexplain/sdk/collector"
	"github.com/bedag/vexplain/sdk/evidence"
	"github.com/bedag/vexplain/sdk/scope"
	"github.com/bedag/vexplain/sdk/workloads"
)

// A build computes the exposure of the cluster's workloads in three steps, so that a change computes again only what
// it can change:
//
//  1. Routing, read whole at every build: the namespaces, the nodes' addresses, what exposes each Service, with its
//     entry points, which pods the EndpointSlices name, and Cilium's policies of the whole cluster. This step matches
//     no selector against a pod. It costs one pass over those objects.
//  2. The workloads of each namespace that a change touched: their pods, the pod template of a CronJob as one more,
//     what exposes them, and what the policies that select their pods let in and let them reach. This is where the
//     selectors of Services and policies meet the pods, one namespace at a time. A change of the namespaces, of the
//     nodes' addresses, or of a policy of the whole cluster, touches every namespace.
//  3. Indirect exposure, of the workloads of the namespaces of step 2, or of every workload when step 2 changed which
//     workloads are exposed, or the pods of one, or what one may reach. Each workload looks for exposed workloads only
//     in the namespaces that its ingress lets in.

// maxWidenedBy is how many objects an event names that set its workload's reach, as the exposure type's schema allows.
const maxWidenedBy = 8

// workloadKey names a workload as the subject of its events does: the namespace, and the API group, the kind and the
// name of its top-level owner. Two workloads of the same name that run at once, one being deleted, are one.
type workloadKey struct{ namespace, group, kind, name string }

// ref is the workload as a subject and as the resource of its record. The collector leaves out the cluster, which
// vexplain adds.
func (k workloadKey) ref() collector.Ref {
	return collector.Ref{Group: k.group, Kind: k.kind, Namespace: k.namespace, Name: k.name}
}

// workload is what a build found of a workload.
type workload struct {
	key workloadKey
	// inScope says that a pod of the workload, or a CronJob's template as one, is in the scope of the Watch's context:
	// only such a workload gets an event. Every workload counts for the indirect exposure of the others.
	inScope bool
	// pods are the distinct views of the workload's pods: what a peer of a policy can select them by.
	pods     []podView
	podsSeen map[string]bool
	// via are the objects that expose the workload, sorted, all of them.
	via []evidence.ObjectRef
	// entryPoints are the workload's ways in from outside the cluster, sorted, the first evidence.MaxEntryPoints, and
	// unchecked why a way in can't be asked about, sorted.
	entryPoints []evidence.EntryPoint
	unchecked   []string
	// services are the Services that route to the workload's pods, and hostPorts the addresses of the nodes on which
	// each host port of its pods is reached: step 2 of a build collects them, and then the workload's ways in.
	services  map[namespaced]bool
	hostPorts map[hostPort][]string
	// ingress is what the policies let in to its pods, and egress what they let its pods reach, each for all of
	// them.
	ingress, egress access
	// reach is how far the rest of the cluster reaches the workload: its widest pod's. widenedBy is what set it, sorted,
	// all of it: an event names the first maxWidenedBy.
	reach     level
	widenedBy []widening
	// unseen is what the collector couldn't evaluate of how far the workload is reached, sorted.
	unseen   []string
	indirect bool
	// data is the data of the workload's event, once it is encoded. A change of the workload drops it.
	data []byte
}

// addPod adds the view of a pod to the workload's, unless an equal one is there.
func (wl *workload) addPod(p podView) {
	key := fmt.Sprint(p.labels, "/", p.serviceAccount)
	if !wl.podsSeen[key] {
		wl.podsSeen[key] = true
		wl.pods = append(wl.pods, p)
	}
}

// hostPort is a host port of a workload's pods, with its protocol.
type hostPort struct {
	port     int32
	protocol string
}

// exposed says that something outside the cluster reaches the workload.
func (wl *workload) exposed() bool { return len(wl.via) > 0 }

// onNode adds the ways in to a pod of the workload on its node's address. A pod on its node's network may listen on
// any port, declared or not, so no source can be asked about it: HostNetwork. Each host port of another pod is reached
// on the addresses of its node, which a pod that no node runs yet lacks, as do a CronJob's template and a pod on a node
// without an address: NoAddress.
func (wl *workload) onNode(pod *corev1.Pod, nodes map[string][]string) {
	if pod.Spec.HostNetwork {
		wl.unchecked = append(wl.unchecked, evidence.UncheckedHostNetwork)
		return
	}
	addresses := nodes[pod.Spec.NodeName]
	if len(addresses) == 0 {
		wl.unchecked = append(wl.unchecked, evidence.UncheckedNoAddress)
	}
	for _, port := range hostPorts(pod) {
		key := hostPort{port: port.HostPort, protocol: cmp.Or(string(port.Protocol), tcp)}
		wl.hostPorts[key] = append(wl.hostPorts[key], addresses...)
	}
}

// exposeThrough collects the ways in to the workload: those of the exposers of its Services, and of its own object,
// whose host ports are reached on the nodes of its pods. It keeps the first evidence.MaxEntryPoints entry points,
// sorted, without duplicates, and the reasons why a way in can't be asked about, sorted, each once.
func (wl *workload) exposeThrough(exposers map[namespaced][]exposer) {
	for service := range wl.services {
		for _, e := range exposers[service] {
			wl.via = append(wl.via, e.ref)
			wl.entryPoints = append(wl.entryPoints, e.entryPoints...)
			wl.unchecked = append(wl.unchecked, e.unchecked...)
		}
	}
	own := exposer{ref: objectRef(wl.key.group, wl.key.kind, wl.key.namespace, wl.key.name)}
	for port, addresses := range wl.hostPorts {
		own.way(nil, addresses, port.port, port.protocol)
	}
	wl.entryPoints = append(wl.entryPoints, own.entryPoints...)
	wl.unchecked = append(wl.unchecked, own.unchecked...)
	wl.via = sortedRefs(wl.via)
	slices.SortFunc(wl.entryPoints, compareEntryPoints)
	wl.entryPoints = slices.CompactFunc(wl.entryPoints, func(a, b evidence.EntryPoint) bool {
		return compareEntryPoints(a, b) == 0
	})
	if len(wl.entryPoints) > evidence.MaxEntryPoints {
		wl.entryPoints = wl.entryPoints[:evidence.MaxEntryPoints]
		wl.unchecked = append(wl.unchecked, evidence.UncheckedTooManyEntryPoints)
	}
	slices.Sort(wl.unchecked)
	wl.unchecked = slices.Compact(wl.unchecked)
}

// widen takes how far the rest of the cluster reaches a pod of the workload, and what set that: the workload's reach is
// its widest pod's, and what set that.
func (wl *workload) widen(l level, why []widening) {
	switch {
	case l > wl.reach:
		wl.reach, wl.widenedBy = l, why
	case l == wl.reach:
		wl.widenedBy = append(wl.widenedBy, why...)
	}
}

// encode returns the data of the workload's event.
func (wl *workload) encode() ([]byte, error) {
	if wl.data != nil {
		return wl.data, nil
	}
	exposure := evidence.Exposure{
		External: evidence.ExternalExposure{
			Exposed: wl.exposed(), EntryPoints: wl.entryPoints, Unchecked: wl.unchecked,
		},
		InternalReach: wl.reach.String(),
		Indirect:      wl.indirect,
		Unseen:        wl.unseen,
	}
	for _, w := range wl.widenedBy[:min(len(wl.widenedBy), maxWidenedBy)] {
		widening := evidence.Widening{Kind: w.kind, Namespace: w.namespace, Name: w.name, Reason: w.reason}
		if w.rule != noRule {
			widening.Rule = &w.rule
		}
		exposure.WidenedBy = append(exposure.WidenedBy, widening)
	}
	data, err := json.Marshal(exposure)
	if err != nil {
		return nil, fmt.Errorf("encode the exposure of %s: %w", wl.key.ref(), err)
	}
	wl.data = data
	return data, nil
}

// rules are what the context of a Watch says about the workloads: which pods are in scope, and which are vexplain's
// own, which count only in vexplain's namespace.
type rules struct {
	scope                          *scope.Matcher
	ownPodLabel, operatorNamespace string
}

// rulesOf reads the rules from the context of a Watch. It refuses a scope that it can't read fully, as scope.Parse
// does.
func rulesOf(c collector.Context) (rules, error) {
	matcher, err := scope.Parse(c.Scope)
	if err != nil {
		return rules{}, err
	}
	return rules{scope: matcher, ownPodLabel: c.OwnPodLabel, operatorNamespace: c.OperatorNamespace}, nil
}

// routing is what step 1 of a build reads.
type routing struct {
	namespaces namespaceLabels
	// exposers are the objects that expose each Service, with their ways in to it, by its namespace and name, sorted
	// by object: the Service itself when it faces outside, and the Ingresses and routes that count and route to it.
	exposers map[namespaced][]exposer
	// backed are the Services, sorted, whose EndpointSlices name each pod, by the pod's namespace and name, and
	// sliceNamespaces the namespaces of the pods that each Service's slices name.
	backed          map[namespaced][]namespaced
	sliceNamespaces map[namespaced][]string
	// clusterwide are the policies of Cilium's CiliumClusterwideNetworkPolicies, and clusterwideSpecs their rules,
	// by name, which tell whether they changed.
	clusterwide      []*policy
	clusterwideSpecs map[string][]any
	// unseenParents are the routes that count only through a parentRef of a kind that the collector doesn't read.
	unseenParents map[evidence.ObjectRef]bool
	// nodes are the InternalIP and ExternalIP addresses of each node, by its name, on which node ports and host ports
	// are reached.
	nodes map[string][]string
}

// widelyChanged reports whether rt differs from before in what can change the workloads of every namespace: the
// namespaces and their labels, which the scope and the policies' namespace selectors read, the policies of the whole
// cluster, the routes that count only through a parentRef that the collector can't read, which are rare, or the nodes'
// addresses, on which every node port is reached.
func (rt *routing) widelyChanged(before *routing) bool {
	sameLabels := func(a, b map[string]string) bool { return maps.Equal(a, b) }
	return !maps.EqualFunc(rt.namespaces, before.namespaces, sameLabels) ||
		!equality.Semantic.DeepEqual(rt.clusterwideSpecs, before.clusterwideSpecs) ||
		!maps.Equal(rt.unseenParents, before.unseenParents) || !maps.EqualFunc(rt.nodes, before.nodes, slices.Equal)
}

// changedNamespaces returns the namespaces whose workloads the differences between rt and before can change: those of
// the Services whose exposers changed, or their ways in, such as the hosts of an Ingress or the addresses of its
// status, with the namespaces of the pods that their EndpointSlices name, and those of the pods that EndpointSlices
// name for other Services.
func (rt *routing) changedNamespaces(before *routing) map[string]bool {
	changed := map[string]bool{}
	services := slices.Concat(slices.Collect(maps.Keys(rt.exposers)), slices.Collect(maps.Keys(before.exposers)))
	for _, service := range services {
		if !reflect.DeepEqual(rt.exposers[service], before.exposers[service]) {
			changed[service.Namespace] = true
			for _, ns := range slices.Concat(rt.sliceNamespaces[service], before.sliceNamespaces[service]) {
				changed[ns] = true
			}
		}
	}
	pods := slices.Concat(slices.Collect(maps.Keys(rt.backed)), slices.Collect(maps.Keys(before.backed)))
	for _, pod := range pods {
		if !slices.Equal(rt.backed[pod], before.backed[pod]) {
			changed[pod.Namespace] = true
		}
	}
	return changed
}

// builder computes the exposure of a Watch's workloads, and keeps what the last build found, so that the next one
// computes again only what changed.
type builder struct {
	w        *Watcher
	r        client.Reader
	rules    rules
	settings settings

	routing     *routing
	byNamespace map[string]map[workloadKey]*workload
	// frontier holds a signature of each exposed workload: its pods and what it may reach.
	frontier map[workloadKey]string
}

func newBuilder(w *Watcher, rl rules, s settings) *builder {
	return &builder{w: w, r: w.informers, rules: rl, settings: s, byNamespace: map[string]map[workloadKey]*workload{}}
}

// build computes the exposure of the workloads of every namespace when all, and else of the namespaces of dirty, and
// of those that the changes of the routing touch. It reads the optional kinds of available.
func (b *builder) build(ctx context.Context, available map[schema.GroupKind]schema.GroupVersionKind, all bool,
	dirty map[string]bool) error {
	b.w.builds.Add(1)
	rt, err := b.readRouting(ctx, available)
	if err != nil {
		return err
	}
	all = all || b.routing == nil || rt.widelyChanged(b.routing)
	touched := map[string]bool{}
	maps.Copy(touched, dirty)
	if all {
		touched = map[string]bool{}
		for ns := range rt.namespaces {
			touched[ns] = true
		}
		for ns := range b.byNamespace {
			touched[ns] = true
		}
	} else {
		maps.Copy(touched, rt.changedNamespaces(b.routing))
	}
	b.routing = rt
	for _, ns := range slices.Sorted(maps.Keys(touched)) {
		found, err := b.namespace(ctx, ns, available)
		if err != nil {
			return err
		}
		b.w.recomputed.Add(1)
		if len(found) == 0 {
			delete(b.byNamespace, ns)
		} else {
			b.byNamespace[ns] = found
		}
	}
	frontier := b.frontierOf()
	if all || !maps.Equal(frontier, b.frontier) {
		b.decideIndirect(nil)
	} else {
		b.decideIndirect(touched)
	}
	b.frontier = frontier
	return nil
}

// events returns the data of the record of each workload in scope, by workload.
func (b *builder) events() (map[workloadKey][]byte, error) {
	events := map[workloadKey][]byte{}
	for _, found := range b.byNamespace {
		for _, wl := range found {
			if !wl.inScope {
				continue
			}
			data, err := wl.encode()
			if err != nil {
				return nil, err
			}
			events[wl.key] = data
		}
	}
	return events, nil
}

// The kinds that the collector reads, in the version that it reads them in. It reads namespaces, ReplicaSets and Jobs
// as metadata: a cache of the whole objects would hold what it never reads, such as the pod templates of every
// ReplicaSet and Job of the cluster. workloads.ResolveOwner reads ReplicaSets and Jobs as metadata too.
var (
	podKind           = corev1.SchemeGroupVersion.WithKind(kindPod)
	namespaceKind     = corev1.SchemeGroupVersion.WithKind("Namespace")
	nodeKind          = corev1.SchemeGroupVersion.WithKind("Node")
	serviceKind       = corev1.SchemeGroupVersion.WithKind(kindService)
	endpointSliceKind = discoveryv1.SchemeGroupVersion.WithKind("EndpointSlice")
	ingressKind       = networkingv1.SchemeGroupVersion.WithKind("Ingress")
	policyKind        = networkingv1.SchemeGroupVersion.WithKind("NetworkPolicy")
	replicaSetKind    = appsv1.SchemeGroupVersion.WithKind("ReplicaSet")
	jobKind           = batchv1.SchemeGroupVersion.WithKind("Job")
	cronJobKind       = batchv1.SchemeGroupVersion.WithKind("CronJob")
)

// The optional kinds, by group and kind: the cluster serves them in a version that the Watch finds out.
var (
	gatewayKind = schema.GroupKind{Group: gatewayGroup, Kind: kindGateway}
	routeKinds  = []schema.GroupKind{
		{Group: gatewayGroup, Kind: kindHTTPRoute}, {Group: gatewayGroup, Kind: kindTLSRoute},
		{Group: gatewayGroup, Kind: kindGRPCRoute},
	}
	ciliumKind      = schema.GroupKind{Group: ciliumGroup, Kind: ciliumPolicyKind}
	clusterwideKind = schema.GroupKind{Group: ciliumGroup, Kind: clusterwidePolicyKind}
)

// readRouting reads step 1 of a build.
func (b *builder) readRouting(ctx context.Context, available map[schema.GroupKind]schema.GroupVersionKind) (
	*routing, error) {
	rt := &routing{
		namespaces: namespaceLabels{}, exposers: map[namespaced][]exposer{},
		backed: map[namespaced][]namespaced{}, sliceNamespaces: map[namespaced][]string{},
		clusterwideSpecs: map[string][]any{}, unseenParents: map[evidence.ObjectRef]bool{},
		nodes: map[string][]string{},
	}
	namespaces, err := listMetadata(ctx, b.r, namespaceKind)
	if err != nil {
		return nil, err
	}
	for i := range namespaces {
		nsLabels := maps.Clone(namespaces[i].Labels)
		if nsLabels == nil {
			nsLabels = map[string]string{}
		}
		nsLabels[corev1.LabelMetadataName] = namespaces[i].Name
		rt.namespaces[namespaces[i].Name] = nsLabels
	}
	var nodes corev1.NodeList
	if err := b.r.List(ctx, &nodes, client.UnsafeDisableDeepCopy); err != nil {
		return nil, fmt.Errorf("list the nodes: %w", err)
	}
	for i := range nodes.Items {
		// The cache holds a node's InternalIP and ExternalIP addresses alone, as trimNode keeps them. A node without
		// either has an entry all the same: it serves node ports, on an address that no entry point can name.
		var addresses []string
		for _, address := range nodes.Items[i].Status.Addresses {
			addresses = append(addresses, address.Address)
		}
		rt.nodes[nodes.Items[i].Name] = addresses
	}
	add := func(service namespaced, by exposer) {
		rt.exposers[service] = append(rt.exposers[service], by)
	}
	if err := b.readServices(ctx, rt.nodes, add); err != nil {
		return nil, err
	}
	if err := b.readIngresses(ctx, add); err != nil {
		return nil, err
	}
	if err := b.readRoutes(ctx, available, rt, add); err != nil {
		return nil, err
	}
	var endpointSlices discoveryv1.EndpointSliceList
	if err := b.r.List(ctx, &endpointSlices, client.UnsafeDisableDeepCopy); err != nil {
		return nil, fmt.Errorf("list the EndpointSlices: %w", err)
	}
	for i := range endpointSlices.Items {
		service, pods := slicePods(&endpointSlices.Items[i])
		for _, pod := range pods {
			rt.backed[pod] = append(rt.backed[pod], service)
			rt.sliceNamespaces[service] = append(rt.sliceNamespaces[service], pod.Namespace)
		}
	}
	if gvk, ok := available[clusterwideKind]; ok {
		policies, err := listUnstructured(ctx, b.r, gvk, "")
		if err != nil {
			return nil, err
		}
		for i := range policies {
			rt.clusterwide = append(rt.clusterwide, ciliumPolicies(&policies[i])...)
			rt.clusterwideSpecs[policies[i].GetName()] = []any{policies[i].Object["spec"], policies[i].Object["specs"]}
		}
	}
	for _, exposers := range rt.exposers {
		slices.SortFunc(exposers, func(a, b exposer) int { return compareRefs(a.ref, b.ref) })
	}
	for pod, services := range rt.backed {
		slices.SortFunc(services, func(a, b namespaced) int {
			return cmp.Or(cmp.Compare(a.Namespace, b.Namespace), cmp.Compare(a.Name, b.Name))
		})
		rt.backed[pod] = slices.Compact(services)
	}
	for service, namespaces := range rt.sliceNamespaces {
		slices.Sort(namespaces)
		rt.sliceNamespaces[service] = slices.Compact(namespaces)
	}
	return rt, nil
}

// readServices adds each Service that exposes the pods that it selects to its own exposers. Its node ports are reached
// on every node, on the addresses of the nodes, by name.
func (b *builder) readServices(ctx context.Context, nodes map[string][]string, add func(namespaced, exposer)) error {
	var services corev1.ServiceList
	if err := b.r.List(ctx, &services, client.UnsafeDisableDeepCopy); err != nil {
		return fmt.Errorf("list the Services: %w", err)
	}
	nodeAddresses := slices.Concat(slices.Collect(maps.Values(nodes))...)
	addressless := slices.ContainsFunc(slices.Collect(maps.Values(nodes)), func(a []string) bool { return len(a) == 0 })
	for i := range services.Items {
		svc := &services.Items[i]
		if ways, exposes := serviceWays(svc, b.settings, nodeAddresses, addressless); exposes {
			add(namespaced{Namespace: svc.Namespace, Name: svc.Name}, ways)
		}
	}
	return nil
}

// readIngresses adds each Ingress that counts to the exposers of the Services that it routes to.
func (b *builder) readIngresses(ctx context.Context, add func(namespaced, exposer)) error {
	var ingresses networkingv1.IngressList
	if err := b.r.List(ctx, &ingresses, client.UnsafeDisableDeepCopy); err != nil {
		return fmt.Errorf("list the Ingresses: %w", err)
	}
	for i := range ingresses.Items {
		ing := &ingresses.Items[i]
		if !ingressCounts(ing, b.settings) {
			continue
		}
		for backend, ways := range ingressWays(ing) {
			add(namespaced{Namespace: ing.Namespace, Name: backend}, *ways)
		}
	}
	return nil
}

// readRoutes adds each route of the Gateway API that attaches to a Gateway that counts to the exposers of the
// Services that it routes to, when the cluster serves the Gateway API, and records in rt those that count only
// through a parentRef that the collector can't read.
func (b *builder) readRoutes(ctx context.Context, available map[schema.GroupKind]schema.GroupVersionKind,
	rt *routing, add func(namespaced, exposer)) error {
	gateways := map[namespaced]map[string]any{}
	if gvk, ok := available[gatewayKind]; ok {
		list, err := listUnstructured(ctx, b.r, gvk, "")
		if err != nil {
			return err
		}
		for i := range list {
			gateways[namespaced{Namespace: list[i].GetNamespace(), Name: list[i].GetName()}] = list[i].Object
		}
	}
	for _, kind := range routeKinds {
		gvk, ok := available[kind]
		if !ok {
			continue
		}
		routes, err := listUnstructured(ctx, b.r, gvk, "")
		if err != nil {
			return err
		}
		for i := range routes {
			route := &routes[i]
			parents := sliceOf(route.Object, "spec", "parentRefs")
			attachments, unseen := attached(parents, route.GetNamespace(), kind.Kind, gateways, b.settings,
				rt.namespaces)
			if len(attachments) == 0 && !unseen {
				continue
			}
			ref := objectRef(gatewayGroup, kind.Kind, route.GetNamespace(), route.GetName())
			if len(attachments) == 0 {
				rt.unseenParents[ref] = true
			}
			ways := routeWays(ref, route, attachments, unseen, gateways)
			for _, backend := range routeBackends(route) {
				add(backend, ways)
			}
		}
	}
	return nil
}

// namespace computes step 2 of a build for the namespace ns: its workloads, each with its pods, what exposes it, what
// the policies let in to its pods and let them reach, what set its reach, and what the collector couldn't evaluate of
// it. The pod template of a CronJob counts as one more pod of it, beside those that exist, so that its reach is known
// while it has none. vexplain's own pods belong to no workload. The pods of a namespace that the cache doesn't hold yet
// wait for it: the namespace's event builds again.
func (b *builder) namespace(ctx context.Context, ns string, available map[schema.GroupKind]schema.GroupVersionKind) (
	map[workloadKey]*workload, error) {
	rt := b.routing
	nsLabels, known := rt.namespaces[ns]
	if !known {
		return nil, nil
	}
	var pods corev1.PodList
	if err := b.r.List(ctx, &pods, client.InNamespace(ns), client.UnsafeDisableDeepCopy); err != nil {
		return nil, fmt.Errorf("list the pods of %s: %w", ns, err)
	}
	var cronJobs batchv1.CronJobList
	if err := b.r.List(ctx, &cronJobs, client.InNamespace(ns), client.UnsafeDisableDeepCopy); err != nil {
		return nil, fmt.Errorf("list the CronJobs of %s: %w", ns, err)
	}
	for i := range cronJobs.Items {
		pods.Items = append(pods.Items, *templatePod(&cronJobs.Items[i]))
	}
	if len(pods.Items) == 0 {
		return nil, nil
	}
	var services corev1.ServiceList
	if err := b.r.List(ctx, &services, client.InNamespace(ns), client.UnsafeDisableDeepCopy); err != nil {
		return nil, fmt.Errorf("list the Services of %s: %w", ns, err)
	}
	policies, err := b.policiesOf(ctx, ns, available)
	if err != nil {
		return nil, err
	}
	slices.SortFunc(pods.Items, func(a, b corev1.Pod) int { return strings.Compare(a.Name, b.Name) })
	owners := map[types.UID]workloads.WorkloadRef{}
	found := map[workloadKey]*workload{}
	for i := range pods.Items {
		pod := &pods.Items[i]
		if workloads.IsOwnPod(pod, b.rules.ownPodLabel, b.rules.operatorNamespace) {
			continue
		}
		owner, err := b.ownerOf(ctx, pod, owners)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(evidence.WorkloadKinds, schema.GroupKind{Group: owner.APIGroup, Kind: owner.Kind}) {
			// A workload of a kind that the built-in collectors don't name has no record of its own: its pod is
			// the workload.
			owner = workloads.WorkloadRef{Kind: kindPod, Namespace: ns, Name: pod.Name, UID: pod.UID}
		}
		key := workloadKey{namespace: ns, group: owner.APIGroup, kind: owner.Kind, name: owner.Name}
		wl := found[key]
		if wl == nil {
			wl = &workload{key: key, podsSeen: map[string]bool{}, services: map[namespaced]bool{},
				hostPorts: map[hostPort][]string{}}
			found[key] = wl
		}
		view := podView{namespace: ns, labels: pod.Labels, serviceAccount: pod.Spec.ServiceAccountName}
		wl.inScope = wl.inScope || b.rules.scope.Matches(nsLabels, pod.Labels)
		// Nothing but the workload exposes it on its node's address, and the names of its pods change as they come
		// and go: the workload's own object stands for it.
		if b.settings.onNodeAddress(pod) {
			wl.via = append(wl.via, objectRef(owner.APIGroup, owner.Kind, ns, owner.Name))
			wl.onNode(pod, rt.nodes)
		}
		for j := range services.Items {
			if selects(&services.Items[j], pod) {
				wl.services[namespaced{Namespace: ns, Name: services.Items[j].Name}] = true
			}
		}
		for _, service := range rt.backed[namespaced{Namespace: ns, Name: pod.Name}] {
			wl.services[service] = true
		}
		in, out := accessOf(view, policies, rt.namespaces)
		if pod.Spec.HostNetwork {
			// No policy of a pod applies to a pod on its node's network: it is open both ways.
			in = openTo(widening{kind: owner.Kind, namespace: ns, name: owner.Name, rule: noRule,
				reason: reasonHostNetwork})
			out = in
		}
		wl.ingress, wl.egress = wl.ingress.union(in), wl.egress.union(out)
		wl.widen(in.widest(ns, rt.namespaces, b.settings.trusted))
		if slices.ContainsFunc(in.open, func(why widening) bool { return why.reason == reasonIPBlock }) {
			wl.unseen = append(wl.unseen, evidence.UnseenIPBlock)
		}
		wl.addPod(view)
	}
	unread := unreadServed(available)
	for _, wl := range found {
		wl.exposeThrough(rt.exposers)
		slices.SortFunc(wl.widenedBy, compareWidenings)
		wl.widenedBy = slices.Compact(wl.widenedBy)
		if slices.ContainsFunc(wl.via, func(ref evidence.ObjectRef) bool { return rt.unseenParents[ref] }) {
			wl.unseen = append(wl.unseen, evidence.UnseenUnknownParentRef)
		}
		wl.unseen = append(wl.unseen, unread...)
		slices.Sort(wl.unseen)
		wl.unseen = slices.Compact(wl.unseen)
	}
	return found, nil
}

// templatePod returns the pod template of a CronJob as a pod that the CronJob controls: what the collector reads of a
// pod, without a name or a node, which only a pod that exists has. A template that names no service account gives its
// pods the account default, which Kubernetes writes into each of them.
func templatePod(cj *batchv1.CronJob) *corev1.Pod {
	template := &cj.Spec.JobTemplate.Spec.Template
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: cj.Namespace, Labels: template.Labels,
			OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(cj, cronJobKind)},
		},
		Spec: corev1.PodSpec{
			ServiceAccountName: cmp.Or(template.Spec.ServiceAccountName, "default"),
			HostNetwork:        template.Spec.HostNetwork,
			InitContainers:     template.Spec.InitContainers, Containers: template.Spec.Containers,
		},
	}
}

// policiesOf returns the policies that can select pods of the namespace ns: its NetworkPolicies, its Cilium policies
// when the cluster serves Cilium's, and the policies of the whole cluster.
func (b *builder) policiesOf(ctx context.Context, ns string, available map[schema.GroupKind]schema.GroupVersionKind) (
	[]*policy, error) {
	var networkPolicies networkingv1.NetworkPolicyList
	if err := b.r.List(ctx, &networkPolicies, client.InNamespace(ns), client.UnsafeDisableDeepCopy); err != nil {
		return nil, fmt.Errorf("list the NetworkPolicies of %s: %w", ns, err)
	}
	policies := make([]*policy, 0, len(networkPolicies.Items)+len(b.routing.clusterwide))
	for i := range networkPolicies.Items {
		policies = append(policies, networkPolicy(&networkPolicies.Items[i]))
	}
	if gvk, ok := available[ciliumKind]; ok {
		list, err := listUnstructured(ctx, b.r, gvk, ns)
		if err != nil {
			return nil, err
		}
		for i := range list {
			policies = append(policies, ciliumPolicies(&list[i])...)
		}
	}
	return append(policies, b.routing.clusterwide...), nil
}

// ownerOf returns the workload of a pod, through workloads.ResolveOwner, once for the pods of one controller.
func (b *builder) ownerOf(ctx context.Context, pod *corev1.Pod, owners map[types.UID]workloads.WorkloadRef) (
	workloads.WorkloadRef, error) {
	controller := metav1.GetControllerOfNoCopy(pod)
	if controller == nil {
		return workloads.ResolveOwner(ctx, b.r, pod)
	}
	if owner, ok := owners[controller.UID]; ok {
		if _, mirror := pod.Annotations[corev1.MirrorPodAnnotationKey]; !mirror {
			return owner, nil
		}
	}
	owner, err := workloads.ResolveOwner(ctx, b.r, pod)
	if err != nil {
		return workloads.WorkloadRef{}, err
	}
	if _, mirror := pod.Annotations[corev1.MirrorPodAnnotationKey]; !mirror {
		owners[controller.UID] = owner
	}
	return owner, nil
}

// frontierOf returns a signature of each exposed workload: its pods, and what its egress lets it reach. When neither
// these nor which workloads are exposed changed, no workload outside the namespaces of a build's step 2 can have
// changed its indirect exposure.
func (b *builder) frontierOf() map[workloadKey]string {
	frontier := map[workloadKey]string{}
	for _, found := range b.byNamespace {
		for key, wl := range found {
			if wl.exposed() {
				frontier[key] = strings.Join(slices.Sorted(maps.Keys(wl.podsSeen)), ",") + "|" + wl.egress.signature()
			}
		}
	}
	return frontier
}

// decideIndirect decides the indirect exposure of the workloads of the namespaces of only, or of every workload when
// only is nil. A workload is indirectly exposed when another workload that is exposed may reach it: its ingress lets
// one of the other's pods in, and the other's egress lets it reach one of the workload's pods.
func (b *builder) decideIndirect(only map[string]bool) {
	byNamespace := map[string][]*workload{}
	var exposed []*workload
	for _, found := range b.byNamespace {
		for _, wl := range found {
			if wl.exposed() {
				exposed = append(exposed, wl)
				byNamespace[wl.key.namespace] = append(byNamespace[wl.key.namespace], wl)
			}
		}
	}
	for ns, found := range b.byNamespace {
		if only != nil && !only[ns] {
			continue
		}
		for _, wl := range found {
			indirect := b.reachedByExposed(wl, exposed, byNamespace)
			if indirect != wl.indirect {
				wl.indirect, wl.data = indirect, nil
			}
		}
	}
}

// reachedByExposed reports whether an exposed workload other than wl may reach it. It looks for one among all the
// exposed workloads when wl's ingress lets anything in, and else only in the namespaces that its peers select.
func (b *builder) reachedByExposed(wl *workload, exposed []*workload, byNamespace map[string][]*workload) bool {
	namespaces := b.routing.namespaces
	reaches := func(other *workload) bool { return other != wl && other.egress.admitsAny(wl.pods, namespaces) }
	if wl.ingress.anything() {
		return slices.ContainsFunc(exposed, reaches)
	}
	for _, pe := range wl.ingress.peers {
		for ns, candidates := range byNamespace {
			if pe.outside || (pe.namespaces == nil && ns != pe.namespace) ||
				(pe.namespaces != nil && !pe.namespaces.Matches(labels.Set(namespaces[ns]))) {
				continue
			}
			admitted := func(p podView) bool { return pe.admits(p, namespaces) }
			for _, other := range candidates {
				if reaches(other) && slices.ContainsFunc(other.pods, admitted) {
					return true
				}
			}
		}
	}
	return false
}

// signature is a text that tells apart what two accesses let through, for frontierOf.
func (a access) signature() string {
	if a.anything() {
		return "*"
	}
	parts := make([]string, 0, len(a.peers))
	for _, pe := range a.peers {
		namespaces := "=" + pe.namespace
		if pe.namespaces != nil {
			namespaces = pe.namespaces.String()
		}
		pods := ""
		if pe.pods != nil {
			pods = pe.pods.String()
		}
		parts = append(parts, fmt.Sprintf("%t;%s;%s;%t", pe.outside, namespaces, pods, pe.cilium))
	}
	slices.Sort(parts)
	return strings.Join(parts, ",")
}

// listMetadata lists the objects of a kind through r, as metadata only.
func listMetadata(ctx context.Context, r client.Reader, kind schema.GroupVersionKind) (
	[]metav1.PartialObjectMetadata, error) {
	list := &metav1.PartialObjectMetadataList{}
	list.SetGroupVersionKind(kind.GroupVersion().WithKind(kind.Kind + "List"))
	if err := r.List(ctx, list, client.UnsafeDisableDeepCopy); err != nil {
		return nil, fmt.Errorf("list the %s objects: %w", kind.Kind, err)
	}
	return list.Items, nil
}

// listUnstructured lists the objects of a kind through r, in the namespace, or in every namespace when it is empty.
func listUnstructured(ctx context.Context, r client.Reader, kind schema.GroupVersionKind, namespace string) (
	[]unstructured.Unstructured, error) {
	list := &unstructured.UnstructuredList{}
	list.SetGroupVersionKind(kind.GroupVersion().WithKind(kind.Kind + "List"))
	opts := []client.ListOption{client.UnsafeDisableDeepCopy}
	if namespace != "" {
		opts = append(opts, client.InNamespace(namespace))
	}
	if err := r.List(ctx, list, opts...); err != nil {
		return nil, fmt.Errorf("list the %s objects: %w", kind.Kind, err)
	}
	return list.Items, nil
}
