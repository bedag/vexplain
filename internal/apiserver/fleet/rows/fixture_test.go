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

package rows

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	sdkevidence "github.com/bedag/vexplain/sdk/evidence"
)

// The invented fleet's names.
const (
	clusterC      = "cluster-c"
	hubCluster    = "hub"
	workloads     = "workloads"
	networkReach  = "network-reach"
	pulls         = "pulls"
	advisories    = "advisories"
	pullsType     = "com.example.pulls.v1alpha1"
	advisoryType  = "com.example.advisory.v1alpha1"
	aa11          = "sha256:aa11"
	bb22          = "sha256:bb22"
	cc33          = "sha256:cc33"
	dd44          = "sha256:dd44"
	ee55          = "sha256:ee55"
	teamA         = "team-a"
	teamB         = "team-b"
	silentForHour = time.Hour
)

// fixture returns the records and heartbeats of an invented fleet at now. The collectors of cluster-a and cluster-b
// and the hub's are fresh, and those of cluster-c silent:
//   - image aa11 runs in cluster-a as the Deployments team-a/shop and team-b/shop and in cluster-b as team-a/shop, and
//     has a whole SBOM;
//   - bb22 runs in cluster-a as team-b/cart, and has no SBOM;
//   - cc33 runs in cluster-c as team-a/legacy, with an SBOM of 50%;
//   - dd44 has a whole SBOM and runs nowhere;
//   - ee55 runs in cluster-a for a Rollout of argoproj.io in team-a, with its Pod as the resource, and as the
//     Deployment team-b/web, and has no SBOM;
//   - an exposure of cluster-a's Deployment team-a/shop alone, which a NetworkPolicy of team-a widens;
//   - a stream of cluster-a alone, com.example.pulls.v1alpha1, without a schema, has a record about aa11, whose one
//     resource is cluster-a's team-a/shop;
//   - the hub's advisories collector answers com.example.advisory.v1alpha1 on request, and holds one about aa11.
func fixture(t *testing.T, now time.Time) ([]fleetv1alpha1.HubEvidence, []fleetv1alpha1.CollectorHeartbeat) {
	t.Helper()
	presence := produced(sdkevidence.TypePresence, 0, imageKind)
	exposure := produced(sdkevidence.TypeExposure, 0, workloadKinds()...)
	heartbeats := []fleetv1alpha1.CollectorHeartbeat{
		heartbeat(clusterA, workloads, now, presence), heartbeat(clusterB, workloads, now, presence),
		heartbeat(clusterC, workloads, now.Add(-silentForHour), presence),
		heartbeat(clusterA, networkReach, now, exposure), heartbeat(clusterB, networkReach, now, exposure),
		heartbeat(clusterC, networkReach, now.Add(-silentForHour), exposure),
		heartbeat(clusterA, pulls, now, produced(pullsType, 0, imageKind)),
		hubHeartbeat(scanner, now, produced(sdkevidence.TypeSBOM, 0, imageKind),
			operation("scan", configv1alpha1.OperationWhenEverySubject, sdkevidence.TypeSBOM)),
		hubHeartbeat(advisories, now, produced(advisoryType, 0, imageKind),
			operation("advise", configv1alpha1.OperationWhenOnRequest, advisoryType)),
	}

	pod := fleetv1alpha1.ObjectRef{Cluster: ptr.To(clusterA), Kind: "Pod", Namespace: ptr.To(teamA), Name: "canary-7f9c-x2"}
	records := []fleetv1alpha1.HubEvidence{
		presenceOf(t, clusterA, aa11, deploymentRef(clusterA, teamA, "shop"), deploymentRef(clusterA, teamB, "shop")),
		presenceOf(t, clusterB, aa11, deploymentRef(clusterB, teamA, "shop")),
		sbomOf(t, aa11, 100),
		presenceOf(t, clusterA, bb22, deploymentRef(clusterA, teamB, "cart")),
		presenceOf(t, clusterC, cc33, deploymentRef(clusterC, teamA, "legacy")),
		sbomOf(t, cc33, 50),
		sbomOf(t, dd44, 100),
		hubRecord(t, clusterA, sdkevidence.TypePresence, workloads, imageRef(ee55), sdkevidence.Presence{
			DigestKind: sdkevidence.DigestKindRepoDigest, Workloads: []sdkevidence.PresenceWorkload{
				{APIGroup: "argoproj.io", Kind: "Rollout", Namespace: teamA, Name: "canary", UID: "u-canary",
					Pods: []sdkevidence.PresencePod{{Name: pod.Name}}},
				{APIGroup: deploymentGK.Group, Kind: deploymentGK.Kind, Namespace: teamB, Name: "web", UID: "u-web"},
			}}, pod, deploymentRef(clusterA, teamB, "web")),
		hubRecord(t, clusterA, sdkevidence.TypeExposure, networkReach, deploymentRef(clusterA, teamA, "shop"),
			sdkevidence.Exposure{External: sdkevidence.ExternalExposure{EntryPoints: []sdkevidence.EntryPoint{}},
				InternalReach: "Namespaces", WidenedBy: []sdkevidence.Widening{{Kind: "NetworkPolicy", Namespace: teamA,
					Name: "allow-monitoring", Rule: ptr.To[int32](0), Reason: "lets in other namespaces"}}},
			deploymentRef(clusterA, teamA, "shop")),
		hubRecord(t, clusterA, pullsType, pulls, imageRef(aa11), map[string]any{"pulls": 3},
			deploymentRef(clusterA, teamA, "shop")),
		hubRecord(t, "", advisoryType, advisories, imageRef(aa11), map[string]any{"advisories": []string{"EX-1"}}),
	}
	return records, heartbeats
}

// workloadKinds are the kinds of workload that the built-in collectors name, as a declaration names them.
func workloadKinds() []configv1alpha1.GroupKind {
	kinds := make([]configv1alpha1.GroupKind, 0, len(sdkevidence.WorkloadKinds))
	for _, k := range sdkevidence.WorkloadKinds {
		gk := configv1alpha1.GroupKind{Kind: k.Kind}
		if k.Group != "" {
			gk.Group = ptr.To(k.Group)
		}
		kinds = append(kinds, gk)
	}
	return kinds
}

// heartbeat returns the heartbeat of the collector source in cluster, renewed at renewed, that streams what it
// declares, or answers it by operations.
func heartbeat(cluster, source string, renewed time.Time, produces configv1alpha1.ProducedType,
	operations ...configv1alpha1.CollectorOperation) fleetv1alpha1.CollectorHeartbeat {
	h := beat(cluster, source, renewed, []configv1alpha1.ProducedType{produces}, operations...)
	h.Name = fleetv1alpha1.HeartbeatName(cluster, source)
	return *h
}

// hubHeartbeat returns the heartbeat of the hub's own collector source, renewed at renewed.
func hubHeartbeat(source string, renewed time.Time, produces configv1alpha1.ProducedType,
	operations ...configv1alpha1.CollectorOperation) fleetv1alpha1.CollectorHeartbeat {
	h := heartbeat(hubCluster, source, renewed, produces, operations...)
	h.Streams[0].Role = configv1alpha1.CollectorRoleHub
	return h
}

func imageRef(digest string) fleetv1alpha1.ObjectRef {
	return fleetv1alpha1.ObjectRef{Group: ptr.To(imageGK.Group), Kind: imageGK.Kind, Name: digest}
}

func deploymentRef(cluster, namespace, name string) fleetv1alpha1.ObjectRef {
	return fleetv1alpha1.ObjectRef{Cluster: ptr.To(cluster), Group: ptr.To(deploymentGK.Group), Kind: deploymentGK.Kind,
		Namespace: ptr.To(namespace), Name: name}
}

// presenceOf returns the presence of digest in cluster, run by deployments.
func presenceOf(t *testing.T, cluster, digest string, deployments ...fleetv1alpha1.ObjectRef) fleetv1alpha1.HubEvidence {
	t.Helper()
	data := sdkevidence.Presence{DigestKind: sdkevidence.DigestKindRepoDigest,
		Repositories: []string{"artifacts.example/team-a/app"}}
	for _, d := range deployments {
		data.Workloads = append(data.Workloads, sdkevidence.PresenceWorkload{APIGroup: deploymentGK.Group,
			Kind: deploymentGK.Kind, Namespace: *d.Namespace, Name: d.Name, UID: "u-" + d.Name})
	}
	return hubRecord(t, cluster, sdkevidence.TypePresence, workloads, imageRef(digest), data, deployments...)
}

// sbomOf returns the hub's SBOM of digest, which covers percent of it.
func sbomOf(t *testing.T, digest string, percent int32) fleetv1alpha1.HubEvidence {
	t.Helper()
	e := hubRecord(t, "", sdkevidence.TypeSBOM, scanner, imageRef(digest), sdkevidence.SBOM{Packages: []sdkevidence.SBOMPackage{
		{ID: "pkg-1", Name: "log4j-core", Version: "2.14.1", Type: "java-archive",
			Platforms: []string{"linux/amd64"}}}})
	e.CoveragePercent = ptr.To(percent)
	return e
}

// hubRecord returns a record of evidenceType by source about subject, from cluster, "" for the hub's own.
func hubRecord(t *testing.T, cluster, evidenceType, source string, subject fleetv1alpha1.ObjectRef, data any,
	resources ...fleetv1alpha1.ObjectRef) fleetv1alpha1.HubEvidence {
	t.Helper()
	raw, err := json.Marshal(data)
	require.NoError(t, err)
	e := fleetv1alpha1.HubEvidence{Type: evidenceType, Source: source, Subject: subject, Resources: resources,
		Time: metav1.NewTime(time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC))}
	if cluster != "" {
		e.Cluster = ptr.To(cluster)
	}
	e.Data.Raw = raw
	e.Identify()
	return e
}
