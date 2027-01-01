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
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"

	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	fleetv1beta1 "github.com/bedag/vexplain/api/fleet/v1beta1"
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

	vulnerabilities   = "vulnerabilities"
	triage            = "triage"
	configSecrets     = "config-secrets"
	imageContentsType = "ch.bedag.vexplain.scanner.image-contents.v1"
	triageType        = "ch.bedag.vexplain.triage.v1alpha1"
	configSecretsType = "ch.bedag.vexplain.config-secrets.v1"
	shop              = "shop"
	pkg1              = "pkg-1"
	log4jVersion      = "2.14.1"
	amd64             = "linux/amd64"
	javaArchive       = "java-archive"
	log4jCore         = "log4j-core"
	kindDeployment    = "Deployment"
	webName           = "web"
	platformsList     = "platforms"
	packagesList      = "packages"
	itemsList         = "items"
	keyField          = "key"
	nameColumn        = "Name"
	subjectsColumn    = "Subjects"
	valuesColumn      = "Values"
	ageColumn         = "Age"
	stateColumn       = "State"
	subjectColumn     = "Subject"
	coverageColumn    = "Coverage"
	resourcesColumn   = "Resources"
)

// The files of the schemas that collectors outside the SDK declare, which their collectors embed.
const (
	collectors          = "../../../../collectors/"
	imageContentsSchema = collectors + "scanner/internal/result/schema/" + imageContentsType + ".json"
	triageSchema        = collectors + "triage/internal/server/schema/" + triageType + ".json"
	configSecretsSchema = collectors + "config-secrets/internal/secrets/schema/" + configSecretsType + ".json"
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
//   - the hub's advisories collector answers com.example.advisory.v1alpha1 on request, and holds one about aa11;
//   - each of aa11's presences runs a pod for each Deployment, with two containers; cluster-a's team-a/shop has labels;
//   - aa11 has two vulnerabilities, of which CVE-2021-44228 is known to be exploited, has an epssPermille of 944 and
//     two CVSS scores, the scanner's image contents, and a triage case;
//   - cluster-a's ConfigMap team-a/settings has a key that the Deployments team-a/shop and team-a/worker read.
//
// Each type that ships is declared with its schema.
func fixture(t *testing.T, now time.Time) ([]fleetv1beta1.HubEvidence, []fleetv1alpha1.CollectorHeartbeat) {
	t.Helper()
	presence := withSchema(produced(sdkevidence.TypePresence, 0, imageKind), builtIn(t, sdkevidence.TypePresence))
	exposure := withSchema(produced(sdkevidence.TypeExposure, 0, workloadKinds()...),
		builtIn(t, sdkevidence.TypeExposure))
	scan := hubHeartbeat(scanner, now,
		withSchema(produced(sdkevidence.TypeSBOM, 0, imageKind), builtIn(t, sdkevidence.TypeSBOM)),
		operation("scan", configv1beta1.OperationWhenEverySubject, sdkevidence.TypeSBOM, imageContentsType))
	scan.Declaration.Produces = append(scan.Declaration.Produces,
		withSchema(produced(imageContentsType, 0, imageKind), schemaFile(t, imageContentsSchema)))
	heartbeats := []fleetv1alpha1.CollectorHeartbeat{
		heartbeat(clusterA, workloads, now, presence), heartbeat(clusterB, workloads, now, presence),
		heartbeat(clusterC, workloads, now.Add(-silentForHour), presence),
		heartbeat(clusterA, networkReach, now, exposure), heartbeat(clusterB, networkReach, now, exposure),
		heartbeat(clusterC, networkReach, now.Add(-silentForHour), exposure),
		heartbeat(clusterA, pulls, now, produced(pullsType, 0, imageKind)),
		scan,
		hubHeartbeat(advisories, now, produced(advisoryType, 0, imageKind),
			operation("advise", configv1beta1.OperationWhenOnRequest, advisoryType)),
		hubHeartbeat(vulnerabilities, now, withSchema(produced(sdkevidence.TypeVulnerablePackages, 0, imageKind),
			builtIn(t, sdkevidence.TypeVulnerablePackages)),
			operation("match", configv1beta1.OperationWhenEverySubject, sdkevidence.TypeVulnerablePackages)),
		hubHeartbeat(triage, now, withSchema(produced(triageType, 0, imageKind), schemaFile(t, triageSchema)),
			operation("image", configv1beta1.OperationWhenEverySubject, triageType)),
		heartbeat(clusterA, configSecrets, now, withSchema(produced(configSecretsType, 0,
			configv1beta1.GroupKind{Kind: "ConfigMap"}), schemaFile(t, configSecretsSchema))),
	}

	pod := fleetv1beta1.ObjectRef{Cluster: ptr.To(clusterA), Kind: "Pod", Namespace: ptr.To(teamA),
		Name: "canary-7f9c-x2"}
	records := []fleetv1beta1.HubEvidence{
		labelled(t, presenceOf(t, clusterA, aa11, deploymentRef(clusterA, teamA, shop),
			deploymentRef(clusterA, teamB, shop))),
		presenceOf(t, clusterB, aa11, deploymentRef(clusterB, teamA, shop)),
		sbomOf(t, aa11, 100),
		presenceOf(t, clusterA, bb22, deploymentRef(clusterA, teamB, "cart")),
		presenceOf(t, clusterC, cc33, deploymentRef(clusterC, teamA, "legacy")),
		sbomOf(t, cc33, 50),
		sbomOf(t, dd44, 100),
		hubRecord(t, clusterA, sdkevidence.TypePresence, workloads, imageRef(ee55), sdkevidence.Presence{
			DigestKind: sdkevidence.DigestKindRepoDigest, Workloads: []sdkevidence.PresenceWorkload{
				{APIGroup: "argoproj.io", Kind: "Rollout", Namespace: teamA, Name: "canary", UID: "u-canary",
					Pods: []sdkevidence.PresencePod{{Name: pod.Name}}},
				{APIGroup: deploymentGK.Group, Kind: deploymentGK.Kind, Namespace: teamB, Name: webName, UID: "u-web"},
			}}, pod, deploymentRef(clusterA, teamB, webName)),
		hubRecord(t, clusterA, sdkevidence.TypeExposure, networkReach, deploymentRef(clusterA, teamA, shop),
			sdkevidence.Exposure{External: sdkevidence.ExternalExposure{EntryPoints: []sdkevidence.EntryPoint{}},
				InternalReach: "Namespaces", WidenedBy: []sdkevidence.Widening{{Kind: "NetworkPolicy", Namespace: teamA,
					Name: "allow-monitoring", Rule: ptr.To[int32](0), Reason: "lets in other namespaces"}}},
			deploymentRef(clusterA, teamA, shop)),
		hubRecord(t, clusterA, pullsType, pulls, imageRef(aa11), map[string]any{"pulls": 3},
			deploymentRef(clusterA, teamA, shop)),
		hubRecord(t, "", advisoryType, advisories, imageRef(aa11), map[string]any{"advisories": []string{"EX-1"}}),
		hubRecord(t, "", sdkevidence.TypeVulnerablePackages, vulnerabilities, imageRef(aa11),
			sdkevidence.VulnerablePackages{Vulnerabilities: []sdkevidence.Match{{
				ID: "CVE-2021-44228/pkg-1", VulnerabilityID: "CVE-2021-44228", PackageID: pkg1,
				PackageName: log4jCore, PackageVersion: log4jVersion, PackageType: javaArchive, Severity: "Critical",
				FixState: "fixed", FixedVersions: []string{"2.15.0"}, FixTarget: "2.15.0", KnownExploited: true,
				KnownExploitedSince: "2021-12-10", EPSSPermille: ptr.To[int32](944), CVSS: []sdkevidence.CVSS{
					{Version: "3.1", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"},
					{Version: "2.0", Vector: "AV:N/AC:M/Au:N/C:C/I:C/A:C"}},
			}, {
				ID: "CVE-2021-45046/pkg-1", VulnerabilityID: "CVE-2021-45046", PackageID: pkg1,
				PackageName: log4jCore, PackageVersion: log4jVersion, PackageType: javaArchive, Severity: "Critical",
				FixState: "fixed", FixedVersions: []string{"2.16.0"}, FixTarget: "2.16.0",
			}}}),
		hubRecord(t, "", imageContentsType, scanner, imageRef(aa11), map[string]any{platformsList: []any{map[string]any{
			"platform": amd64, "digest": "sha256:a1a1",
			packagesList: []any{map[string]any{"id": pkg1, "filesListed": 1, "filesPresent": 1, "sharedLibraries": 0,
				"otherElfFiles": 0}},
			"elf": map[string]any{"total": 1, "owned": 1},
			"libraries": []any{map[string]any{"path": "/usr/lib/libz.so.1", "soname": "libz.so.1", "reachedCount": 0,
				"nameHitCount": 0}},
			"preload": map[string]any{"ldPreload": false, "ldAudit": false, "etcLdSoPreload": false},
		}}}),
		hubRecord(t, "", triageType, triage, imageRef(aa11), map[string]any{"cases": []any{map[string]any{
			"playbook": "vulnerabilities", "findingKey": map[string]string{"cve": "CVE-2021-44228"},
			"state": "AwaitingVerdict", "outcome": "", "message": "the agent proposes not_affected",
			"properties": map[string]string{"triage.state": "AwaitingVerdict"},
		}}}),
		hubRecord(t, clusterA, configSecretsType, configSecrets, fleetv1beta1.ObjectRef{Cluster: ptr.To(clusterA),
			Kind: "ConfigMap", Namespace: ptr.To(teamA), Name: "settings"}, map[string]any{"keys": []any{map[string]any{
			keyField: "API_TOKEN", "detectors": []string{"generic-api-key"}, "suspiciousName": true, "readBy": []any{
				map[string]any{"group": deploymentGK.Group, kindField: deploymentGK.Kind, "namespace": teamA,
					"name": shop, "via": []string{"env"}},
				map[string]any{"group": deploymentGK.Group, kindField: deploymentGK.Kind, "namespace": teamA,
					"name": "worker", "via": []string{"volume"}},
			}}}}, deploymentRef(clusterA, teamA, shop), deploymentRef(clusterA, teamA, "worker")),
	}
	return records, heartbeats
}

// withSchema returns p, declared with schema.
func withSchema(p configv1beta1.ProducedType, schema string) configv1beta1.ProducedType {
	p.Schema = &schema
	return p
}

// builtIn returns the schema of one of the SDK's types.
func builtIn(t *testing.T, evidenceType string) string {
	t.Helper()
	raw, ok := sdkevidence.Schema(evidenceType)
	require.True(t, ok, evidenceType)
	return string(raw)
}

// schemaFile returns the schema in a collector's file, the one that the collector declares.
func schemaFile(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	return string(raw)
}

// labelled gives cluster-a's team-a/shop in aa11's presence its labels and its namespace's.
func labelled(t *testing.T, e fleetv1beta1.HubEvidence) fleetv1beta1.HubEvidence {
	t.Helper()
	var data sdkevidence.Presence
	require.NoError(t, json.Unmarshal(e.Data.Raw, &data))
	for i, w := range data.Workloads {
		if w.Namespace == teamA && w.Name == shop {
			data.Workloads[i].Labels = []sdkevidence.KeyValue{{Key: "team", Value: owner}, {Key: "tier", Value: webName}}
			data.Workloads[i].NamespaceLabels = []sdkevidence.KeyValue{{Key: "app.kubernetes.io/name", Value: shop}}
		}
	}
	raw, err := json.Marshal(data)
	require.NoError(t, err)
	e.Data.Raw = raw
	e.Identify()
	return e
}

// workloadKinds are the kinds of workload that the built-in collectors name, as a declaration names them.
func workloadKinds() []configv1beta1.GroupKind {
	kinds := make([]configv1beta1.GroupKind, 0, len(sdkevidence.WorkloadKinds))
	for _, k := range sdkevidence.WorkloadKinds {
		gk := configv1beta1.GroupKind{Kind: k.Kind}
		if k.Group != "" {
			gk.Group = ptr.To(k.Group)
		}
		kinds = append(kinds, gk)
	}
	return kinds
}

// heartbeat returns the heartbeat of the collector source in cluster, renewed at renewed, that streams what it
// declares, or answers it by operations.
func heartbeat(cluster, source string, renewed time.Time, produces configv1beta1.ProducedType,
	operations ...configv1beta1.CollectorOperation) fleetv1alpha1.CollectorHeartbeat {
	h := beat(cluster, source, renewed, []configv1beta1.ProducedType{produces}, operations...)
	h.Name = fleetv1alpha1.HeartbeatName(cluster, source)
	return *h
}

// hubHeartbeat returns the heartbeat of the hub's own collector source, renewed at renewed.
func hubHeartbeat(source string, renewed time.Time, produces configv1beta1.ProducedType,
	operations ...configv1beta1.CollectorOperation) fleetv1alpha1.CollectorHeartbeat {
	h := heartbeat(hubCluster, source, renewed, produces, operations...)
	h.Streams[0].Role = configv1beta1.CollectorRoleHub
	return h
}

func imageRef(digest string) fleetv1beta1.ObjectRef {
	return fleetv1beta1.ObjectRef{Group: ptr.To(imageGK.Group), Kind: imageGK.Kind, Name: digest}
}

func deploymentRef(cluster, namespace, name string) fleetv1beta1.ObjectRef {
	return fleetv1beta1.ObjectRef{Cluster: ptr.To(cluster), Group: ptr.To(deploymentGK.Group), Kind: deploymentGK.Kind,
		Namespace: ptr.To(namespace), Name: name}
}

// presenceOf returns the presence of digest in cluster, run by deployments.
func presenceOf(t *testing.T, cluster, digest string,
	deployments ...fleetv1beta1.ObjectRef) fleetv1beta1.HubEvidence {
	t.Helper()
	data := sdkevidence.Presence{DigestKind: sdkevidence.DigestKindRepoDigest,
		Repositories: []string{"artifacts.example/team-a/app"}}
	if digest == aa11 { // the clusters tag it as they like: the first of all, in alphabetical order, is shop:1.0
		data.References = []string{map[string]string{clusterA: "artifacts.example/shop:2.0", clusterB: shop1}[cluster]}
	}
	for _, d := range deployments {
		data.Workloads = append(data.Workloads, sdkevidence.PresenceWorkload{APIGroup: deploymentGK.Group,
			Kind: deploymentGK.Kind, Namespace: *d.Namespace, Name: d.Name, UID: "u-" + d.Name,
			Pods: []sdkevidence.PresencePod{{Name: podOf(d), Node: "node-1", Platform: amd64,
				Containers: []sdkevidence.PresenceContainer{{Name: "app", Kind: "Container"},
					{Name: "proxy", Kind: "Sidecar"}}}}})
	}
	return hubRecord(t, cluster, sdkevidence.TypePresence, workloads, imageRef(digest), data, deployments...)
}

// podOf names the pod of a Deployment, which tells the pods of one name in two namespaces apart.
func podOf(d fleetv1beta1.ObjectRef) string { return fmt.Sprintf("%s-%s", d.Name, *d.Namespace) }

// sbomOf returns the hub's SBOM of digest, which covers percent of it, with a document that no row shows.
func sbomOf(t *testing.T, digest string, percent int32) fleetv1beta1.HubEvidence {
	t.Helper()
	e := hubRecord(t, "", sdkevidence.TypeSBOM, scanner, imageRef(digest), sdkevidence.SBOM{
		Packages: []sdkevidence.SBOMPackage{{ID: pkg1, Name: log4jCore, Version: log4jVersion, Type: javaArchive,
			Platforms: []string{amd64}}},
		Platforms: []sdkevidence.SBOMPlatform{{Platform: amd64, CoveragePercent: percent,
			Producer:          &sdkevidence.Producer{Name: "syft", Version: "1.18.1"},
			CatalogerFailures: []sdkevidence.CatalogerFailure{{Cataloger: "rpm-db-cataloger", PackageTypes: []string{"rpm"}}},
			Document: &sdkevidence.SBOMDocument{Format: sdkevidence.SBOMFormatSyftJSON,
				Content: json.RawMessage(`{"artifacts":[{"name":"log4j-core"}]}`)}}},
	})
	e.CoveragePercent = ptr.To(percent)
	return e
}

// hubRecord returns a record of evidenceType by source about subject, from cluster, "" for the hub's own.
func hubRecord(t *testing.T, cluster, evidenceType, source string, subject fleetv1beta1.ObjectRef, data any,
	resources ...fleetv1beta1.ObjectRef) fleetv1beta1.HubEvidence {
	t.Helper()
	raw, err := json.Marshal(data)
	require.NoError(t, err)
	e := fleetv1beta1.HubEvidence{Type: evidenceType, Source: source, Subject: subject, Resources: resources,
		Time: metav1.NewTime(time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC))}
	if cluster != "" {
		e.Cluster = ptr.To(cluster)
	}
	e.Data.Raw = raw
	e.Identify()
	return e
}
