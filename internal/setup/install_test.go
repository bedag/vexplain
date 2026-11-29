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

package setup_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"sigs.k8s.io/yaml"

	"github.com/bedag/vexplain/internal/setup"
)

// rolesIn returns the ClusterRoles and Roles of a file of config/rbac, by kind and name.
func rolesIn(t *testing.T, file string) map[string]rbacv1.ClusterRole {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "config", "rbac", file))
	require.NoError(t, err)
	roles := map[string]rbacv1.ClusterRole{}
	for doc := range strings.SplitSeq(string(raw), "\n---") {
		var role rbacv1.ClusterRole
		require.NoError(t, yaml.Unmarshal([]byte(doc), &role), file)
		roles[role.Kind+"/"+role.Name] = role
	}
	return roles
}

// verbsOn returns the verbs that the rules grant on the resource of the API group.
func verbsOn(rules []rbacv1.PolicyRule, group, resource string) []string {
	var verbs []string
	for _, rule := range rules {
		if slices.Contains(rule.APIGroups, group) && slices.Contains(rule.Resources, resource) {
			verbs = append(verbs, rule.Verbs...)
		}
	}
	slices.Sort(verbs)
	return slices.Compact(verbs)
}

// The manager never reads the LLM key: no cache of the manager holds a Secret,
// so its roles watch none. What it keeps on Secrets serves its own code: the certificates that it issues, and the
// check of the MCP collectors' headers.
func TestTheManagersRoleWatchesNoSecret(t *testing.T) {
	roles := rolesIn(t, "role.yaml")
	require.Contains(t, roles, "Role/manager-role")
	for name, role := range roles {
		require.NotContains(t, verbsOn(role.Rules, "", "secrets"), "watch", name)
	}
}

const (
	verbCreate = "create"
	verbGet    = "get"
	verbList   = "list"
	verbPatch  = "patch"
	verbUpdate = "update"
	// installDefault is the directory of the single-cluster install.
	installDefault = "default"
	installHub     = "hub"
	installSpoke   = "spoke"
	// hubName is the hub's ServiceAccount on a spoke, with the install's prefix.
	hubName = "vexplain-hub"
	// The kinds and the Collector name below are what the tests look for in a render.
	kindClusterRole        = "ClusterRole"
	kindRole               = "Role"
	kindRoleBinding        = "RoleBinding"
	kindDeployment         = "Deployment"
	kindServiceAccount     = "ServiceAccount"
	kindClusterRoleBinding = "ClusterRoleBinding"
	collectorScanner       = "scanner"
	kindAPIService         = "APIService"
	argSpoke               = "--mode=spoke"
	argHub                 = "--mode=hub"
)

var readVerbs = []string{"get", "list", "watch"}

// On a spoke the hub reads what its check of the spoke reads and nothing more, and renews its own token: a read of two
// kinds, and the creation of the token of its own ServiceAccount alone. The manager's role has no part in it.
func TestTheHubsAccessOnASpokeOnlyReads(t *testing.T) {
	roles := rolesIn(t, filepath.Join("hub-access", "role.yaml"))
	require.Len(t, roles, 2)
	cluster, namespaced := roles["ClusterRole/hub-reader"], roles["Role/hub-reader"]

	var got []string
	for _, rule := range cluster.Rules {
		require.Equal(t, readVerbs, rule.Verbs)
		for _, group := range rule.APIGroups {
			for _, resource := range rule.Resources {
				got = append(got, group+"/"+resource)
			}
		}
	}
	slices.Sort(got)
	require.Equal(t, []string{
		"/namespaces",
		"config.vexplain.bedag.ch/operatorconfigs",
	}, got)

	require.Equal(t, "vexplain-system", namespaced.Namespace)
	require.Equal(t, []rbacv1.PolicyRule{{
		APIGroups: []string{""}, Resources: []string{"serviceaccounts/token"},
		ResourceNames: []string{hubName}, Verbs: []string{verbCreate},
	}}, namespaced.Rules)

	// The hub's package is left out of the manager's role, which stays as it was.
	for name, role := range rolesIn(t, "role.yaml") {
		require.Empty(t, verbsOn(role.Rules, "", "serviceaccounts/token"), name)
	}
}

// An admin accepts another cluster behind a Spoke by clearing its status.clusterID, which the role of the Spokes'
// admins allows: a patch of their status.
func TestTheSpokesAdminMayClearTheRecordedIdentity(t *testing.T) {
	admin := rolesIn(t, "config_spoke_admin_role.yaml")["ClusterRole/config-spoke-admin-role"]
	require.Equal(t, []string{verbGet, verbPatch}, verbsOn(admin.Rules, "config.vexplain.bedag.ch", "spokes/status"))
}

// render builds the install in config/<dir> with the kustomize that the Makefile pins, and returns its objects by
// kind and name.
func render(t *testing.T, dir string) map[string]map[string]any {
	t.Helper()
	kustomize := os.Getenv("KUSTOMIZE")
	if kustomize == "" {
		kustomize = filepath.Join("..", "..", "bin", "kustomize")
	}
	out, err := exec.Command(kustomize, "build", filepath.Join("..", "..", "config", dir)).CombinedOutput()
	require.NoError(t, err, string(out))
	objects := map[string]map[string]any{}
	for doc := range strings.SplitSeq(string(out), "\n---\n") {
		var object map[string]any
		require.NoError(t, yaml.Unmarshal([]byte(doc), &object))
		metadata, _ := object["metadata"].(map[string]any)
		objects[object["kind"].(string)+"/"+metadata["name"].(string)] = object
	}
	return objects
}

// as decodes a rendered object into a typed one.
func as[T any](t *testing.T, object map[string]any) T {
	t.Helper()
	var typed T
	raw, err := yaml.Marshal(object)
	require.NoError(t, err)
	require.NoError(t, yaml.Unmarshal(raw, &typed))
	return typed
}

// managerArgs returns the arguments of the manager's container in a rendered install.
func managerArgs(t *testing.T, objects map[string]map[string]any) []string {
	t.Helper()
	return managerOf(t, objects).Args
}

// managerOf returns the manager's container in a rendered install.
func managerOf(t *testing.T, objects map[string]map[string]any) corev1.Container {
	t.Helper()
	require.Contains(t, objects, "Deployment/vexplain-controller-manager")
	return as[appsv1.Deployment](t, objects["Deployment/vexplain-controller-manager"]).Spec.Template.Spec.Containers[0]
}

// Each manager's limits follow its memory: a hub's runs decode the records that their rules read, and a spoke's
// manager runs no engine, so it keeps the limits it had before the engine.
func TestEachManagerHasTheLimitsOfItsInstall(t *testing.T) {
	withEngine := struct{ memory, goMemLimit string }{"1Gi", "800MiB"}
	for dir, want := range map[string]struct{ memory, goMemLimit string }{
		installDefault: withEngine,
		installHub:     withEngine,
		installSpoke:   {"512Mi", "400MiB"},
	} {
		manager := managerOf(t, render(t, dir))
		require.Equal(t, want.memory, manager.Resources.Limits.Memory().String(), dir)
		require.Equal(t, want.memory, manager.Resources.Requests.Memory().String(), dir)
		require.Contains(t, manager.Env, corev1.EnvVar{Name: "GOMEMLIMIT", Value: want.goMemLimit}, dir)
	}
}

// kinds returns the names of the rendered objects of a kind.
func kinds(objects map[string]map[string]any, kind string) []string {
	var names []string
	for key := range objects {
		if name, ok := strings.CutPrefix(key, kind+"/"); ok {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

// Each install sets the mode that it runs (design 5.1). A spoke ships the collectors that need its cluster and the
// hub's access, and not the scanner. A hub ships no presence and no network reach. The single-cluster
// install passes no mode, so it stays HubAndSpoke.
func TestEachInstallRunsItsMode(t *testing.T) {
	hub, spoke, single := render(t, installHub), render(t, installSpoke), render(t, installDefault)

	require.Contains(t, managerArgs(t, hub), "--mode=Hub")
	require.Equal(t, []string{"advisories", collectorScanner, "vulnerabilities"}, kinds(hub, "Collector"))

	require.Contains(t, managerArgs(t, spoke), "--mode=Spoke")
	require.Equal(t, []string{"network-reach", "workloads"}, kinds(spoke, "Collector"))
	// A kind that a new default adds reaches every spoke, so the kinds that a spoke holds are pinned.
	spokeKinds := make([]string, 0, len(spoke))
	for key := range spoke {
		kind, _, _ := strings.Cut(key, "/")
		spokeKinds = append(spokeKinds, kind)
	}
	slices.Sort(spokeKinds)
	require.Equal(t, []string{kindAPIService, "ClusterRole", kindClusterRoleBinding, "Collector", "CustomResourceDefinition", kindDeployment,
		"Namespace", "NetworkPolicy", "PersistentVolumeClaim", "Role", kindRoleBinding, "Service", kindServiceAccount},
		slices.Compact(spokeKinds))

	for _, arg := range managerArgs(t, single) {
		require.NotContains(t, arg, "--mode")
	}
	require.Contains(t, kinds(single, "Collector"), "workloads")
}

// A binding names a ServiceAccount that the install creates. One that it doesn't create would give its rights to
// whoever creates that account, in whatever namespace the name resolves to.
func TestEveryBindingOfAnInstallNamesItsOwnServiceAccount(t *testing.T) {
	for _, dir := range []string{installDefault, installHub, installSpoke} {
		objects := render(t, dir)
		accounts := map[string]bool{}
		for key, object := range objects {
			if name, ok := strings.CutPrefix(key, "ServiceAccount/"); ok {
				accounts[object["metadata"].(map[string]any)["namespace"].(string)+"/"+name] = true
			}
		}
		for key, object := range objects {
			if kind, _, _ := strings.Cut(key, "/"); kind != kindRoleBinding && kind != kindClusterRoleBinding {
				continue
			}
			for _, subject := range as[rbacv1.RoleBinding](t, object).Subjects {
				if subject.Kind == kindServiceAccount {
					require.True(t, accounts[subject.Namespace+"/"+subject.Name], "%s: %s binds %s/%s", dir, key, subject.Namespace, subject.Name)
				}
			}
		}
	}
}

// A spoke runs no scanner, and the hub reads what it copies from there: its manager holds no read of Secrets outside
// the operator's namespace and no write of Jobs, which a spoke never needs. It serves its metrics, and
// shields the collectors' API like the other installs.
func TestASpokeHoldsNothingOfTheScanner(t *testing.T) {
	spoke := render(t, installSpoke)
	for key, object := range spoke {
		kind, _, _ := strings.Cut(key, "/")
		if kind != kindClusterRole {
			continue
		}
		for _, rule := range as[rbacv1.ClusterRole](t, object).Rules {
			if slices.Contains(rule.Resources, "secrets") {
				require.NotContains(t, rule.Verbs, "get", key)
				require.NotContains(t, rule.Verbs, "list", key)
				require.NotContains(t, rule.Verbs, "watch", key)
			}
		}
	}
	for key, object := range spoke {
		kind, _, _ := strings.Cut(key, "/")
		if kind != kindClusterRole && kind != kindRole {
			continue
		}
		for _, rule := range as[rbacv1.ClusterRole](t, object).Rules {
			if slices.Contains(rule.Resources, "jobs") {
				require.Empty(t, slices.DeleteFunc(slices.Clone(rule.Verbs), func(v string) bool { return slices.Contains(readVerbs, v) }), key)
			}
		}
	}
	require.Contains(t, spoke, "Service/vexplain-controller-manager-metrics-service")
	require.Contains(t, spoke, "NetworkPolicy/vexplain-allow-manager-to-collectors")
	require.Contains(t, managerArgs(t, spoke), "--metrics-bind-address=:8443")
}

// The hub's access on a spoke, by the names that the prefix and the namespace give. The Role names the ServiceAccount,
// which kustomize's prefix doesn't do for resourceNames.
func TestTheHubsAccessRendersWithTheInstallsNames(t *testing.T) {
	spoke := render(t, installSpoke)
	require.Contains(t, spoke, "ServiceAccount/"+hubName)
	require.Equal(t, "vexplain-system", spoke["ServiceAccount/"+hubName]["metadata"].(map[string]any)["namespace"])
	require.Contains(t, spoke, "Role/vexplain-hub-reader")
	role := as[rbacv1.Role](t, spoke["Role/vexplain-hub-reader"])
	require.Equal(t, "vexplain-system", role.Namespace)
	require.Equal(t, []string{hubName}, role.Rules[0].ResourceNames)
	require.Contains(t, spoke, "ClusterRole/vexplain-hub-reader")
	for binding, kind := range map[string]string{"RoleBinding/vexplain-hub-reader": "Role", "ClusterRoleBinding/vexplain-hub-reader": "ClusterRole"} {
		require.Contains(t, spoke, binding)
		b := as[rbacv1.RoleBinding](t, spoke[binding])
		require.Equal(t, rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: kind, Name: "vexplain-hub-reader"}, b.RoleRef, binding)
		require.Equal(t, []rbacv1.Subject{{Kind: kindServiceAccount, Name: hubName, Namespace: "vexplain-system"}}, b.Subjects, binding)
	}
}

// The grant of a Collector takes the name vexplain-collector-<its name>, and replaces whatever object has it. The
// install's own roles stay out of those names, apart from the three that the Collector kind reserves, so that no
// Collector can take over one of them.
func TestTheInstallsRolesDontTakeTheNamesOfCollectorGrants(t *testing.T) {
	reserved := []string{"vexplain-collector-defaults", "vexplain-collector-namespaced", "vexplain-collector-namespaced-defaults"}
	for _, dir := range []string{installDefault, installSpoke} {
		for key := range render(t, dir) {
			kind, name, _ := strings.Cut(key, "/")
			if kind == kindClusterRole || kind == kindRole || kind == kindRoleBinding || kind == kindClusterRoleBinding {
				if strings.HasPrefix(name, "vexplain-collector-") {
					require.Contains(t, reserved, name, "%s: %s", dir, key)
				}
			}
		}
	}
}

// The installs ship the config group's CRDs alone, and no Rule or Playbook: rules and playbooks belong to use cases,
// which no install ships yet.
func TestTheInstallShipsOnlyTheConfigGroup(t *testing.T) {
	for _, dir := range []string{installDefault, installHub, installSpoke} {
		for key, object := range render(t, dir) {
			kind, _, _ := strings.Cut(key, "/")
			require.NotContains(t, []string{"Rule", "Playbook"}, kind, "%s: %s", dir, key)
			if kind == "CustomResourceDefinition" {
				require.Equal(t, "config.vexplain.bedag.ch",
					as[apiextensionsv1.CustomResourceDefinition](t, object).Spec.Group, "%s: %s", dir, key)
			}
		}
	}
}

// The AgentProfile controller is parked with the triage plane, so the manager's roles hold none of its rules: not its
// profiles, not the ModelConfigs that it reads, and not the ConfigMaps of its guidance.
func TestTheManagersRoleHoldsNothingOfTheAgentProfileController(t *testing.T) {
	roles := rolesIn(t, "role.yaml")
	require.Contains(t, roles, "Role/manager-role")
	for name, role := range roles {
		for _, resource := range []string{"agentprofiles", "agentprofiles/status", "modelconfigs", "modelconfigs/status"} {
			require.Empty(t, verbsOn(role.Rules, "config.vexplain.bedag.ch", resource), "%s: %s", name, resource)
		}
		require.Empty(t, verbsOn(role.Rules, "", "configmaps"), "%s: configmaps", name)
	}
}

// The agent workers are gone until the triage plane returns: no install runs them or grants them a role.
func TestTheInstallRunsNoAgentWorkers(t *testing.T) {
	for _, dir := range []string{installDefault, installHub, installSpoke} {
		for key := range render(t, dir) {
			_, name, _ := strings.Cut(key, "/")
			require.False(t, strings.HasPrefix(name, "vexplain-agent"), "%s: %s", dir, key)
		}
	}
}

// The manager reads and patches its own two APIServices to set their caBundle, and no other.
func TestTheManagersRoleReachesOnlyItsTwoAPIServices(t *testing.T) {
	role := rolesIn(t, "role.yaml")["ClusterRole/manager-role"]
	var rules []rbacv1.PolicyRule
	for _, rule := range role.Rules {
		if slices.Contains(rule.Resources, "apiservices") {
			rules = append(rules, rule)
		}
	}
	require.Equal(t, []rbacv1.PolicyRule{{
		APIGroups: []string{"apiregistration.k8s.io"}, Resources: []string{"apiservices"},
		ResourceNames: []string{"v1alpha1.cluster.vexplain.bedag.ch", "v1alpha1.fleet.vexplain.bedag.ch"},
		Verbs:         []string{verbGet, verbPatch},
	}}, rules)
}

const (
	spokeServer = "vexplain-spoke-apiserver"
	hubServer   = "vexplain-hub-apiserver"
	groupSpoke  = "cluster.vexplain.bedag.ch"
	groupHub    = "fleet.vexplain.bedag.ch"
)

// renderedAPIService is the part of an APIService that the tests read, so that they need no aggregator library.
type renderedAPIService struct {
	Spec struct {
		Service struct {
			Name, Namespace string
		}
		GroupPriorityMinimum  int32
		VersionPriority       int32
		CABundle              []byte
		InsecureSkipTLSVerify bool
	}
}

// serverOf returns a rendered API server's Deployment and its container.
func serverOf(t *testing.T, objects map[string]map[string]any, name string) (appsv1.Deployment, corev1.Container) {
	t.Helper()
	require.Contains(t, objects, "Deployment/"+name)
	deployment := as[appsv1.Deployment](t, objects["Deployment/"+name])
	return deployment, deployment.Spec.Template.Spec.Containers[0]
}

// The installs that run the API servers: the default and the hub run both, since every cluster runs a spoke, and a
// spoke runs its own alone.
func TestEachInstallRunsItsAPIServerMode(t *testing.T) {
	for dir, servers := range map[string]map[string]string{
		installDefault: {spokeServer: argSpoke, hubServer: argHub},
		installHub:     {spokeServer: argSpoke, hubServer: argHub},
		installSpoke:   {spokeServer: argSpoke},
	} {
		objects := render(t, dir)
		for name, mode := range servers {
			_, container := serverOf(t, objects, name)
			require.Contains(t, container.Args, mode, "%s: %s", dir, name)
		}
		require.Len(t, kinds(objects, kindAPIService), len(servers), dir)
	}
	require.Equal(t, []string{"v1alpha1." + groupSpoke, "v1alpha1." + groupHub}, kinds(render(t, installHub), kindAPIService))
	require.Equal(t, []string{"v1alpha1." + groupSpoke}, kinds(render(t, installSpoke), kindAPIService))
}

// SQLite takes one writer and its volume one pod, so each server runs one pod that is replaced only after the old one
// is gone, on a claim that holds the store, under the restricted pod security standard.
func TestTheAPIServersRunOneReplicaThatRecreates(t *testing.T) {
	for _, dir := range []string{installDefault, installHub, installSpoke} {
		objects := render(t, dir)
		for _, name := range []string{spokeServer, hubServer} {
			if dir == installSpoke && name == hubServer {
				continue
			}
			deployment, container := serverOf(t, objects, name)
			pod := deployment.Spec.Template.Spec
			require.EqualValues(t, 1, *deployment.Spec.Replicas, name)
			require.Equal(t, appsv1.RecreateDeploymentStrategyType, deployment.Spec.Strategy.Type, name)

			var path string
			for _, arg := range container.Args {
				if v, ok := strings.CutPrefix(arg, "--sqlite-path="); ok {
					path = v
				}
			}
			require.NotEmpty(t, path, name)
			var claim string
			for _, mount := range container.VolumeMounts {
				if strings.HasPrefix(path, mount.MountPath+"/") {
					for _, volume := range pod.Volumes {
						if volume.Name == mount.Name && volume.PersistentVolumeClaim != nil {
							claim = volume.PersistentVolumeClaim.ClaimName
						}
					}
				}
			}
			require.NotEmpty(t, claim, "%s: no claim is mounted at %s", name, path)
			require.Contains(t, objects, "PersistentVolumeClaim/"+claim)

			require.True(t, *pod.SecurityContext.RunAsNonRoot, name)
			require.Equal(t, corev1.SeccompProfileTypeRuntimeDefault, pod.SecurityContext.SeccompProfile.Type, name)
			sc := container.SecurityContext
			require.False(t, *sc.AllowPrivilegeEscalation, name)
			require.True(t, *sc.ReadOnlyRootFilesystem, name)
			require.Equal(t, []corev1.Capability{"ALL"}, sc.Capabilities.Drop, name)
			require.Equal(t, corev1.SeccompProfileTypeRuntimeDefault, sc.SeccompProfile.Type, name)
		}
	}
}

// Each server's limits follow its memory: the container's limit, the runtime's soft limit below it, the largest
// request, and the requests in flight. Both claims hold records of tens of MiB, and the probes wait out a garbage
// collection under a large write.
func TestEachAPIServerHasTheLimitsOfItsMode(t *testing.T) {
	objects := render(t, installHub)
	for name, want := range map[string]struct {
		memory, goMemLimit string
		args               []string
	}{
		spokeServer: {"768Mi", "600MiB",
			[]string{"--max-request-bytes=33554432", "--max-mutating-requests-inflight=2", "--max-requests-inflight=8"}},
		hubServer: {"1Gi", "800MiB",
			[]string{"--max-request-bytes=52428800", "--max-mutating-requests-inflight=4", "--max-requests-inflight=16"}},
	} {
		_, container := serverOf(t, objects, name)
		require.Equal(t, want.memory, container.Resources.Limits.Memory().String(), name)
		require.Equal(t, want.memory, container.Resources.Requests.Memory().String(), name)
		require.Contains(t, container.Env, corev1.EnvVar{Name: "GOMEMLIMIT", Value: want.goMemLimit}, name)
		require.Subset(t, container.Args, want.args, name)
		require.EqualValues(t, 5, container.LivenessProbe.TimeoutSeconds, name)
		require.EqualValues(t, 5, container.ReadinessProbe.TimeoutSeconds, name)
		require.Contains(t, objects, "PersistentVolumeClaim/"+name)
		claim := as[corev1.PersistentVolumeClaim](t, objects["PersistentVolumeClaim/"+name])
		require.Equal(t, "10Gi", claim.Spec.Resources.Requests.Storage().String(), name)
	}
}

// The manager issues each server's certificate under the Secret and the Service that its constants name, and sets the
// APIService's caBundle: the install has to serve and register under those names.
func TestTheManagerSignsWhatTheAPIServersServe(t *testing.T) {
	objects := render(t, installDefault)
	for _, server := range []setup.APIServer{setup.SpokeAPIServer, setup.HubAPIServer} {
		service := server.Service
		require.Contains(t, objects, "Service/"+service)
		require.Contains(t, objects, "APIService/"+server.APIService)
		spec := as[renderedAPIService](t, objects["APIService/"+server.APIService]).Spec
		require.Equal(t, service, spec.Service.Name)
		require.Equal(t, "vexplain-system", spec.Service.Namespace)
		require.EqualValues(t, 1000, spec.GroupPriorityMinimum)
		require.EqualValues(t, 15, spec.VersionPriority)

		deployment, _ := serverOf(t, objects, service)
		var secrets []string
		for _, volume := range deployment.Spec.Template.Spec.Volumes {
			if volume.Secret != nil {
				secrets = append(secrets, volume.Secret.SecretName)
			}
		}
		require.Equal(t, []string{service + "-tls"}, secrets)
	}
}

// An APIService that sets a caBundle or skips the verification would trust something other than the manager's authority.
func TestTheAPIServicesTrustOnlyTheManagersAuthority(t *testing.T) {
	for _, dir := range []string{installDefault, installHub, installSpoke} {
		for key, object := range render(t, dir) {
			if kind, _, _ := strings.Cut(key, "/"); kind == kindAPIService {
				spec := as[renderedAPIService](t, object).Spec
				require.False(t, spec.InsecureSkipTLSVerify, "%s: %s", dir, key)
				require.Empty(t, spec.CABundle, "%s: %s", dir, key)
			}
		}
	}
}

// reachesTheGroups says whether the rule grants on an API group of the two servers, or on all of them.
func reachesTheGroups(rule rbacv1.PolicyRule) bool {
	return slices.Contains(rule.APIGroups, groupSpoke) || slices.Contains(rule.APIGroups, groupHub) ||
		slices.Contains(rule.APIGroups, "*")
}

// The resource owners read their namespace's reports through view, edit and admin, and nothing else of the groups.
func TestResourceOwnersReadOnlyTheirReports(t *testing.T) {
	aggregates := []string{"view", "edit", "admin"}
	for _, dir := range []string{installDefault, installHub, installSpoke} {
		for key, object := range render(t, dir) {
			if kind, _, _ := strings.Cut(key, "/"); kind != kindClusterRole {
				continue
			}
			role := as[rbacv1.ClusterRole](t, object)
			aggregated := false
			for _, level := range aggregates {
				aggregated = aggregated || role.Labels["rbac.authorization.k8s.io/aggregate-to-"+level] == "true"
			}
			if !aggregated {
				continue
			}
			var reaches bool
			for _, rule := range role.Rules {
				reaches = reaches || reachesTheGroups(rule)
			}
			if !reaches {
				continue
			}
			require.Equal(t, "vexplain-spoke-report-viewer", role.Name, "%s: %s", dir, key)
			require.Equal(t, []rbacv1.PolicyRule{{
				APIGroups: []string{groupSpoke}, Resources: []string{"resourcereports"}, Verbs: readVerbs,
			}}, role.Rules, dir)
			require.Equal(t, "true", role.Labels["rbac.authorization.k8s.io/aggregate-to-view"], dir)
		}
	}
	require.Contains(t, render(t, installSpoke), "ClusterRole/vexplain-spoke-report-viewer")
}

// grantsOnTheGroups returns the verbs that rules grant on the API groups of the two servers, sorted, by group and
// resource.
func grantsOnTheGroups(rules []rbacv1.PolicyRule) map[string][]string {
	grants := map[string][]string{}
	for _, rule := range rules {
		if !reachesTheGroups(rule) {
			continue
		}
		for _, group := range rule.APIGroups {
			for _, resource := range rule.Resources {
				grants[group+"/"+resource] = append(grants[group+"/"+resource], rule.Verbs...)
			}
		}
	}
	for key, verbs := range grants {
		slices.Sort(verbs)
		grants[key] = slices.Compact(verbs)
	}
	return grants
}

// reportWrites are the verbs with which the report builder keeps the reports of the hub's own cluster.
var reportWrites = []string{verbCreate, "delete", verbGet, verbList, verbUpdate}

// managerGrants are what the manager's role holds on the two servers' groups: the engine reads the hub's evidence and
// keeps its results there, and the report builder reads the results and keeps the reports of the hub's own cluster
// through its spoke API server.
var managerGrants = map[string][]string{
	groupHub + "/evidences":                readVerbs,
	groupHub + "/results":                  {verbCreate, "delete", verbGet, verbList, verbUpdate, "watch"},
	groupSpoke + "/resourcereports":        reportWrites,
	groupSpoke + "/clusterresourcereports": reportWrites,
}

// The engine reads the evidence in the hub API server and stores its results there, the report builder writes the
// reports of the hub's own cluster, and the Rule and Playbook controllers write the status of what they compile. No
// other role of role.yaml, the namespaced manager-role included, grants anything on the two servers' groups.
func TestTheManagersRoleHoldsWhatTheEngineAndTheReportBuilderUse(t *testing.T) {
	roles := rolesIn(t, "role.yaml")
	role := roles["ClusterRole/manager-role"]
	require.Equal(t, managerGrants, grantsOnTheGroups(role.Rules))
	for _, resource := range []string{"playbooks", "rules"} {
		require.Equal(t, readVerbs, verbsOn(role.Rules, "config.vexplain.bedag.ch", resource), resource)
		require.Equal(t, []string{verbGet, verbPatch, "update"}, verbsOn(role.Rules, "config.vexplain.bedag.ch", resource+"/status"), resource)
	}
	require.Contains(t, roles, "Role/manager-role")
	for name, r := range roles {
		if name != "ClusterRole/manager-role" {
			require.Empty(t, grantsOnTheGroups(r.Rules), name)
		}
	}
}

// Evidence, results and the cluster-scoped reports reach admins, who hold every right, the SOC, which an admin binds
// to a soc-reader role, and the manager, whose engine reads the hub's evidence and keeps its results, and whose report
// builder writes the reports: the manager's role holds managerGrants in each install, and no other role of an install
// grants a verb on them. One role.yaml makes the manager's role of every install, a spoke's included.
func TestEvidenceAndResultsAreForAdminsAndTheSOC(t *testing.T) {
	guarded := []string{"evidences", "results", "clusterresourcereports"}
	for _, dir := range []string{installDefault, installHub, installSpoke} {
		objects := render(t, dir)
		require.Equal(t, managerGrants,
			grantsOnTheGroups(as[rbacv1.ClusterRole](t, objects["ClusterRole/vexplain-manager-role"]).Rules), dir)
		for key, object := range objects {
			if kind, _, _ := strings.Cut(key, "/"); kind != kindClusterRole && kind != kindRole {
				continue
			}
			if key == "ClusterRole/vexplain-spoke-soc-reader" || key == "ClusterRole/vexplain-hub-soc-reader" ||
				key == "ClusterRole/vexplain-manager-role" {
				continue
			}
			for _, rule := range as[rbacv1.ClusterRole](t, object).Rules {
				if !reachesTheGroups(rule) {
					continue
				}
				for _, resource := range guarded {
					require.False(t, slices.Contains(rule.Resources, resource) || slices.Contains(rule.Resources, "*"),
						"%s: %s grants %s", dir, key, resource)
				}
			}
		}
	}
	hub, spoke := render(t, installHub), render(t, installSpoke)
	require.Equal(t, readVerbs, verbsOn(as[rbacv1.ClusterRole](t, hub["ClusterRole/vexplain-hub-soc-reader"]).Rules, groupHub, "evidences"))
	require.Equal(t, readVerbs, verbsOn(as[rbacv1.ClusterRole](t, hub["ClusterRole/vexplain-hub-soc-reader"]).Rules, groupHub, "results"))
	socSpoke := as[rbacv1.ClusterRole](t, spoke["ClusterRole/vexplain-spoke-soc-reader"]).Rules
	for _, resource := range []string{"evidences", "resourcereports", "clusterresourcereports"} {
		require.Equal(t, readVerbs, verbsOn(socSpoke, groupSpoke, resource), resource)
	}
}

// The servers' role holds what their delegation reads: the one ConfigMap by name, and the namespaces that the
// namespace lifecycle admission checks.
func TestTheAPIServersRoleReadsOnlyWhatItsDelegationNeeds(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "config", "apiserver", "base", "role.yaml"))
	require.NoError(t, err)
	var role rbacv1.ClusterRole
	require.NoError(t, yaml.Unmarshal(raw, &role))
	require.Equal(t, []rbacv1.PolicyRule{
		{APIGroups: []string{""}, Resources: []string{"configmaps"}, ResourceNames: []string{"extension-apiserver-authentication"}, Verbs: readVerbs},
		{APIGroups: []string{""}, Resources: []string{"namespaces"}, Verbs: readVerbs},
	}, role.Rules)
}
