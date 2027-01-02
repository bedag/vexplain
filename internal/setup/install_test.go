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
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/yaml"

	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	"github.com/bedag/vexplain/internal/controller/hub/cabundle"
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

// managerRoles returns the manager's roles, by kind and name: manager-role, of what every mode runs, in
// config/rbac/role.yaml, and manager-hub, of what only the hub runs, in config/rbac/hub/role.yaml.
func managerRoles(t *testing.T) map[string]rbacv1.ClusterRole {
	t.Helper()
	roles := rolesIn(t, "role.yaml")
	maps.Copy(roles, rolesIn(t, filepath.Join("hub", "role.yaml")))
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
// so its roles watch none. What it keeps on Secrets serves its own code: the certificates that it issues and
// the hub's tokens for its spokes.
func TestTheManagersRoleWatchesNoSecret(t *testing.T) {
	roles := managerRoles(t)
	require.Contains(t, roles, "Role/manager-role")
	require.Contains(t, roles, "Role/manager-hub")
	for name, role := range roles {
		require.NotContains(t, verbsOn(role.Rules, "", "secrets"), "watch", name)
	}
}

const (
	verbCreate = "create"
	verbDelete = "delete"
	verbGet    = "get"
	verbList   = "list"
	verbPatch  = "patch"
	verbUpdate = "update"
	verbWatch  = "watch"
	// hubManager and spokeManager name each manager's Deployment and its ServiceAccount, with its part's prefix.
	hubManager   = "vexplain-hub-controller-manager"
	spokeManager = "vexplain-controller-manager"
	// hubNamespace, spokeNamespace and triageNamespace are the namespaces of the three parts: the last one's are the
	// triage plane's servers.
	hubNamespace    = "vexplain-hub"
	spokeNamespace  = "vexplain-system"
	triageNamespace = "vexplain-triage"
	// installDefault is the directory of the install on the hub's cluster, which runs all three parts.
	installDefault = "default"
	installHub     = "hub"
	installSpoke   = "spoke"
	// partHub, partSpoke and partTriage are the directories of the parts.
	partHub    = "hub/part"
	partSpoke  = "spoke/part"
	partTriage = "triage/part"
	// installE2E is the install of the end-to-end suite, as a directory relative to config.
	installE2E = "../test/e2e/config"
	// installOneNamespace puts all parts of the default install in one namespace, as an adopter may.
	installOneNamespace = "../internal/setup/testdata/one-namespace"
	// sharedNamespace is the one namespace of that install.
	sharedNamespace = "vexplain"
	// installOneNamespaceActsForPeople adds the component that lets vexplain-mcp act for people to that install.
	installOneNamespaceActsForPeople = "../internal/setup/testdata/one-namespace-acts-for-people"
	// installOwnNamespaces gives each part a namespace of the admin's own, as the guide shows.
	installOwnNamespaces = "../internal/setup/testdata/own-namespaces"
	// installWithoutAgent is the hub's part and the spoke's without the triage plane's servers.
	installWithoutAgent = "../internal/setup/testdata/without-agent"
	// installNamedCluster names the hub's cluster cluster-a, with the two patches that the guide shows.
	installNamedCluster = "../internal/setup/testdata/named-cluster"
	// hubName is the hub's ServiceAccount on a spoke, with the install's prefix.
	hubName = "vexplain-hub"
	// managerTriage and mcpInstructions name the Roles of one part's account in another part's namespace, and their
	// bindings.
	managerTriage   = "vexplain-manager-triage"
	mcpInstructions = "vexplain-mcp-instructions"
	// The kinds and the Collector name below are what the tests look for in a render.
	kindClusterRole        = "ClusterRole"
	kindRole               = "Role"
	kindRoleBinding        = "RoleBinding"
	kindNamespace          = "Namespace"
	kindDeployment         = "Deployment"
	kindServiceAccount     = "ServiceAccount"
	kindClusterRoleBinding = "ClusterRoleBinding"
	collectorScanner       = "scanner"
	collectorWorkloads     = "workloads"
	// collectorPrefix begins the name of everything that the install or vexplain makes for a Collector.
	collectorPrefix = "vexplain-collector-"
	// scannerPullSecrets names the scanner's permission on the teams' pull secrets, a ClusterRole, and its binding.
	scannerPullSecrets = "vexplain-scanner-pull-secrets"
	// collectorVulnerabilities names the collector, and its runtime config.
	collectorVulnerabilities = "vulnerabilities"
	clusterRoleHub           = "ClusterRole/manager-hub"
	kindAPIService           = "APIService"
	kindService              = "Service"
	kindCRD                  = "CustomResourceDefinition"
	// kindAdmissionPolicy and kindAdmissionPolicyBinding are the author's policy and its binding.
	kindAdmissionPolicy        = "MutatingAdmissionPolicy"
	kindAdmissionPolicyBinding = "MutatingAdmissionPolicyBinding"
	resourceSecrets            = "/secrets"
	groupCoordination          = "coordination.k8s.io"
	argBindAddress             = "--bind-address=:8443"
	argHubNamespace            = "--operator-namespace=$(HUB_NAMESPACE)"
	argOwnNamespace            = "--namespace=$(POD_NAMESPACE)"
	portHTTPS                  = "https"
	portMetrics                = "metrics"
	resourceSARs               = "authorization.k8s.io/subjectaccessreviews"
	resourceLeases             = "leases"
	argSpoke                   = "--mode=spoke"
	argHub                     = "--mode=hub"
)

var readVerbs = []string{verbGet, verbList, verbWatch}

// On a spoke the hub's access is what its data plane lists, and renewing its own token: reads of the namespaces, the
// Collectors and the evidence, the reports' writes, and the creation of the token of its own
// ServiceAccount alone. The manager's role has no part in it.
func TestTheHubsAccessOnASpokeIsWhatTheDataPlaneLists(t *testing.T) {
	roles := rolesIn(t, filepath.Join("hub-access", "role.yaml"))
	require.Len(t, roles, 2)
	cluster, namespaced := roles["ClusterRole/hub-reader"], roles["Role/hub-reader"]

	// The rules whole, as controller-gen orders them: a repeated resource, an extra rule or a name fails the test.
	writes := []string{verbCreate, verbDelete, verbGet, verbList, verbUpdate, verbWatch}
	require.Equal(t, []rbacv1.PolicyRule{
		{APIGroups: []string{""}, Resources: []string{"namespaces"}, Verbs: readVerbs},
		{APIGroups: []string{"cluster.vexplain.bedag.ch"}, Resources: []string{"clusterresourcereports", "resourcereports"},
			Verbs: writes},
		{APIGroups: []string{"cluster.vexplain.bedag.ch"}, Resources: []string{"spokeevidences"}, Verbs: readVerbs},
		{APIGroups: []string{"config.vexplain.bedag.ch"}, Resources: []string{"collectors"}, Verbs: readVerbs},
	}, cluster.Rules)

	require.Equal(t, "vexplain-system", namespaced.Namespace)
	require.Equal(t, []rbacv1.PolicyRule{{
		APIGroups: []string{""}, Resources: []string{"serviceaccounts/token"},
		ResourceNames: []string{hubName}, Verbs: []string{verbCreate},
	}}, namespaced.Rules)

	// The markers of the hub-access package are in neither of the manager's roles: the hub's manager issues tokens of its
	// own ServiceAccount alone, by name, to hand cases to the triage plane's runners.
	for name, role := range managerRoles(t) {
		for _, rule := range role.Rules {
			if slices.Contains(rule.Resources, "serviceaccounts/token") {
				require.Equal(t, []string{hubManager}, rule.ResourceNames, name)
				require.Equal(t, []string{verbCreate}, rule.Verbs, name)
			}
		}
	}
}

// An admin accepts another cluster behind a Spoke by clearing its status.clusterID, which the role of the Spokes'
// admins allows: a patch of their status.
func TestTheSpokesAdminMayClearTheRecordedIdentity(t *testing.T) {
	admin := rolesIn(t, "config_spoke_admin_role.yaml")["ClusterRole/config-spoke-admin-role"]
	require.Equal(t, []string{verbGet, verbPatch}, verbsOn(admin.Rules, "config.vexplain.bedag.ch", "spokes/status"))
}

// renderObjects builds the install in config/<dir> with the kustomize that the Makefile pins, and returns its objects in
// the order that kustomize writes them.
func renderObjects(t *testing.T, dir string) []map[string]any {
	t.Helper()
	kustomize := os.Getenv("KUSTOMIZE")
	if kustomize == "" {
		kustomize = filepath.Join("..", "..", "bin", "kustomize")
	}
	out, err := exec.Command(kustomize, "build", filepath.Join("..", "..", "config", dir)).CombinedOutput()
	require.NoError(t, err, string(out))
	var objects []map[string]any
	for doc := range strings.SplitSeq(string(out), "\n---\n") {
		var object map[string]any
		require.NoError(t, yaml.Unmarshal([]byte(doc), &object))
		objects = append(objects, object)
	}
	return objects
}

// render returns the objects of an install by kind and name. Two objects of one kind and name fail the test, in one
// namespace or in two, so that no lookup reads one of them for the other.
func render(t *testing.T, dir string) map[string]map[string]any {
	t.Helper()
	objects := map[string]map[string]any{}
	for _, object := range renderObjects(t, dir) {
		key := object["kind"].(string) + "/" + nameOf(object)
		require.NotContains(t, objects, key, "%s: %s twice", dir, key)
		objects[key] = object
	}
	return objects
}

// nameOf and namespaceOf return a rendered object's name and namespace.
func nameOf(object map[string]any) string {
	name, _ := object["metadata"].(map[string]any)["name"].(string)
	return name
}

func namespaceOf(object map[string]any) string {
	namespace, _ := object["metadata"].(map[string]any)["namespace"].(string)
	return namespace
}

// clusterScoped returns the kinds of an install that live in no namespace: the built-in kinds that it ships, and the
// kinds of its CRDs of the scope Cluster. kustomize gives a namespace to a cluster-scoped custom kind too, which the
// API server ignores, and so to the author's admission policy and its binding, which kustomize doesn't know.
func clusterScoped(t *testing.T, objects map[string]map[string]any) map[string]bool {
	t.Helper()
	scoped := map[string]bool{kindNamespace: true, kindClusterRole: true, kindClusterRoleBinding: true,
		kindCRD: true, kindAPIService: true, kindAdmissionPolicy: true, kindAdmissionPolicyBinding: true}
	for key, object := range objects {
		if strings.HasPrefix(key, kindCRD+"/") {
			crd := as[apiextensionsv1.CustomResourceDefinition](t, object)
			scoped[crd.Spec.Names.Kind] = crd.Spec.Scope == apiextensionsv1.ClusterScoped
		}
	}
	return scoped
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

// managerArgs returns the arguments of a manager's container in a rendered install.
func managerArgs(t *testing.T, objects map[string]map[string]any, name string) []string {
	t.Helper()
	return managerOf(t, objects, name).Args
}

// managerOf returns the container of the manager whose Deployment has the name in a rendered install.
func managerOf(t *testing.T, objects map[string]map[string]any, name string) corev1.Container {
	t.Helper()
	require.Contains(t, objects, "Deployment/"+name)
	return as[appsv1.Deployment](t, objects["Deployment/"+name]).Spec.Template.Spec.Containers[0]
}

// managers returns the names of the Deployments of an install that run the manager.
func managers(t *testing.T, objects map[string]map[string]any) []string {
	t.Helper()
	var names []string
	for _, name := range kinds(objects, kindDeployment) {
		if slices.Equal([]string{"/manager"}, managerOf(t, objects, name).Command) {
			names = append(names, name)
		}
	}
	return names
}

// Each manager's limits follow its memory: the hub's runs decode the records that their rules read, and a spoke's
// manager runs no engine, so it keeps the limits it had before the engine.
func TestEachManagerHasTheLimitsOfItsInstall(t *testing.T) {
	type limits struct{ memory, goMemLimit string }
	withEngine, withoutEngine := limits{"1Gi", "800MiB"}, limits{"512Mi", "400MiB"}
	for dir, want := range map[string]map[string]limits{
		installDefault: {hubManager: withEngine, spokeManager: withoutEngine},
		installHub:     {hubManager: withEngine},
		installSpoke:   {spokeManager: withoutEngine},
	} {
		objects := render(t, dir)
		for name, want := range want {
			manager := managerOf(t, objects, name)
			require.Equal(t, want.memory, manager.Resources.Limits.Memory().String(), "%s: %s", dir, name)
			require.Equal(t, want.memory, manager.Resources.Requests.Memory().String(), "%s: %s", dir, name)
			require.Contains(t, manager.Env, corev1.EnvVar{Name: "GOMEMLIMIT", Value: want.goMemLimit}, "%s: %s", dir, name)
		}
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

// The hub's part and the spoke's run their manager in its mode, under its own name and account, in its own namespace:
// the default install runs both, the hub's install the hub's manager alone, and a spoke's the spoke's alone. A kind
// that a new default adds would reach every spoke, so the kinds that a spoke's install holds are pinned.
func TestEachInstallRunsItsMode(t *testing.T) {
	type manager struct{ name, namespace, mode string }
	hub := manager{hubManager, hubNamespace, "Hub"}
	spoke := manager{spokeManager, spokeNamespace, "Spoke"}
	for dir, want := range map[string][]manager{
		installDefault: {hub, spoke},
		installHub:     {hub},
		installSpoke:   {spoke},
	} {
		objects := render(t, dir)
		var names []string
		for _, m := range want {
			names = append(names, m.name)
			deployment := as[appsv1.Deployment](t, objects["Deployment/"+m.name])
			require.Equal(t, m.namespace, deployment.Namespace, "%s: %s", dir, m.name)
			require.Equal(t, m.mode, flagOf(t, deployment.Spec.Template.Spec.Containers[0].Args, "--mode="), "%s: %s", dir, m.name)
			require.Equal(t, m.name, deployment.Spec.Template.Spec.ServiceAccountName, "%s: %s", dir, m.name)
			require.Contains(t, objects, "ServiceAccount/"+m.name, "%s: %s", dir, m.name)
			require.Equal(t, m.namespace, namespaceOf(objects["ServiceAccount/"+m.name]), "%s: %s", dir, m.name)
		}
		require.ElementsMatch(t, names, managers(t, objects), dir)
	}

	spokeInstall := render(t, installSpoke)
	spokeKinds := make([]string, 0, len(spokeInstall))
	for key := range spokeInstall {
		kind, _, _ := strings.Cut(key, "/")
		spokeKinds = append(spokeKinds, kind)
	}
	slices.Sort(spokeKinds)
	require.Equal(t, []string{kindAPIService, kindClusterRole, kindClusterRoleBinding, "Collector",
		"CollectorRuntimeConfig", kindCRD,
		kindDeployment, kindNamespace, "NetworkPolicy", "OperatorConfig", "PersistentVolumeClaim", kindRole, kindRoleBinding,
		kindService, kindServiceAccount}, slices.Compact(spokeKinds))
}

// Each part ships the built-in Collectors of its role: the hub's the scanner, the vulnerabilities collector and the
// triage collector, with the vulnerabilities collector's runtime config and the claim of its database in the hub's
// namespace, and a spoke's the collectors that read its cluster, with the workloads collector's runtime config and the
// claim of its file in the spoke's namespace. The default install ships all six, and no install ships another, no
// advisories collector nor a runtime config for one.
func TestEachInstallShipsTheCollectorsOfItsRole(t *testing.T) {
	hubCollectors := map[string]configv1beta1.CollectorRole{
		collectorScanner: configv1beta1.CollectorRoleHub, collectorVulnerabilities: configv1beta1.CollectorRoleHub,
		"triage": configv1beta1.CollectorRoleHub,
	}
	spokeCollectors := map[string]configv1beta1.CollectorRole{
		"config-secrets": configv1beta1.CollectorRoleSpoke, "network-reach": configv1beta1.CollectorRoleSpoke,
		collectorWorkloads: configv1beta1.CollectorRoleSpoke,
	}
	all := maps.Clone(hubCollectors)
	maps.Copy(all, spokeCollectors)
	const (
		databaseClaim = "vexplain-collector-vulnerabilities-db"
		stateClaim    = "vexplain-collector-workloads-state"
	)
	for dir, want := range map[string]struct {
		collectors     map[string]configv1beta1.CollectorRole
		runtimeConfigs []string
		// claims holds the namespace of each claim of a collector that the install ships.
		claims map[string]string
	}{
		installHub:   {hubCollectors, []string{collectorVulnerabilities}, map[string]string{databaseClaim: hubNamespace}},
		installSpoke: {spokeCollectors, []string{collectorWorkloads}, map[string]string{stateClaim: spokeNamespace}},
		installDefault: {all, []string{collectorVulnerabilities, collectorWorkloads},
			map[string]string{databaseClaim: hubNamespace, stateClaim: spokeNamespace}},
	} {
		objects := render(t, dir)
		got := map[string]configv1beta1.CollectorRole{}
		for _, name := range kinds(objects, "Collector") {
			got[name] = as[configv1beta1.Collector](t, objects["Collector/"+name]).Spec.Role
		}
		require.Equal(t, want.collectors, got, dir)

		require.Equal(t, want.runtimeConfigs, kinds(objects, "CollectorRuntimeConfig"), dir)
		claims := map[string]string{}
		for _, name := range kinds(objects, "PersistentVolumeClaim") {
			if strings.HasPrefix(name, collectorPrefix) {
				claims[name] = namespaceOf(objects["PersistentVolumeClaim/"+name])
			}
		}
		require.Equal(t, want.claims, claims, dir)

		if !slices.Contains(want.runtimeConfigs, collectorWorkloads) {
			continue
		}
		// The workloads collector keeps its file on the claim, which one pod can mount, so its rollout recreates.
		collector := as[configv1beta1.Collector](t, objects["Collector/"+collectorWorkloads])
		require.NotNil(t, collector.Spec.RuntimeConfigRef, dir)
		require.Equal(t, collectorWorkloads, collector.Spec.RuntimeConfigRef.Name, dir)
		raw := as[configv1beta1.CollectorRuntimeConfig](t, objects["CollectorRuntimeConfig/"+collectorWorkloads]).
			Spec.DeploymentTemplate
		require.NotNil(t, raw, dir)
		var deployment appsv1.Deployment
		require.NoError(t, yaml.Unmarshal(raw.Raw, &deployment), dir)
		template := deployment.Spec
		require.Equal(t, appsv1.RecreateDeploymentStrategyType, template.Strategy.Type, dir)
		pod := template.Template.Spec
		require.Len(t, pod.Volumes, 1, dir)
		require.NotNil(t, pod.Volumes[0].PersistentVolumeClaim, dir)
		require.Equal(t, stateClaim, pod.Volumes[0].PersistentVolumeClaim.ClaimName, dir)
		require.Len(t, pod.Containers, 1, dir)
		require.Equal(t, "collector", pod.Containers[0].Name, dir)
		require.Equal(t, []corev1.VolumeMount{{Name: pod.Volumes[0].Name, MountPath: "/state"}},
			pod.Containers[0].VolumeMounts, dir)
	}
}

// A binding names a ServiceAccount that the install creates. One that it doesn't create would give its rights to
// whoever creates that account, in whatever namespace the name resolves to.
func TestEveryBindingOfAnInstallNamesItsOwnServiceAccount(t *testing.T) {
	for _, dir := range []string{installDefault, installHub, installSpoke, installOneNamespace, installE2E,
		installOneNamespaceActsForPeople} {
		objects := render(t, dir)
		accounts := map[string]bool{}
		for key, object := range objects {
			if name, ok := strings.CutPrefix(key, "ServiceAccount/"); ok {
				accounts[namespaceOf(object)+"/"+name] = true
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

// A binding grants nothing when its role isn't there: every RoleBinding's and ClusterRoleBinding's role is one that the
// install ships, a Role in the binding's own namespace, or one that Kubernetes ships.
func TestEveryRoleRefOfAnInstallResolves(t *testing.T) {
	builtIn := []string{"ClusterRole/system:auth-delegator"}
	for _, dir := range []string{installDefault, installHub, installSpoke, installOneNamespace, installE2E} {
		objects := render(t, dir)
		for key, object := range objects {
			if kind, _, _ := strings.Cut(key, "/"); kind != kindRoleBinding && kind != kindClusterRoleBinding {
				continue
			}
			ref := as[rbacv1.RoleBinding](t, object).RoleRef
			role := ref.Kind + "/" + ref.Name
			if slices.Contains(builtIn, role) {
				continue
			}
			require.Contains(t, objects, role, "%s: %s", dir, key)
			if ref.Kind == kindRole {
				require.Equal(t, namespaceOf(object), namespaceOf(objects[role]), "%s: %s", dir, key)
			}
		}
	}
}

// Each manager holds the roles of what it runs, bound to its own account: manager-role, a ClusterRole and a Role of its
// namespace, its leader election and the review of its metrics' callers. The hub's manager holds manager-hub besides, a
// ClusterRole and a Role of its namespace, manager-triage in the namespace of the triage plane's servers, and in the
// installs that declare its own Spoke the grant of that Spoke's token. Neither holds anything of a collector's.
func TestEachManagerHoldsWhatItsInstallGivesIt(t *testing.T) {
	everyMode := func(prefix string) []string {
		return []string{"ClusterRole/vexplain-manager-role", "ClusterRole/vexplain-metrics-auth-role",
			"Role/" + prefix + "leader-election-role", "Role/" + prefix + "manager-role"}
	}
	hubRoles := append(everyMode("vexplain-hub-"), "ClusterRole/vexplain-hub-manager-hub", "Role/vexplain-hub-manager-hub",
		"Role/vexplain-manager-triage")
	withOwnSpoke := append(slices.Clone(hubRoles), "Role/vexplain-hub-own-token")
	spokeRoles := everyMode("vexplain-")
	hub := rbacv1.Subject{Kind: kindServiceAccount, Name: hubManager, Namespace: hubNamespace}
	spoke := rbacv1.Subject{Kind: kindServiceAccount, Name: spokeManager, Namespace: spokeNamespace}
	for dir, want := range map[string]map[rbacv1.Subject][]string{
		installDefault: {hub: withOwnSpoke, spoke: spokeRoles},
		installE2E:     {hub: withOwnSpoke, spoke: spokeRoles},
		installHub:     {hub: hubRoles},
		installSpoke:   {spoke: spokeRoles},
	} {
		objects := render(t, dir)
		bound := map[rbacv1.Subject][]string{}
		for key, object := range objects {
			if kind, _, _ := strings.Cut(key, "/"); kind != kindRoleBinding && kind != kindClusterRoleBinding {
				continue
			}
			binding := as[rbacv1.RoleBinding](t, object)
			for _, subject := range []rbacv1.Subject{hub, spoke} {
				if slices.Contains(binding.Subjects, subject) {
					bound[subject] = append(bound[subject], binding.RoleRef.Kind+"/"+binding.RoleRef.Name)
				}
			}
		}
		for subject := range want {
			slices.Sort(want[subject])
			slices.Sort(bound[subject])
		}
		require.Equal(t, want, bound, dir)
	}
}

// installsWithCollectors are the installs whose collectors' permissions the tests check: the four of a release and of
// the end-to-end suite, and the two in which an admin names the namespaces.
var installsWithCollectors = []string{installDefault, installE2E, installHub, installSpoke, installOneNamespace,
	installOwnNamespaces}

// vexplain gives a collector no permission, so the install binds those of each built-in collector: to the account of
// its name, in the namespace of the manager that deploys it, the roles of its name. The vulnerabilities collector reads
// nothing of the Kubernetes API, so its account is bound to nothing. The scanner has a Role of its name, and the
// ClusterRole on the teams' pull secrets only where the hub watches its own cluster, whose pods alone it reads. Another
// hub ships that ClusterRole, and binds it to nobody.
func TestEachInstallBringsThePermissionsOfItsCollectors(t *testing.T) {
	for _, dir := range installsWithCollectors {
		objects := render(t, dir)
		want := map[rbacv1.Subject][]string{}
		for _, name := range kinds(objects, "Collector") {
			if name == collectorVulnerabilities {
				continue
			}
			manager := spokeManager
			if as[configv1beta1.Collector](t, objects["Collector/"+name]).Spec.Role == configv1beta1.CollectorRoleHub {
				manager = hubManager
			}
			full := collectorPrefix + name
			namespace := namespaceOf(objects[kindServiceAccount+"/"+manager])
			require.Contains(t, objects, kindServiceAccount+"/"+full, dir)
			require.Equal(t, namespace, namespaceOf(objects[kindServiceAccount+"/"+full]), "%s: %s", dir, name)
			bindings := []string{kindClusterRoleBinding + "/" + full + " to " + kindClusterRole + "/" + full}
			if name == collectorScanner {
				bindings = nil
				if len(kinds(objects, "Spoke")) > 0 {
					bindings = append(bindings,
						kindClusterRoleBinding+"/"+scannerPullSecrets+" to "+kindClusterRole+"/"+scannerPullSecrets)
				}
				bindings = append(bindings, kindRoleBinding+"/"+full+" to "+kindRole+"/"+full)
				require.Equal(t, namespace, namespaceOf(objects[kindRoleBinding+"/"+full]), dir)
				require.Contains(t, objects, kindClusterRole+"/"+scannerPullSecrets, dir)
			}
			want[rbacv1.Subject{Kind: kindServiceAccount, Name: full, Namespace: namespace}] = bindings
		}

		bound := map[rbacv1.Subject][]string{}
		for _, kind := range []string{kindClusterRoleBinding, kindRoleBinding} {
			for _, name := range kinds(objects, kind) {
				binding := as[rbacv1.RoleBinding](t, objects[kind+"/"+name])
				for _, subject := range binding.Subjects {
					if strings.HasPrefix(subject.Name, collectorPrefix) {
						bound[subject] = append(bound[subject],
							kind+"/"+name+" to "+binding.RoleRef.Kind+"/"+binding.RoleRef.Name)
					}
				}
			}
		}
		require.Equal(t, want, bound, dir)
	}
}

// Pull secrets lie in the teams' namespaces, and only the scanner needs them, for the pods of the hub's own cluster: no
// other ClusterRoleBinding of an install leads to a rule on Secrets. A spoke's install, which runs no scanner, has none
// that does, and neither has a hub that doesn't watch its own cluster. The scanner's binding names its account alone.
// None leads to an aggregated ClusterRole either, whose rules another ClusterRole could extend.
func TestOnlyTheScannerReadsSecretsOfOtherNamespaces(t *testing.T) {
	for _, dir := range installsWithCollectors {
		objects := render(t, dir)
		var reads []string
		for _, name := range kinds(objects, kindClusterRoleBinding) {
			ref := as[rbacv1.ClusterRoleBinding](t, objects[kindClusterRoleBinding+"/"+name]).RoleRef
			if ref.Name == "system:auth-delegator" {
				// Kubernetes ships it, and it reviews tokens and access alone.
				continue
			}
			require.Contains(t, objects, kindClusterRole+"/"+ref.Name, "%s: %s", dir, name)
			role := as[rbacv1.ClusterRole](t, objects[kindClusterRole+"/"+ref.Name])
			require.Nil(t, role.AggregationRule, "%s: %s", dir, name)
			if slices.ContainsFunc(role.Rules, func(rule rbacv1.PolicyRule) bool {
				return (slices.Contains(rule.APIGroups, "") || slices.Contains(rule.APIGroups, rbacv1.APIGroupAll)) &&
					(slices.Contains(rule.Resources, "secrets") || slices.Contains(rule.Resources, rbacv1.ResourceAll))
			}) {
				reads = append(reads, name)
			}
		}
		if dir == installSpoke || dir == installHub {
			require.Empty(t, reads, dir)
			continue
		}
		require.Equal(t, []string{scannerPullSecrets}, reads, dir)
		binding := as[rbacv1.ClusterRoleBinding](t, objects[kindClusterRoleBinding+"/"+scannerPullSecrets])
		require.Equal(t, []rbacv1.Subject{{Kind: kindServiceAccount, Name: collectorPrefix + collectorScanner,
			Namespace: namespaceOf(objects[kindServiceAccount+"/"+hubManager])}}, binding.Subjects, dir)
	}
}

// Each install puts every part that it runs in the part's own namespace, which it ships. Beside the parts it holds only
// the permissions of one part's account in another part's namespace: the hub's manager's on the token of its own Spoke
// and on the certificates of the triage plane's servers, and vexplain-mcp's on the ConfigMaps of the instructions.
func TestTheDefaultInstallPutsEachSideInItsNamespace(t *testing.T) {
	scoped := clusterScoped(t, render(t, installDefault))
	namespaces := map[string]string{partHub: hubNamespace, partSpoke: spokeNamespace, partTriage: triageNamespace,
		"vexplain-hub-own-token": spokeNamespace, managerTriage: triageNamespace,
		mcpInstructions: hubNamespace}
	for dir, want := range map[string]struct{ parts, grants []string }{
		installDefault: {[]string{partHub, partSpoke, partTriage},
			[]string{"vexplain-hub-own-token", managerTriage, mcpInstructions}},
		installHub:   {[]string{partHub, partTriage}, []string{managerTriage, mcpInstructions}},
		installSpoke: {[]string{partSpoke}, nil},
	} {
		objects := render(t, dir)
		left := map[string]string{}
		for key, object := range objects {
			if kind, _, _ := strings.Cut(key, "/"); !scoped[kind] {
				left[key] = namespaceOf(object)
			}
		}
		var shipped []string
		for _, part := range want.parts {
			shipped = append(shipped, namespaces[part])
			for key, object := range render(t, part) {
				if kind, _, _ := strings.Cut(key, "/"); scoped[kind] {
					continue
				}
				require.Equal(t, namespaces[part], namespaceOf(object), "%s: %s", part, key)
				require.Equal(t, namespaces[part], left[key], "%s: %s", dir, key)
				delete(left, key)
			}
		}
		require.ElementsMatch(t, shipped, kinds(objects, kindNamespace), dir)
		grants := map[string]string{}
		for _, name := range want.grants {
			grants[kindRole+"/"+name], grants[kindRoleBinding+"/"+name] = namespaces[name], namespaces[name]
		}
		require.Equal(t, grants, left, dir)
	}
}

// The default install declares the hub's own cluster as a Spoke, under the name that the cluster's OperatorConfig gives
// it, local, and reached in its own cluster with the token of vexplain-hub, the account that the spoke's part ships. An
// adopter who names the cluster patches both, as the guide shows. The hub's install and a spoke's declare no Spoke.
func TestTheDefaultInstallDeclaresTheHubsOwnSpoke(t *testing.T) {
	for dir, cluster := range map[string]string{installDefault: "local", installNamedCluster: "cluster-a"} {
		objects := render(t, dir)
		require.Equal(t, []string{cluster}, kinds(objects, "Spoke"), dir)
		require.Equal(t, []string{"default"}, kinds(objects, "OperatorConfig"), dir)
		config := as[configv1beta1.OperatorConfig](t, objects["OperatorConfig/default"])
		require.Equal(t, cluster, *config.Spec.ClusterName, dir)

		spoke := as[configv1beta1.Spoke](t, objects["Spoke/"+cluster])
		require.Equal(t, configv1beta1.ServiceAccountReference{Namespace: spokeNamespace, Name: hubName},
			spoke.Spec.InCluster.ServiceAccountRef, dir)
		require.Empty(t, spoke.Spec.CredentialsSecretRef.Name, dir)
		require.Empty(t, spoke.Spec.Labels, dir)
		require.Equal(t, spokeNamespace, namespaceOf(objects["ServiceAccount/"+hubName]), dir)
	}
	for _, dir := range []string{installHub, installSpoke} {
		require.Empty(t, kinds(render(t, dir), "Spoke"), dir)
	}
}

// tokenGrants returns the RoleBindings of an install that let the account create the token of vexplain-hub.
func tokenGrants(t *testing.T, objects map[string]map[string]any, account rbacv1.Subject) []string {
	t.Helper()
	var grants []string
	for _, name := range kinds(objects, kindRoleBinding) {
		binding := as[rbacv1.RoleBinding](t, objects[kindRoleBinding+"/"+name])
		if binding.RoleRef.Kind != kindRole || !slices.Contains(binding.Subjects, account) {
			continue
		}
		for _, rule := range as[rbacv1.Role](t, objects[kindRole+"/"+binding.RoleRef.Name]).Rules {
			if slices.Contains(rule.Resources, "serviceaccounts/token") && slices.Contains(rule.ResourceNames, hubName) {
				grants = append(grants, name)
			}
		}
	}
	return grants
}

// The hub's manager reaches its own cluster with the token of vexplain-hub, which it requests there itself: in the
// default install, a Role beside that account grants the creation of that one token and nothing else, and binds it to
// the hub's manager alone. Neither the hub's install nor a spoke's grants it, and manager-role never does, since a
// spoke's manager holds that role.
func TestOnlyTheDefaultInstallGrantsTheHubItsOwnSpokesToken(t *testing.T) {
	account := rbacv1.Subject{Kind: kindServiceAccount, Name: hubManager, Namespace: hubNamespace}
	objects := render(t, installDefault)
	grants := tokenGrants(t, objects, account)
	require.Len(t, grants, 1)
	binding := as[rbacv1.RoleBinding](t, objects[kindRoleBinding+"/"+grants[0]])
	require.Equal(t, spokeNamespace, binding.Namespace)
	require.Equal(t, []rbacv1.Subject{account}, binding.Subjects)
	role := as[rbacv1.Role](t, objects[kindRole+"/"+binding.RoleRef.Name])
	require.Equal(t, spokeNamespace, role.Namespace)
	require.Equal(t, []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"serviceaccounts/token"},
		ResourceNames: []string{hubName}, Verbs: []string{verbCreate}}}, role.Rules)

	for _, dir := range []string{installHub, installSpoke} {
		require.Empty(t, tokenGrants(t, render(t, dir), account), dir)
	}
	for name, role := range rolesIn(t, "role.yaml") {
		for _, rule := range role.Rules {
			require.NotContains(t, rule.Resources, "serviceaccounts/token", name)
		}
	}
}

// An adopter may put all parts in one namespace, as the guide shows. Everything namespaced is there, the hub's own
// Spoke and every binding name the accounts there, each manager's Deployment and metrics Service select its own pods
// alone, and no network policy selects both managers, so that each part's admits its own manager alone.
func TestOneSharedNamespaceRendersAConsistentInstall(t *testing.T) {
	objects := render(t, installOneNamespace)
	scoped := clusterScoped(t, objects)
	for key, object := range objects {
		if kind, _, _ := strings.Cut(key, "/"); !scoped[kind] {
			require.Equal(t, sharedNamespace, namespaceOf(object), key)
		}
	}
	require.Equal(t, []string{sharedNamespace}, kinds(objects, kindNamespace))

	spoke := as[configv1beta1.Spoke](t, objects["Spoke/local"])
	require.Equal(t, configv1beta1.ServiceAccountReference{Namespace: sharedNamespace, Name: hubName},
		spoke.Spec.InCluster.ServiceAccountRef)
	require.Len(t, tokenGrants(t, objects,
		rbacv1.Subject{Kind: kindServiceAccount, Name: hubManager, Namespace: sharedNamespace}), 1)
	for key, object := range objects {
		if kind, _, _ := strings.Cut(key, "/"); kind != kindRoleBinding && kind != kindClusterRoleBinding {
			continue
		}
		for _, subject := range as[rbacv1.RoleBinding](t, object).Subjects {
			if subject.Kind == kindServiceAccount {
				require.Equal(t, sharedNamespace, subject.Namespace, key)
			}
		}
	}

	pods := map[string]labels.Set{}
	for _, name := range []string{hubManager, spokeManager} {
		pods[name] = as[appsv1.Deployment](t, objects["Deployment/"+name]).Spec.Template.Labels
	}
	selects := func(selector *metav1.LabelSelector) []string {
		s, err := metav1.LabelSelectorAsSelector(selector)
		require.NoError(t, err)
		var selected []string
		for name, pod := range pods {
			if s.Matches(pod) {
				selected = append(selected, name)
			}
		}
		return selected
	}
	for _, name := range []string{hubManager, spokeManager} {
		deployment := as[appsv1.Deployment](t, objects["Deployment/"+name])
		require.Equal(t, []string{name}, selects(deployment.Spec.Selector), name)
		service := as[corev1.Service](t, objects["Service/"+name+"-metrics-service"])
		require.Equal(t, []string{name}, selects(&metav1.LabelSelector{MatchLabels: service.Spec.Selector}), name)
	}
	for _, name := range kinds(objects, "NetworkPolicy") {
		policy := as[networkingv1.NetworkPolicy](t, objects["NetworkPolicy/"+name])
		require.LessOrEqual(t, len(selects(&policy.Spec.PodSelector)), 1, name)
		for _, rule := range policy.Spec.Ingress {
			for _, peer := range rule.From {
				if peer.PodSelector != nil {
					require.LessOrEqual(t, len(selects(peer.PodSelector)), 1, name)
				}
			}
		}
	}
	for policy, manager := range map[string]string{
		"vexplain-hub-allow-manager-to-collectors": hubManager, "vexplain-allow-manager-to-collectors": spokeManager,
	} {
		from := as[networkingv1.NetworkPolicy](t, objects["NetworkPolicy/"+policy]).Spec.Ingress[0].From[0]
		require.Equal(t, []string{manager}, selects(from.PodSelector), policy)
	}
	for policy, manager := range map[string]string{
		"vexplain-hub-allow-metrics-traffic": hubManager, "vexplain-allow-metrics-traffic": spokeManager,
	} {
		spec := as[networkingv1.NetworkPolicy](t, objects["NetworkPolicy/"+policy]).Spec
		require.Equal(t, []string{manager}, selects(&spec.PodSelector), policy)
	}
}

// valuesOf returns every string in a part of a rendered object. It leaves out the key name itself and resourceNames,
// since an account is called vexplain-hub as the hub's namespace is, but no key that only ends in name, such as the
// label kubernetes.io/metadata.name of a namespace.
func valuesOf(part any) []string {
	var values []string
	switch part := part.(type) {
	case string:
		values = append(values, part)
	case []any:
		for _, item := range part {
			values = append(values, valuesOf(item)...)
		}
	case map[string]any:
		for key, value := range part {
			if key != "name" && key != "resourceNames" {
				values = append(values, valuesOf(value)...)
			}
		}
	}
	return values
}

// overlayForOneNamespace writes the overlay of installOneNamespace anew, over the install in config/<install> and over
// an admin's own objects, with the components of config in it. It returns the overlay's directory as render takes it.
func overlayForOneNamespace(t *testing.T, install, admins string, components ...string) string {
	t.Helper()
	config, err := filepath.Abs(filepath.Join("..", "..", "config"))
	require.NoError(t, err)
	// kustomize resolves links, and takes no absolute path of a directory.
	overlay, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	relative := func(from, to string) string {
		path, err := filepath.Rel(from, to)
		require.NoError(t, err)
		return path
	}

	tested, err := os.ReadFile(filepath.Join(config, installOneNamespace, "kustomization.yaml"))
	require.NoError(t, err)
	var kustomization map[string]any
	require.NoError(t, yaml.Unmarshal(tested, &kustomization))
	kustomization["resources"] = []string{relative(overlay, filepath.Join(config, install)), "admins.yaml"}
	for i, component := range components {
		components[i] = relative(overlay, filepath.Join(config, component))
	}
	kustomization["components"] = components
	raw, err := yaml.Marshal(kustomization)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(overlay, "kustomization.yaml"), raw, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(overlay, "admins.yaml"), []byte(admins), 0o600))
	return relative(config, overlay)
}

// An admin may name every namespace, or put all parts in one. No default name is left behind then, wherever it stands
// in a value, such as in an address or a flag; a longer name that holds one, such as an account's, is another name. A
// binding that kept one would give its rights to whoever gets a namespace of that name and creates the account there.
// That holds too for an admin who adds the component that lets vexplain-mcp act for people in the overlay for one
// namespace itself, where the component runs before the overlay moves vexplain-mcp.
func TestAnInstallOfOtherNamespacesNamesNoDefaultOne(t *testing.T) {
	for dir, own := range map[string][]string{
		installOneNamespace:  {sharedNamespace},
		installOwnNamespaces: {"security-hub", "security-spoke", "security-triage"},
		overlayForOneNamespace(t, installDefault, "", "components/mcp-acts-for-people"): {sharedNamespace},
	} {
		objects := render(t, dir)
		require.Equal(t, own, kinds(objects, kindNamespace), dir)
		for key, object := range objects {
			for _, value := range valuesOf(object) {
				for _, namespace := range []string{hubNamespace, triageNamespace, spokeNamespace} {
					require.NotRegexp(t, `(^|[^a-z0-9-])`+namespace+`($|[^a-z0-9-])`, value, "%s: %s", dir, key)
				}
			}
		}
	}
}

// The overlay for one namespace sets the accounts of vexplain's own bindings alone. An admin's bindings beside them,
// one for a group and one for an account of another namespace, keep their subjects.
func TestTheOverlayForOneNamespaceLeavesAnAdminsBindingsAlone(t *testing.T) {
	const bindings = `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: soc-readers}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: vexplain-hub-soc-reader}
subjects:
- {kind: Group, name: "idp:soc", apiGroup: rbac.authorization.k8s.io}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: grafana}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: vexplain-hub-dashboard-reader}
subjects:
- {kind: ServiceAccount, name: grafana, namespace: monitoring}
`
	admins := map[string]rbacv1.Subject{
		"ClusterRoleBinding/soc-readers": {Kind: rbacv1.GroupKind, Name: "idp:soc", APIGroup: rbacv1.GroupName},
		"RoleBinding/grafana":            {Kind: kindServiceAccount, Name: "grafana", Namespace: "monitoring"},
	}
	objects := render(t, overlayForOneNamespace(t, installHub, bindings))
	for key, subject := range admins {
		require.Contains(t, objects, key)
		require.Equal(t, []rbacv1.Subject{subject}, as[rbacv1.RoleBinding](t, objects[key]).Subjects, key)
	}
	for key, object := range objects {
		kind, _, _ := strings.Cut(key, "/")
		if _, admin := admins[key]; admin || (kind != kindRoleBinding && kind != kindClusterRoleBinding) {
			continue
		}
		for _, subject := range as[rbacv1.RoleBinding](t, object).Subjects {
			if subject.Kind == kindServiceAccount {
				require.Equal(t, sharedNamespace, subject.Namespace, key)
			}
		}
	}
}

// A hub without the agent leaves out the triage plane's part and the component that connects it. It then runs none of
// the servers, and its manager hands out no case and writes them no certificate. What people need to write
// Investigations and Verdicts, and the policy that records who did, is the hub's and stays.
func TestAHubWithoutTheAgentKeepsWhatPeopleNeed(t *testing.T) {
	objects := render(t, installWithoutAgent)
	for key := range objects {
		_, name, _ := strings.Cut(key, "/")
		for _, server := range []string{mcpName, agentName, advisoriesName} {
			require.False(t, strings.HasPrefix(name, server), "%s is there", key)
		}
	}
	require.Empty(t, kinds(objects, "MCPServer"))
	for _, arg := range managerArgs(t, objects, hubManager) {
		for _, flag := range []string{"--triage-namespace", "--mcp-url", "--agent-url"} {
			require.NotContains(t, arg, flag)
		}
	}
	for _, key := range []string{"ClusterRole/vexplain-soc-investigator", "ClusterRole/vexplain-soc-decider",
		kindAdmissionPolicy + "/vexplain-author", kindAdmissionPolicyBinding + "/vexplain-author"} {
		require.Contains(t, objects, key)
	}
}

// A spoke runs no scanner, and the hub reads what it copies from there: its manager holds no read of Secrets outside
// the operator's namespace and no write of Jobs, which a spoke never needs. It serves its metrics, and shields the
// collectors' API, as the hub's manager does.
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
	for dir, manager := range map[string]string{installSpoke: spokeManager, installHub: hubManager} {
		objects := render(t, dir)
		prefix := strings.TrimSuffix(manager, "controller-manager")
		require.Contains(t, objects, "Service/"+manager+"-metrics-service", dir)
		require.Contains(t, objects, "NetworkPolicy/"+prefix+"allow-manager-to-collectors", dir)
		require.Contains(t, managerArgs(t, objects, manager), "--metrics-bind-address=:8443", dir)
	}
}

// What a collector may do is what its file in the install says, and nothing else limits it. So this holds it: the
// collectors that watch the Kubernetes API list and watch objects alone, and no subresource, such as nodes/proxy, which
// reaches the kubelet. The scanner's roles are held as a whole. The design promises that it can get a Secret of another
// namespace by its name and no more: with list or watch, it could read every Secret of the cluster at once. Only
// vexplain-scanner-pull-secrets gives it that, so that an admin can leave it out. Its other role is a Role of its own
// namespace, and allows there all that this one allows, so that the images that run there are scanned without it too.
func TestTheInstallLetsNoCollectorDoMoreThanItNeeds(t *testing.T) {
	objects := render(t, installDefault)
	for _, name := range kinds(objects, "Collector") {
		if name == collectorScanner || name == collectorVulnerabilities {
			continue
		}
		rules := as[rbacv1.ClusterRole](t, objects[kindClusterRole+"/"+collectorPrefix+name]).Rules
		require.NotEmpty(t, rules, name)
		for _, rule := range rules {
			require.Equal(t, cacheVerbs, rule.Verbs, name)
			for _, resource := range rule.Resources {
				require.False(t, strings.ContainsAny(resource, "/*"), "%s: %s", name, resource)
			}
		}
	}

	const secrets, serviceAccounts = "secrets", "serviceaccounts"
	scanner := collectorPrefix + collectorScanner
	core := []string{""}
	pullSecrets := as[rbacv1.ClusterRole](t, objects[kindClusterRole+"/"+scannerPullSecrets]).Rules
	require.Equal(t, []rbacv1.PolicyRule{
		{APIGroups: core, Resources: []string{"pods", secrets, serviceAccounts}, Verbs: []string{verbGet}},
	}, pullSecrets)
	require.NotContains(t, objects, kindClusterRole+"/"+scanner)
	require.Equal(t, hubNamespace, namespaceOf(objects[kindRole+"/"+scanner]))
	own := as[rbacv1.Role](t, objects[kindRole+"/"+scanner]).Rules
	for _, rule := range pullSecrets {
		for _, resource := range rule.Resources {
			require.Subset(t, verbsOn(own, "", resource), rule.Verbs, resource)
		}
	}
	require.Equal(t, []rbacv1.PolicyRule{
		{APIGroups: []string{"batch"}, Resources: []string{"jobs"},
			Verbs: []string{verbCreate, verbGet, verbList, verbDelete}},
		{APIGroups: core, Resources: []string{secrets}, Verbs: []string{verbCreate, verbGet}},
		{APIGroups: core, Resources: []string{"pods"}, Verbs: []string{verbGet, verbList}},
		{APIGroups: core, Resources: []string{"pods/log"}, Verbs: []string{verbGet}},
		{APIGroups: core, Resources: []string{serviceAccounts}, Verbs: []string{verbGet}},
	}, own)
}

// No part of an install may write a role or a binding, or even read one: whoever installs a collector binds its
// permissions, and vexplain grants nobody anything. A rule on every API group would reach them too. Nor is a role of an
// install aggregated, since anybody who may write a ClusterRole could extend it.
func TestNothingOfAnInstallWritesRolesOrBindings(t *testing.T) {
	for _, dir := range []string{installDefault, installE2E, installHub, installSpoke} {
		for key, object := range render(t, dir) {
			if kind, _, _ := strings.Cut(key, "/"); kind != kindClusterRole && kind != kindRole {
				continue
			}
			role := as[rbacv1.ClusterRole](t, object)
			require.Nil(t, role.AggregationRule, "%s: %s", dir, key)
			for _, rule := range role.Rules {
				require.NotContains(t, rule.APIGroups, rbacv1.GroupName, "%s: %s", dir, key)
				require.NotContains(t, rule.APIGroups, rbacv1.APIGroupAll, "%s: %s", dir, key)
			}
		}
	}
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

// The installs ship the CRDs of the config and triage groups alone, and no Rule or Playbook: rules and playbooks belong
// to use cases, which no install ships yet.
func TestTheInstallShipsOnlyTheConfigAndTriageGroups(t *testing.T) {
	for _, dir := range []string{installDefault, installHub, installSpoke} {
		for key, object := range render(t, dir) {
			kind, _, _ := strings.Cut(key, "/")
			require.NotContains(t, []string{"Rule", "Playbook"}, kind, "%s: %s", dir, key)
			if kind == kindCRD {
				require.Contains(t, []string{"config.vexplain.bedag.ch", "triage.vexplain.bedag.ch"},
					as[apiextensionsv1.CustomResourceDefinition](t, object).Spec.Group, "%s: %s", dir, key)
			}
		}
	}
}

// Each kind has one version: v1beta1 for what people build on, and v1alpha1 for the preview's kinds.
func TestEachKindHasOneVersion(t *testing.T) {
	const alpha, beta = "v1alpha1", "v1beta1"
	objects := render(t, installDefault)
	got := map[string]string{}
	for _, name := range kinds(objects, kindCRD) {
		versions := as[apiextensionsv1.CustomResourceDefinition](t, objects[kindCRD+"/"+name]).Spec.Versions
		require.Len(t, versions, 1, name)
		require.True(t, versions[0].Served && versions[0].Storage, name)
		got[name] = versions[0].Name
	}
	require.Equal(t, map[string]string{
		"rules." + groupConfig: beta, "playbooks." + groupConfig: beta, "operatorconfigs." + groupConfig: beta,
		"spokes." + groupConfig: beta, "collectors." + groupConfig: beta, "collectorruntimeconfigs." + groupConfig: beta,
		"agentprofiles." + groupConfig: alpha, "modelconfigs." + groupConfig: alpha, "mcpservers." + groupConfig: alpha,
		"investigations." + groupTriage: alpha, "assessments." + groupTriage: alpha, "verdicts." + groupTriage: alpha,
	}, got)
}

// The AgentProfile controller runs in the hub's manager, so manager-hub holds its rules on the profiles, which it
// creates the default of and whose status it writes. manager-role holds none of them, so a spoke's manager, which binds
// that role alone, holds none either.
func TestOnlyTheHubsRoleHoldsTheAgentProfileController(t *testing.T) {
	roles := managerRoles(t)
	require.Contains(t, roles, clusterRoleHub)
	require.Contains(t, roles, "Role/manager-hub")
	hubRules := roles[clusterRoleHub].Rules
	require.Equal(t, []string{verbCreate, verbGet, verbList, verbWatch}, verbsOn(hubRules, groupConfig, "agentprofiles"))
	require.Equal(t, []string{verbUpdate}, verbsOn(hubRules, groupConfig, "agentprofiles/status"))

	for name, role := range roles {
		if name == clusterRoleHub || name == "Role/manager-hub" {
			continue
		}
		for _, resource := range []string{"agentprofiles", "agentprofiles/status"} {
			require.Empty(t, verbsOn(role.Rules, groupConfig, resource), "%s: %s", name, resource)
		}
	}
}

// The hub's manager reads the ConfigMaps of the AgentProfiles' instructions in its own namespace, and writes none
// there. The rule is manager-hub's, which a spoke's install doesn't bind, and no other rule of manager-role and
// manager-hub reaches a ConfigMap. In the namespace of the triage plane's servers, manager-triage lets it publish its
// authority's certificate in one ConfigMap for the servers' callers, and write the servers' certificates: it creates
// ConfigMaps and Secrets, which no rule can limit to a name, reads and updates these four by name, and may do nothing
// else there.
func TestTheManagersRoleKeepsOnlyTheAuthoritysBundleAmongTheConfigMaps(t *testing.T) {
	var rules []rbacv1.PolicyRule
	for name, role := range managerRoles(t) {
		for _, rule := range role.Rules {
			if slices.Contains(rule.Resources, configMaps) {
				require.Equal(t, "Role/manager-hub", name)
				rules = append(rules, rule)
			}
		}
	}
	require.Equal(t, []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{configMaps}, Verbs: readVerbs}},
		rules)

	triage := rolesIn(t, triageAccessFile)["Role/manager-triage"]
	require.Equal(t, triageNamespace, triage.Namespace)
	certificates := make([]string, 0, len(setup.TriageServing))
	for _, serving := range setup.TriageServing {
		certificates = append(certificates, serving.Service+"-tls")
	}
	slices.Sort(certificates)
	// controller-gen writes the two rules on creating as one.
	require.ElementsMatch(t, []rbacv1.PolicyRule{
		{APIGroups: []string{""}, Resources: []string{configMaps, "secrets"}, Verbs: []string{verbCreate}},
		{APIGroups: []string{""}, Resources: []string{"secrets"}, ResourceNames: certificates,
			Verbs: []string{verbGet, verbUpdate}},
		{APIGroups: []string{""}, Resources: []string{configMaps}, ResourceNames: []string{cabundle.ConfigMap},
			Verbs: []string{verbGet, verbUpdate}},
	}, triage.Rules)
	// A spoke's install grants nobody anything on a ConfigMap of its own namespace but the leader's election.
	for key, object := range render(t, installSpoke) {
		if kind, _, _ := strings.Cut(key, "/"); kind != kindRole || key == "Role/vexplain-leader-election-role" {
			continue
		}
		require.Empty(t, verbsOn(as[rbacv1.Role](t, object).Rules, "", configMaps), key)
	}
}

const (
	// mcpName is vexplain-mcp's Deployment, Service, ServiceAccount and roles, with the install's prefix.
	mcpName = "vexplain-mcp"
	// actsForPeople is the ClusterRole and the binding of the component that lets vexplain-mcp act for people.
	actsForPeople = "vexplain-mcp-acts-for-people"
	// investigations and verdicts are the resources that people write through vexplain-mcp.
	investigations = "investigations"
	verdicts       = "verdicts"
	// configMaps is the resource of the ConfigMaps.
	configMaps = "configmaps"
	// triageAccessFile has the roles of one part's account in another's namespace, relative to config/rbac as rolesIn
	// reads it: manager-triage and mcp-instructions.
	triageAccessFile = "triage-access/role.yaml"
)

// cacheVerbs are what a cache needs of a kind: it lists and watches, and a read from it sends no get.
var cacheVerbs = []string{verbList, verbWatch}

// What vexplain-mcp uses, by API group and resource. Cluster-wide: it reviews its callers' tokens and asks what a
// person may read, gets the Assessment of a call, and lists Assessments and Verdicts for a person, from the API server
// itself, reads the Playbooks, Rules, Spokes, AgentProfiles, Investigations, MCPServers and the
// OperatorConfig from its cache, keeps the MCPServers' status, lists a case's Results in the hub API server, reads
// the hub's evidence, its rows without the fields that a type withholds, and the collectors' heartbeats there, and
// writes and lists the ledger there. In the hub's namespace: the ConfigMaps of the instructions, and in its own: the
// Secrets of the MCP servers' headers, both from its cache. It runs one replica without leader election, so it holds no
// lease.
var (
	mcpGrants = map[string][]string{
		"authentication.k8s.io/tokenreviews": {verbCreate},
		resourceSARs:                         {verbCreate},
		groupConfig + "/agentprofiles":       cacheVerbs,
		groupConfig + "/mcpservers":          cacheVerbs,
		groupConfig + "/mcpservers/status":   {verbUpdate},
		groupConfig + "/operatorconfigs":     cacheVerbs,
		groupConfig + "/playbooks":           cacheVerbs,
		groupConfig + "/rules":               cacheVerbs,
		groupConfig + "/spokes":              cacheVerbs,
		groupHub + "/" + heartbeats:          {verbGet, verbList, verbWatch},
		groupHub + "/" + evidenceRows:        {verbGet, verbList},
		groupHub + "/" + hubEvidences:        cacheVerbs,
		groupHub + "/" + ledgerEntries:       {verbCreate, verbList},
		groupHub + "/results":                {verbList},
		groupTriage + "/assessments":         {verbGet, verbList},
		groupTriage + "/investigations":      cacheVerbs,
		groupTriage + "/verdicts":            {verbGet, verbList},
	}
	// mcpNamespacedGrants are by namespace.
	mcpNamespacedGrants = map[string]map[string][]string{
		hubNamespace:    {"/" + configMaps: cacheVerbs},
		triageNamespace: {resourceSecrets: cacheVerbs},
	}
)

// vexplain-mcp holds what its code reads and writes, and nothing else: no write of a kind that an admin or the triage
// controller owns, and no rule that names a resource by a wildcard.
func TestTheMCPRoleHoldsWhatVexplainMCPUses(t *testing.T) {
	roles := rolesIn(t, filepath.Join("..", "mcp", "role.yaml"))
	require.Len(t, roles, 2)
	every := func(rbacv1.PolicyRule) bool { return true }
	require.Equal(t, mcpGrants, grantsOf(roles["ClusterRole/mcp"].Rules, every))
	instructions := rolesIn(t, triageAccessFile)["Role/mcp-instructions"]
	require.Equal(t, mcpNamespacedGrants, map[string]map[string][]string{
		roles["Role/mcp"].Namespace: grantsOf(roles["Role/mcp"].Rules, every),
		instructions.Namespace:      grantsOf(instructions.Rules, every),
	})

	// The markers of vexplain-mcp's packages are in neither of the manager's roles. The hub's manager reviews its own
	// tokens, before one goes to an External runner's audience.
	for name, role := range managerRoles(t) {
		if name == clusterRoleHub {
			require.Equal(t, []string{verbCreate}, verbsOn(role.Rules, "authentication.k8s.io", "tokenreviews"), name)
		} else {
			require.Empty(t, verbsOn(role.Rules, "authentication.k8s.io", "tokenreviews"), name)
		}
		// The hub's manager alone reads the MCPServers, for the metrics.
		if name == clusterRoleHub {
			require.ElementsMatch(t, []string{verbList, "watch"}, verbsOn(role.Rules, groupConfig, "mcpservers"), name)
		} else {
			require.Empty(t, verbsOn(role.Rules, groupConfig, "mcpservers"), name)
		}
	}
}

// The installs that run the hub run vexplain-mcp too, in the triage plane's namespace, under the names that its callers
// and the manager's certificate use: one replica, behind a Service that selects its pods alone, with its own
// ServiceAccount, which holds its two roles and the one on the instructions in the hub's namespace, and no other: it
// reads ConfigMaps in the hub's namespace alone, and Secrets in its own alone. A spoke's install ships none of it.
func TestTheInstallsThatRunTheHubRunVexplainMCP(t *testing.T) {
	require.Contains(t, setup.TriageServing, setup.Serving{Service: mcpName})
	account := rbacv1.Subject{Kind: kindServiceAccount, Name: mcpName, Namespace: triageNamespace}
	for _, dir := range []string{installDefault, installHub, installE2E} {
		objects := render(t, dir)
		deployment, container := serverOf(t, objects, mcpName)
		pod := deployment.Spec.Template
		// Calls of one run are serialised in the process, so one replica, which is gone before the next one starts.
		require.EqualValues(t, 1, *deployment.Spec.Replicas, dir)
		require.Equal(t, appsv1.RecreateDeploymentStrategyType, deployment.Spec.Strategy.Type, dir)
		require.Contains(t, objects, "ServiceAccount/"+mcpName, dir)
		require.Equal(t, mcpName, pod.Spec.ServiceAccountName, dir)
		require.NotContains(t, container.Args, "--leader-elect", "%s: a lost lease would end the process", dir)
		require.Subset(t, container.Args, []string{argBindAddress, argHubNamespace, argOwnNamespace}, dir)
		require.Equal(t, hubNamespace, flagOf(t, filledArgs(t, objects, mcpName), "--operator-namespace="), dir)
		require.Equal(t, triageNamespace, flagOf(t, filledArgs(t, objects, mcpName), "--namespace="), dir)

		// It serves with the certificate that the manager issues for its Service.
		var secrets []string
		for _, volume := range pod.Spec.Volumes {
			if volume.Secret != nil {
				secrets = append(secrets, volume.Secret.SecretName)
			}
		}
		require.Equal(t, []string{mcpName + "-tls"}, secrets, dir)

		// Its Service and its Deployment select its pods and no others, and no other Service or Deployment selects them.
		require.Contains(t, objects, "Service/"+mcpName, dir)
		service := as[corev1.Service](t, objects["Service/"+mcpName])
		require.Equal(t, []corev1.ServicePort{
			{Name: portHTTPS, Port: 443, TargetPort: intstr.FromInt32(8443), Protocol: corev1.ProtocolTCP},
			{Name: portMetrics, Port: 8444, TargetPort: intstr.FromInt32(8444), Protocol: corev1.ProtocolTCP},
		}, service.Spec.Ports, dir)
		require.Equal(t, []corev1.ContainerPort{
			{Name: portHTTPS, ContainerPort: 8443, Protocol: corev1.ProtocolTCP},
			{Name: portMetrics, ContainerPort: 8444, Protocol: corev1.ProtocolTCP},
		}, container.Ports, dir)
		for key, object := range objects {
			kind, name, _ := strings.Cut(key, "/")
			switch kind {
			case kindDeployment:
				other := as[appsv1.Deployment](t, object)
				require.Equal(t, name == mcpName,
					labels.SelectorFromSet(service.Spec.Selector).Matches(labels.Set(other.Spec.Template.Labels)), "%s: %s", dir, key)
				require.Equal(t, name == mcpName,
					labels.SelectorFromSet(other.Spec.Selector.MatchLabels).Matches(labels.Set(pod.Labels)), "%s: %s", dir, key)
			case kindService:
				other := as[corev1.Service](t, object)
				require.Equal(t, name == mcpName,
					labels.SelectorFromSet(other.Spec.Selector).Matches(labels.Set(pod.Labels)), "%s: %s", dir, key)
			}
		}

		// Two rules: the port that asks for a token is open to all, and the metrics port to labelled namespaces.
		require.Contains(t, objects, "NetworkPolicy/vexplain-allow-callers-to-mcp", dir)
		policy := as[networkingv1.NetworkPolicy](t, objects["NetworkPolicy/vexplain-allow-callers-to-mcp"])
		require.Equal(t, pod.Labels, policy.Spec.PodSelector.MatchLabels, dir)
		require.Empty(t, policy.Spec.PodSelector.MatchExpressions, dir)
		require.Equal(t, []networkingv1.PolicyType{networkingv1.PolicyTypeIngress}, policy.Spec.PolicyTypes, dir)
		require.Len(t, policy.Spec.Ingress, 2, dir)
		require.Empty(t, policy.Spec.Ingress[0].From, dir)
		require.Len(t, policy.Spec.Ingress[0].Ports, 1, dir)
		require.Equal(t, intstr.FromInt32(8443), *policy.Spec.Ingress[0].Ports[0].Port, dir)
		requireMetricsRule(t, policy.Spec.Ingress[1], dir)

		require.True(t, *pod.Spec.SecurityContext.RunAsNonRoot, dir)
		require.Equal(t, corev1.SeccompProfileTypeRuntimeDefault, pod.Spec.SecurityContext.SeccompProfile.Type, dir)
		sc := container.SecurityContext
		require.False(t, *sc.AllowPrivilegeEscalation, dir)
		require.True(t, *sc.ReadOnlyRootFilesystem, dir)
		require.Equal(t, []corev1.Capability{"ALL"}, sc.Capabilities.Drop, dir)

		var bound []string
		namespaced := map[string]map[string][]string{}
		for key, object := range objects {
			if kind, _, _ := strings.Cut(key, "/"); kind != kindRoleBinding && kind != kindClusterRoleBinding {
				continue
			}
			binding := as[rbacv1.RoleBinding](t, object)
			if !slices.Contains(binding.Subjects, account) {
				continue
			}
			require.Equal(t, []rbacv1.Subject{account}, binding.Subjects, "%s: %s", dir, key)
			role := binding.RoleRef.Kind + "/" + binding.RoleRef.Name
			require.Contains(t, objects, role, "%s: %s binds a role that the install doesn't ship", dir, key)
			bound = append(bound, role)
			if binding.Namespace != "" {
				namespaced[binding.Namespace] = grantsOf(as[rbacv1.ClusterRole](t, objects[role]).Rules,
					func(rbacv1.PolicyRule) bool { return true })
			}
		}
		require.Equal(t, mcpNamespacedGrants, namespaced, dir)
		// The end-to-end suite's install adds the component that lets it act for people; no other install binds it.
		want := []string{"ClusterRole/" + mcpName, "Role/" + mcpName, "Role/vexplain-mcp-instructions"}
		if dir == installE2E {
			want = append(want, kindClusterRole+"/"+actsForPeople)
		}
		slices.Sort(bound)
		slices.Sort(want)
		require.Equal(t, want, bound, dir)
		require.Equal(t, mcpGrants,
			grantsOf(as[rbacv1.ClusterRole](t, objects["ClusterRole/"+mcpName]).Rules, func(rbacv1.PolicyRule) bool { return true }), dir)
	}
	// A spoke ships nothing of it: no object under its name, none that carries its label, and none that selects it.
	for key, object := range render(t, installSpoke) {
		_, name, _ := strings.Cut(key, "/")
		require.False(t, strings.HasPrefix(name, mcpName), "a spoke ships %s", key)
		raw, err := yaml.Marshal(object)
		require.NoError(t, err)
		require.NotContains(t, string(raw), "app.kubernetes.io/component: mcp", "a spoke ships %s", key)
	}
}

// Every install of the hub records who wrote an Investigation or a Verdict, through one admission policy and its
// binding. The policy does nothing when the binding names another, and nothing says so, so the binding names the policy
// by the name that the install's prefix gives it. A spoke runs no triage plane, and its cluster may be older than the
// policy's kind, so its install ships neither.
func TestEveryHubInstallBindsTheAuthorPolicy(t *testing.T) {
	for _, dir := range []string{installDefault, installHub, installE2E, installOneNamespace, installNamedCluster} {
		objects := render(t, dir)
		policies, bindings := kinds(objects, kindAdmissionPolicy), kinds(objects, kindAdmissionPolicyBinding)
		require.Equal(t, []string{"vexplain-author"}, policies, dir)
		require.Len(t, bindings, 1, dir)
		binding := as[admissionregistrationv1.MutatingAdmissionPolicyBinding](t,
			objects[kindAdmissionPolicyBinding+"/"+bindings[0]])
		require.Equal(t, policies[0], binding.Spec.PolicyName, dir)
	}
	spoke := render(t, installSpoke)
	require.Empty(t, kinds(spoke, kindAdmissionPolicy))
	require.Empty(t, kinds(spoke, kindAdmissionPolicyBinding))
}

// The people's roles for writing ship with every install of the hub, under the install's prefix: an investigator
// starts, stops and reads Investigations, a decider records, takes back and reads Verdicts, and neither holds more of
// the triage group or anything else. A spoke's install ships neither.
func TestTheHubInstallsShipThePeoplesRoles(t *testing.T) {
	triage := []string{groupTriage}
	want := map[string][]rbacv1.PolicyRule{
		"vexplain-soc-investigator": {{APIGroups: triage, Resources: []string{investigations},
			Verbs: []string{verbCreate, verbPatch, verbGet, verbList, verbWatch}}},
		"vexplain-soc-decider": {{APIGroups: triage, Resources: []string{verdicts},
			Verbs: []string{verbCreate, verbDelete, verbGet, verbList, verbWatch}}},
	}
	for _, dir := range []string{installDefault, installHub, installE2E, installOneNamespace, installNamedCluster} {
		objects := render(t, dir)
		for name, rules := range want {
			require.Contains(t, objects, kindClusterRole+"/"+name, dir)
			require.Equal(t, rules, as[rbacv1.ClusterRole](t, objects[kindClusterRole+"/"+name]).Rules, "%s: %s", dir, name)
		}
	}
	spoke := render(t, installSpoke)
	for name := range want {
		require.NotContains(t, spoke, kindClusterRole+"/"+name)
	}
}

// The sample of the SOC's bindings binds the three roles that a hub's install ships for people, under the install's
// names: the investigator's in the namespace of the Investigations, the others for the cluster.
func TestTheSampleOfTheSOCsBindingsBindsTheInstallsRoles(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "config", "samples", "rbac_v1_soc_bindings.yaml"))
	require.NoError(t, err)
	hub, bound := render(t, installHub), map[string]string{}
	for doc := range strings.SplitSeq(string(raw), "\n---\n") {
		var binding rbacv1.RoleBinding
		require.NoError(t, yaml.UnmarshalStrict([]byte(doc), &binding))
		require.Equal(t, binding.Kind == kindRoleBinding, binding.Namespace != "", binding.Name)
		require.Contains(t, hub, binding.RoleRef.Kind+"/"+binding.RoleRef.Name)
		bound[binding.RoleRef.Name] = binding.Kind
	}
	require.Equal(t, map[string]string{"vexplain-hub-soc-reader": kindClusterRoleBinding,
		"vexplain-soc-investigator": kindRoleBinding, "vexplain-soc-decider": kindClusterRoleBinding}, bound)

	// It grants rights, so no apply of the samples makes it.
	raw, err = os.ReadFile(filepath.Join("..", "..", "config", "samples", "kustomization.yaml"))
	require.NoError(t, err)
	var samples struct {
		Resources []string `json:"resources"`
	}
	require.NoError(t, yaml.Unmarshal(raw, &samples))
	require.NotEmpty(t, samples.Resources)
	require.NotContains(t, samples.Resources, "rbac_v1_soc_bindings.yaml")
}

// A sample Secret under the name that the guide has people create would replace their model's key with a placeholder.
func TestNoApplyOfTheSamplesWritesASecret(t *testing.T) {
	objects := render(t, "samples")
	require.NotEmpty(t, objects)
	for key := range objects {
		require.False(t, strings.HasPrefix(key, "Secret/"), "the samples apply %s", key)
	}
}

// actsForPeopleFile is the component's ClusterRole, relative to config/rbac as rolesIn reads it.
const actsForPeopleFile = "../components/mcp-acts-for-people/clusterrole.yaml"

// vexplain-mcp writes Investigations and Verdicts only in a person's name. A right of its own would serve a request
// that names nobody, so a mistake in its check would fail open: no role bound to its account, the component's
// included, grants a write of either kind. The
// component's own role holds the impersonation of a person or a ServiceAccount for the four requests alone.
func TestNoRoleOfVexplainMCPWritesTriageKinds(t *testing.T) {
	writes := []string{verbCreate, verbUpdate, verbPatch, verbDelete, "deletecollection", "*"}
	requireNoWrite := func(where string, rules []rbacv1.PolicyRule) {
		for _, rule := range rules {
			if !slices.Contains(rule.APIGroups, groupTriage) && !slices.Contains(rule.APIGroups, "*") {
				continue
			}
			for _, resource := range []string{investigations, verdicts, "*"} {
				if slices.Contains(rule.Resources, resource) {
					for _, verb := range rule.Verbs {
						require.NotContains(t, writes, verb, "%s: %s on %s", where, verb, resource)
					}
				}
			}
		}
	}

	objects := render(t, installE2E)
	account := rbacv1.Subject{Kind: kindServiceAccount, Name: mcpName, Namespace: triageNamespace}
	var bound []string
	for key, object := range objects {
		if kind, _, _ := strings.Cut(key, "/"); kind != kindRoleBinding && kind != kindClusterRoleBinding {
			continue
		}
		if binding := as[rbacv1.RoleBinding](t, object); slices.Contains(binding.Subjects, account) {
			role := binding.RoleRef.Kind + "/" + binding.RoleRef.Name
			require.Contains(t, objects, role, key)
			requireNoWrite(role, as[rbacv1.ClusterRole](t, objects[role]).Rules)
			bound = append(bound, role)
		}
	}
	require.Contains(t, bound, kindClusterRole+"/"+actsForPeople)
	component := rolesIn(t, actsForPeopleFile)
	require.Len(t, component, 1)
	triage := []string{groupTriage}
	require.Equal(t, []rbacv1.PolicyRule{
		{APIGroups: []string{"authentication.k8s.io"}, Resources: []string{"users", "groups"},
			Verbs: []string{"impersonate:user-info"}},
		{APIGroups: []string{"authentication.k8s.io"}, Resources: []string{"serviceaccounts"},
			Verbs: []string{"impersonate:serviceaccount"}},
		{APIGroups: triage, Resources: []string{investigations}, Verbs: []string{
			"impersonate-on:user-info:create", "impersonate-on:user-info:patch",
			"impersonate-on:serviceaccount:create", "impersonate-on:serviceaccount:patch"}},
		{APIGroups: triage, Resources: []string{verdicts}, Verbs: []string{
			"impersonate-on:user-info:create", "impersonate-on:user-info:delete",
			"impersonate-on:serviceaccount:create", "impersonate-on:serviceaccount:delete"}},
	}, component[kindClusterRole+"/"+actsForPeople].Rules)
}

// advisoriesName is the advisories server's Deployment, Service and ServiceAccount, with the install's prefix.
const advisoriesName = "vexplain-advisories"

// The installs that run the hub run the advisories server beside vexplain-mcp, under the name that the manager's
// certificate is for. The server reads the internet, so it holds nothing of the cluster: its pods mount no token, and
// no binding names its ServiceAccount. It asks its callers for nothing, so its port is open to vexplain-mcp's pods
// alone, and out of its pods go name lookups and HTTPS to addresses that are no private network's. vexplain-mcp
// reaches it as the MCPServer advisories, which names no bundle and no header: vexplain-mcp reads the bundle of the
// authority that signed the server's certificate from the ConfigMap that the manager publishes. A spoke's install
// ships none of it.
func TestTheInstallsThatRunTheHubRunTheAdvisoriesServer(t *testing.T) {
	require.Contains(t, setup.TriageServing, setup.Serving{Service: advisoriesName})
	for _, dir := range []string{installDefault, installHub, installE2E} {
		objects := render(t, dir)
		deployment, container := serverOf(t, objects, advisoriesName)
		pod := deployment.Spec.Template
		require.Equal(t, []string{argBindAddress, "--tls-cert-file=/etc/vexplain/tls/tls.crt",
			"--tls-private-key-file=/etc/vexplain/tls/tls.key"}, container.Args, dir)
		require.Len(t, pod.Spec.Volumes, 1, dir)
		require.Equal(t, advisoriesName+"-tls", pod.Spec.Volumes[0].Secret.SecretName, dir)

		// No token, and no right: the account is bound to nothing.
		require.Equal(t, advisoriesName, pod.Spec.ServiceAccountName, dir)
		require.False(t, *pod.Spec.AutomountServiceAccountToken, dir)
		require.Contains(t, objects, "ServiceAccount/"+advisoriesName, dir)
		require.False(t, *as[corev1.ServiceAccount](t, objects["ServiceAccount/"+advisoriesName]).AutomountServiceAccountToken, dir)
		for key, object := range objects {
			if kind, _, _ := strings.Cut(key, "/"); kind == kindRoleBinding || kind == kindClusterRoleBinding {
				for _, subject := range as[rbacv1.RoleBinding](t, object).Subjects {
					require.NotEqual(t, advisoriesName, subject.Name, "%s: %s", dir, key)
				}
			}
		}

		// It runs as restricted as vexplain-mcp, whose security contexts the test of its install pins.
		mcpDeployment, mcp := serverOf(t, objects, mcpName)
		mcpPod := mcpDeployment.Spec.Template
		require.Equal(t, mcpPod.Spec.SecurityContext, pod.Spec.SecurityContext, dir)
		require.Equal(t, mcp.SecurityContext, container.SecurityContext, dir)

		// Its Service selects its pods, and vexplain-mcp's selects none of them, which that test checks too.
		require.Contains(t, objects, "Service/"+advisoriesName, dir)
		service := as[corev1.Service](t, objects["Service/"+advisoriesName])
		require.Equal(t, []corev1.ServicePort{{Name: portHTTPS, Port: 443, TargetPort: intstr.FromInt32(8443),
			Protocol: corev1.ProtocolTCP}}, service.Spec.Ports, dir)
		require.True(t, labels.SelectorFromSet(service.Spec.Selector).Matches(labels.Set(pod.Labels)), dir)

		// In: vexplain-mcp's pods alone, on the server's port. Out: name lookups, and HTTPS to no private address.
		require.Contains(t, objects, "NetworkPolicy/vexplain-allow-mcp-to-advisories", dir)
		policy := as[networkingv1.NetworkPolicy](t, objects["NetworkPolicy/vexplain-allow-mcp-to-advisories"])
		require.Equal(t, pod.Labels, policy.Spec.PodSelector.MatchLabels, dir)
		require.ElementsMatch(t, []networkingv1.PolicyType{networkingv1.PolicyTypeIngress, networkingv1.PolicyTypeEgress},
			policy.Spec.PolicyTypes, dir)
		require.Len(t, policy.Spec.Ingress, 1, dir)
		require.Len(t, policy.Spec.Ingress[0].From, 1, dir)
		from := policy.Spec.Ingress[0].From[0]
		require.Nil(t, from.NamespaceSelector, dir)
		require.Nil(t, from.IPBlock, dir)
		require.True(t, labels.SelectorFromSet(from.PodSelector.MatchLabels).Matches(labels.Set(mcpPod.Labels)), dir)
		require.False(t, labels.SelectorFromSet(from.PodSelector.MatchLabels).Matches(labels.Set(pod.Labels)), dir)
		require.Len(t, policy.Spec.Ingress[0].Ports, 1, dir)
		require.Equal(t, intstr.FromInt32(8443), *policy.Spec.Ingress[0].Ports[0].Port, dir)
		require.Len(t, policy.Spec.Egress, 2, dir)
		for _, port := range policy.Spec.Egress[0].Ports {
			require.Equal(t, intstr.FromInt32(53), *port.Port, dir)
		}
		require.Len(t, policy.Spec.Egress[1].Ports, 1, dir)
		require.Equal(t, intstr.FromInt32(443), *policy.Spec.Egress[1].Ports[0].Port, dir)
		var closed []string
		for _, to := range policy.Spec.Egress[1].To {
			require.NotNil(t, to.IPBlock, dir)
			closed = append(closed, to.IPBlock.Except...)
		}
		// The ranges that the server refuses to connect to, and those of IPv4 again behind the NAT64 prefix.
		require.Subset(t, closed, []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
			"169.254.0.0/16", "127.0.0.0/8", "0.0.0.0/8", "198.18.0.0/15", "240.0.0.0/4", "fc00::/7", "fe80::/10",
			"fec0::/10", "64:ff9b::a00:0/104", "64:ff9b::ac10:0/108", "64:ff9b::c0a8:0/112", "64:ff9b::6440:0/106",
			"64:ff9b::a9fe:0/112", "64:ff9b::7f00:0/104", "64:ff9b::/104", "64:ff9b::c612:0/111",
			"64:ff9b::f000:0/100"}, dir)

		// The MCPServer keeps its own name, which the agent's tool carries, and names the server's Service, as the test
		// of its address pins.
		require.Equal(t, []string{"advisories"}, kinds(objects, "MCPServer"), dir)
		spec, _ := objects["MCPServer/advisories"]["spec"].(map[string]any)
		require.Equal(t, []any{"fetch"}, spec["toolNames"], dir)
		require.Equal(t, []any{map[string]any{"tool": "fetch", "argument": "url"}}, spec["addressArguments"], dir)
		require.NotContains(t, spec, "caBundle", dir)
		require.NotContains(t, spec, "headersFrom", dir)

		// vexplain-mcp reads the authority's bundle from the ConfigMap that the manager publishes, under its key.
		require.Contains(t, mcp.Args, "--authority-bundle-file=/etc/vexplain/ca/"+cabundle.Key, dir)
		require.Contains(t, mcp.VolumeMounts, corev1.VolumeMount{Name: "ca", MountPath: "/etc/vexplain/ca", ReadOnly: true}, dir)
		require.Contains(t, mcpPod.Spec.Volumes, corev1.Volume{Name: "ca", VolumeSource: corev1.VolumeSource{
			ConfigMap: &corev1.ConfigMapVolumeSource{LocalObjectReference: corev1.LocalObjectReference{Name: cabundle.ConfigMap}}}}, dir)
	}
	// A spoke ships nothing of it: no object under its name, none that carries its label, and no MCPServer.
	spoke := render(t, installSpoke)
	require.Empty(t, kinds(spoke, "MCPServer"))
	for key, object := range spoke {
		_, name, _ := strings.Cut(key, "/")
		require.False(t, strings.HasPrefix(name, advisoriesName), "a spoke ships %s", key)
		raw, err := yaml.Marshal(object)
		require.NoError(t, err)
		require.NotContains(t, string(raw), "app.kubernetes.io/component: advisories", "a spoke ships %s", key)
	}
}

// vexplain-mcp calls the advisories server, in its own namespace, by the bare name of its Service, which the server's
// certificate names: the MCPServer holds the same address in whatever namespace the two run.
func TestTheAdvisoriesURLHoldsNoNamespace(t *testing.T) {
	for _, dir := range []string{installDefault, installHub, installOneNamespace} {
		spec, _ := render(t, dir)["MCPServer/advisories"]["spec"].(map[string]any)
		require.Equal(t, "https://"+advisoriesName+"/mcp", spec["url"], dir)
	}
}

// requireMetricsRule checks the rule of a server's network policy that opens its metrics port to the namespaces that a
// scraper runs in, and to nothing else.
func requireMetricsRule(t *testing.T, rule networkingv1.NetworkPolicyIngressRule, dir string) {
	t.Helper()
	require.Equal(t, []networkingv1.NetworkPolicyPeer{{NamespaceSelector: &metav1.LabelSelector{
		MatchLabels: map[string]string{"metrics": "enabled"}}}}, rule.From, dir)
	require.Len(t, rule.Ports, 1, dir)
	require.Equal(t, intstr.FromInt32(8444), *rule.Ports[0].Port, dir)
}

// agentName is vexplain-agent's Deployment, Service, ServiceAccount and roles, with the install's prefix.
const agentName = "vexplain-agent"

// What vexplain-agent uses, by API group and resource. Cluster-wide: it reviews the manager's token, reads the
// ModelConfigs from its cache, writes their status, and files the events of a model that can't be used, which the
// events API keeps in the namespace default for a cluster-scoped object. In its own namespace: the Secrets of
// the models' keys, from its cache. It runs one replica without leader election, so it holds no lease.
var (
	agentGrants = map[string][]string{
		"authentication.k8s.io/tokenreviews": {verbCreate},
		resourceSARs:                         {verbCreate},
		groupConfig + "/modelconfigs":        cacheVerbs,
		groupConfig + "/modelconfigs/status": {verbUpdate},
		"events.k8s.io/events":               {verbCreate, verbPatch},
	}
	agentNamespacedGrants = map[string][]string{
		resourceSecrets: cacheVerbs,
	}
)

// vexplain-agent holds what its code reads and writes, and nothing else: no write of a ModelConfig's spec, no read of
// a case or of the ledger, which it reaches through vexplain-mcp alone, and no rule that names a resource by a
// wildcard. The manager holds none of its rights on Secrets or on a ModelConfig's status, so no other part reads a
// model's key or writes what the agent says of its model; the hub's manager reads the ModelConfigs themselves, which
// name a key and hold none, for the AgentProfile controller.
func TestTheAgentRoleHoldsWhatVexplainAgentUses(t *testing.T) {
	roles := rolesIn(t, filepath.Join("..", "agent", "role.yaml"))
	require.Len(t, roles, 2)
	every := func(rbacv1.PolicyRule) bool { return true }
	require.Equal(t, agentGrants, grantsOf(roles["ClusterRole/agent"].Rules, every))
	require.Equal(t, agentNamespacedGrants, grantsOf(roles["Role/agent"].Rules, every))
	require.Equal(t, triageNamespace, roles["Role/agent"].Namespace)

	for name, role := range managerRoles(t) {
		if name == clusterRoleHub {
			require.Equal(t, readVerbs, verbsOn(role.Rules, groupConfig, "modelconfigs"), name)
		} else {
			require.Empty(t, verbsOn(role.Rules, groupConfig, "modelconfigs"), name)
		}
		require.Empty(t, verbsOn(role.Rules, groupConfig, "modelconfigs/status"), name)
	}
}

// The installs that run the hub run vexplain-agent too, beside vexplain-mcp, under the name that the manager's
// certificate is for: one replica, behind a Service that selects its pods alone, with its own ServiceAccount, which
// holds its two roles and no other. It trusts vexplain's authority for vexplain-mcp, which alone gets its token, and
// its port is open to the hub's manager's pods alone, from the hub's namespace. A spoke's install ships none of it.
func TestTheInstallsThatRunTheHubRunVexplainAgent(t *testing.T) {
	require.Contains(t, setup.TriageServing, setup.Serving{Service: agentName})
	account := rbacv1.Subject{Kind: kindServiceAccount, Name: agentName, Namespace: triageNamespace}
	for _, dir := range []string{installDefault, installHub, installE2E} {
		objects := render(t, dir)
		deployment, container := serverOf(t, objects, agentName)
		pod := deployment.Spec.Template
		// Its tasks are in its memory, so one replica, which is gone before the next one starts.
		require.EqualValues(t, 1, *deployment.Spec.Replicas, dir)
		require.Equal(t, appsv1.RecreateDeploymentStrategyType, deployment.Spec.Strategy.Type, dir)
		require.Contains(t, objects, "ServiceAccount/"+agentName, dir)
		require.Equal(t, agentName, pod.Spec.ServiceAccountName, dir)
		require.NotContains(t, container.Args, "--leader-elect", "%s: a lost lease would end the process", dir)
		require.Equal(t, hubNamespace, flagOf(t, filledArgs(t, objects, agentName), "--operator-namespace="), dir)
		require.Equal(t, triageNamespace, flagOf(t, filledArgs(t, objects, agentName), "--namespace="), dir)
		require.Subset(t, container.Args, []string{argBindAddress, argHubNamespace, argOwnNamespace,
			"--authority-bundle-file=/etc/vexplain/ca/" + cabundle.Key,
			"--mcp-url=https://" + mcpName + ".$(POD_NAMESPACE).svc/mcp"}, dir)

		// It serves with the certificate that the manager issues for its Service, trusts the bundle that the manager
		// publishes, and calls vexplain-mcp with a token for that audience alone.
		var secrets []string
		var tokens []corev1.ServiceAccountTokenProjection
		for _, volume := range pod.Spec.Volumes {
			switch {
			case volume.Secret != nil:
				secrets = append(secrets, volume.Secret.SecretName)
			case volume.Projected != nil:
				for _, source := range volume.Projected.Sources {
					require.NotNil(t, source.ServiceAccountToken, dir)
					tokens = append(tokens, *source.ServiceAccountToken)
				}
			}
		}
		require.Equal(t, []string{agentName + "-tls"}, secrets, dir)
		require.Equal(t, []corev1.ServiceAccountTokenProjection{{Audience: mcpName, ExpirationSeconds: ptr.To[int64](3600),
			Path: "token"}}, tokens, dir)
		require.Contains(t, container.Args, "--mcp-token-file=/var/run/secrets/vexplain/mcp/token", dir)
		require.Contains(t, pod.Spec.Volumes, corev1.Volume{Name: "ca", VolumeSource: corev1.VolumeSource{
			ConfigMap: &corev1.ConfigMapVolumeSource{LocalObjectReference: corev1.LocalObjectReference{Name: cabundle.ConfigMap}}}}, dir)

		// Its Service and its Deployment select its pods and no others, and no other Service or Deployment selects them.
		require.Contains(t, objects, "Service/"+agentName, dir)
		service := as[corev1.Service](t, objects["Service/"+agentName])
		require.Equal(t, []corev1.ServicePort{
			{Name: portHTTPS, Port: 443, TargetPort: intstr.FromInt32(8443), Protocol: corev1.ProtocolTCP},
			{Name: portMetrics, Port: 8444, TargetPort: intstr.FromInt32(8444), Protocol: corev1.ProtocolTCP},
		}, service.Spec.Ports, dir)
		require.Equal(t, []corev1.ContainerPort{
			{Name: portHTTPS, ContainerPort: 8443, Protocol: corev1.ProtocolTCP},
			{Name: portMetrics, ContainerPort: 8444, Protocol: corev1.ProtocolTCP},
		}, container.Ports, dir)
		for key, object := range objects {
			kind, name, _ := strings.Cut(key, "/")
			switch kind {
			case kindDeployment:
				other := as[appsv1.Deployment](t, object)
				require.Equal(t, name == agentName,
					labels.SelectorFromSet(service.Spec.Selector).Matches(labels.Set(other.Spec.Template.Labels)), "%s: %s", dir, key)
				require.Equal(t, name == agentName,
					labels.SelectorFromSet(other.Spec.Selector.MatchLabels).Matches(labels.Set(pod.Labels)), "%s: %s", dir, key)
			case kindService:
				other := as[corev1.Service](t, object)
				require.Equal(t, name == agentName,
					labels.SelectorFromSet(other.Spec.Selector).Matches(labels.Set(pod.Labels)), "%s: %s", dir, key)
			}
		}

		// The hub's manager's pods alone reach its port: one entry names both their namespace and their labels, since
		// two would let in every pod of that namespace.
		require.Contains(t, objects, "NetworkPolicy/vexplain-allow-manager-to-agent", dir)
		policy := as[networkingv1.NetworkPolicy](t, objects["NetworkPolicy/vexplain-allow-manager-to-agent"])
		require.Equal(t, pod.Labels, policy.Spec.PodSelector.MatchLabels, dir)
		require.Equal(t, []networkingv1.PolicyType{networkingv1.PolicyTypeIngress}, policy.Spec.PolicyTypes, dir)
		require.Len(t, policy.Spec.Ingress, 2, dir)
		require.Len(t, policy.Spec.Ingress[0].From, 1, dir)
		from := policy.Spec.Ingress[0].From[0]
		require.Equal(t, &metav1.LabelSelector{MatchLabels: map[string]string{corev1.LabelMetadataName: hubNamespace}},
			from.NamespaceSelector, dir)
		require.NotNil(t, from.PodSelector, dir)
		require.Nil(t, from.IPBlock, dir)
		for key, object := range objects {
			if kind, name, _ := strings.Cut(key, "/"); kind == kindDeployment {
				other := as[appsv1.Deployment](t, object)
				require.Equal(t, name == hubManager,
					labels.SelectorFromSet(from.PodSelector.MatchLabels).Matches(labels.Set(other.Spec.Template.Labels)),
					"%s: %s", dir, key)
			}
		}
		require.Len(t, policy.Spec.Ingress[0].Ports, 1, dir)
		require.Equal(t, intstr.FromInt32(8443), *policy.Spec.Ingress[0].Ports[0].Port, dir)
		// The metrics port is the scrapers' alone, so the A2A port stays the manager's.
		requireMetricsRule(t, policy.Spec.Ingress[1], dir)

		// It runs as restricted as vexplain-mcp, whose security contexts the test of its install pins.
		mcpDeployment, mcp := serverOf(t, objects, mcpName)
		require.Equal(t, mcpDeployment.Spec.Template.Spec.SecurityContext, pod.Spec.SecurityContext, dir)
		require.Equal(t, mcp.SecurityContext, container.SecurityContext, dir)

		var bound []string
		for key, object := range objects {
			if kind, _, _ := strings.Cut(key, "/"); kind != kindRoleBinding && kind != kindClusterRoleBinding {
				continue
			}
			binding := as[rbacv1.RoleBinding](t, object)
			if !slices.Contains(binding.Subjects, account) {
				continue
			}
			require.Equal(t, []rbacv1.Subject{account}, binding.Subjects, "%s: %s", dir, key)
			role := binding.RoleRef.Kind + "/" + binding.RoleRef.Name
			require.Contains(t, objects, role, "%s: %s binds a role that the install doesn't ship", dir, key)
			bound = append(bound, role)
		}
		slices.Sort(bound)
		require.Equal(t, []string{"ClusterRole/" + agentName, "Role/" + agentName}, bound, dir)
		require.Equal(t, agentGrants,
			grantsOf(as[rbacv1.ClusterRole](t, objects["ClusterRole/"+agentName]).Rules, func(rbacv1.PolicyRule) bool { return true }), dir)
	}
	// A spoke ships nothing of it: no object under its name, and none that carries its label.
	for key, object := range render(t, installSpoke) {
		_, name, _ := strings.Cut(key, "/")
		require.False(t, strings.HasPrefix(name, agentName), "a spoke ships %s", key)
		raw, err := yaml.Marshal(object)
		require.NoError(t, err)
		require.NotContains(t, string(raw), "app.kubernetes.io/component: agent", "a spoke ships %s", key)
	}
}

// flagOf returns the value of the one argument that starts with prefix.
func flagOf(t *testing.T, args []string, prefix string) string {
	t.Helper()
	var values []string
	for _, arg := range args {
		if value, ok := strings.CutPrefix(arg, prefix); ok {
			values = append(values, value)
		}
	}
	require.Len(t, values, 1, prefix)
	return values[0]
}

// filledArgs returns the arguments of a Deployment's container as its pod gets them, with the values of its environment
// in place of the variables.
func filledArgs(t *testing.T, objects map[string]map[string]any, name string) []string {
	t.Helper()
	deployment, container := serverOf(t, objects, name)
	values := make([]string, 0, 2*len(container.Env))
	for _, env := range container.Env {
		value := env.Value
		if env.ValueFrom != nil {
			require.Equal(t, "metadata.namespace", env.ValueFrom.FieldRef.FieldPath, env.Name)
			value = deployment.Namespace
		}
		values = append(values, "$("+env.Name+")", value)
	}
	args := make([]string, 0, len(container.Args))
	for _, arg := range container.Args {
		args = append(args, strings.NewReplacer(values...).Replace(arg))
	}
	return args
}

// The manager tells a runner to read its case from vexplain-mcp at the address that vexplain-agent itself calls it at:
// the two flags --mcp-url come to one address in each install that runs the hub, though each program takes the
// namespace from a variable of its own. The manager also hands the cases of vexplain's own runner to vexplain-agent's
// Service, and is told the namespace of both: without that it writes the servers no certificate, and says nothing. A
// spoke's manager takes none of the three flags, since it hands out no case and no certificate to these servers.
func TestTheManagerAndVexplainAgentNameTheSameMCPServer(t *testing.T) {
	for dir, namespace := range map[string]string{installDefault: triageNamespace, installHub: triageNamespace,
		installE2E: triageNamespace, installOneNamespace: sharedNamespace} {
		objects := render(t, dir)
		manager := filledArgs(t, objects, hubManager)
		mcpURL := "https://" + mcpName + "." + namespace + ".svc/mcp"
		require.Equal(t, mcpURL, flagOf(t, manager, "--mcp-url="), dir)
		require.Equal(t, mcpURL, flagOf(t, filledArgs(t, objects, agentName), "--mcp-url="), dir)
		require.Equal(t, "https://"+agentName+"."+namespace+".svc", flagOf(t, manager, "--agent-url="), dir)
		require.Equal(t, namespace, flagOf(t, manager, "--triage-namespace="), dir)
	}
	for _, arg := range append(managerArgs(t, render(t, installSpoke), spokeManager),
		managerArgs(t, render(t, installDefault), spokeManager)...) {
		require.NotContains(t, arg, "--mcp-url")
		require.NotContains(t, arg, "--agent-url")
		require.NotContains(t, arg, "--triage-namespace")
	}
}

// Each manager reads and patches its own API server's APIServices to set their caBundle, and no other: manager-role
// holds the spoke's alone, and manager-hub the hub's.
func TestTheSpokesRoleHoldsNoRightOnTheHubsAPIServices(t *testing.T) {
	got := map[string][]string{}
	for name, role := range managerRoles(t) {
		for _, rule := range role.Rules {
			if slices.Contains(rule.Resources, "apiservices") {
				require.Equal(t, []string{verbGet, verbPatch}, rule.Verbs, name)
				got[name] = rule.ResourceNames
			}
		}
	}
	require.Equal(t, map[string][]string{
		"ClusterRole/manager-role": {"v1beta1.cluster.vexplain.bedag.ch"},
		"ClusterRole/manager-hub":  {"v1alpha1.fleet.vexplain.bedag.ch", "v1beta1.fleet.vexplain.bedag.ch"},
	}, got)
}

const (
	spokeServer = "vexplain-spoke-apiserver"
	hubServer   = "vexplain-hub-apiserver"
	groupSpoke  = "cluster.vexplain.bedag.ch"
	groupHub    = "fleet.vexplain.bedag.ch"
	groupConfig = "config.vexplain.bedag.ch"
	groupTriage = "triage.vexplain.bedag.ch"
	// The resources of the reports in the spoke's group.
	reports        = "resourcereports"
	clusterReports = "clusterresourcereports"
	// The resource of evidence in either group, and of the ledger in the hub's.
	spokeEvidences = "spokeevidences"
	hubEvidences   = "hubevidences"
	ledgerEntries  = "ledgerentries"
	heartbeats     = "collectorheartbeats"
	evidenceRows   = "evidencerows"
	results        = "results"
)

// renderedAPIService is the part of an APIService that the tests read, so that they need no aggregator library.
type renderedAPIService struct {
	Spec struct {
		Group, Version string
		Service        struct {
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

// Each manager's part runs its API server: the hub's part the hub's, and the spoke's part the spoke's, so the default
// install runs both, and the hub's install and a spoke's each their own alone.
func TestEachInstallRunsItsAPIServerMode(t *testing.T) {
	for dir, servers := range map[string]map[string]string{
		installDefault: {spokeServer: argSpoke, hubServer: argHub},
		installHub:     {hubServer: argHub},
		installSpoke:   {spokeServer: argSpoke},
	} {
		objects := render(t, dir)
		for name, mode := range servers {
			_, container := serverOf(t, objects, name)
			require.Contains(t, container.Args, mode, "%s: %s", dir, name)
		}
	}
	hub, spoke := setup.HubAPIServer.APIServices, setup.SpokeAPIServer.APIServices
	require.Equal(t, hub, kinds(render(t, installHub), kindAPIService))
	require.Equal(t, spoke, kinds(render(t, installSpoke), kindAPIService))
	require.ElementsMatch(t, slices.Concat(hub, spoke), kinds(render(t, installDefault), kindAPIService))
}

// SQLite takes one writer and its volume one pod, so each server runs one pod that is replaced only after the old one
// is gone, on a claim that holds the store, under the restricted pod security standard.
func TestTheAPIServersRunOneReplicaThatRecreates(t *testing.T) {
	for dir, servers := range map[string][]string{
		installDefault: {spokeServer, hubServer}, installHub: {hubServer}, installSpoke: {spokeServer},
	} {
		objects := render(t, dir)
		for _, name := range servers {
			deployment, container := serverOf(t, objects, name)
			pod := deployment.Spec.Template.Spec
			require.EqualValues(t, 1, *deployment.Spec.Replicas, name)
			require.Equal(t, appsv1.RecreateDeploymentStrategyType, deployment.Spec.Strategy.Type, name)

			// The store, and on the hub the kept store and the rows, each a file of its own on the claim.
			paths := map[string]string{}
			for _, arg := range container.Args {
				for _, flag := range []string{"--sqlite-path", "--kept-sqlite-path", "--rows-sqlite-path"} {
					if v, ok := strings.CutPrefix(arg, flag+"="); ok {
						paths[flag] = v
					}
				}
			}
			require.NotEmpty(t, paths["--sqlite-path"], name)
			if name == hubServer {
				require.NotEmpty(t, paths["--rows-sqlite-path"], name)
				// SQLite sorts in a folder of its own choosing, and the container's root is read-only.
				var tmp string
				for _, env := range container.Env {
					if env.Name == "SQLITE_TMPDIR" {
						tmp = env.Value
					}
				}
				require.Equal(t, filepath.Dir(paths["--rows-sqlite-path"]), tmp, name)
			}
			require.Len(t, slices.Compact(slices.Sorted(maps.Values(paths))), len(paths), "%s: %v", name, paths)
			for _, path := range paths {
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
			}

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
	objects := render(t, installDefault)
	for name, want := range map[string]struct {
		memory, goMemLimit string
		args               []string
	}{
		spokeServer: {"768Mi", "600MiB",
			[]string{"--max-request-bytes=46137344", "--max-mutating-requests-inflight=2", "--max-requests-inflight=8",
				"--max-mutating-bytes-inflight=46137344"}},
		hubServer: {"1280Mi", "1000MiB",
			[]string{"--max-request-bytes=71303168", "--max-mutating-requests-inflight=4", "--max-requests-inflight=16",
				"--max-mutating-bytes-inflight=71303168"}},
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
// caBundle of its APIServices: the install has to serve and register under those names, each in its part's namespace.
// The hub's two versions have one priority, by which Kubernetes puts the beta version first.
func TestTheManagerSignsWhatTheAPIServersServe(t *testing.T) {
	objects := render(t, installDefault)
	for server, namespace := range map[*setup.APIServer]string{&setup.SpokeAPIServer: spokeNamespace, &setup.HubAPIServer: hubNamespace} {
		service := server.Service
		require.Contains(t, objects, "Service/"+service)
		require.Equal(t, namespace, namespaceOf(objects["Service/"+service]))
		for _, name := range server.APIServices {
			require.Contains(t, objects, "APIService/"+name)
			spec := as[renderedAPIService](t, objects["APIService/"+name]).Spec
			require.Equal(t, name, spec.Version+"."+spec.Group)
			require.Equal(t, service, spec.Service.Name, name)
			require.Equal(t, namespace, spec.Service.Namespace, name)
			require.EqualValues(t, 1000, spec.GroupPriorityMinimum, name)
			require.EqualValues(t, 15, spec.VersionPriority, name)
		}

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
				APIGroups: []string{groupSpoke}, Resources: []string{reports}, Verbs: readVerbs,
			}}, role.Rules, dir)
			require.Equal(t, "true", role.Labels["rbac.authorization.k8s.io/aggregate-to-view"], dir)
		}
	}
	require.Contains(t, render(t, installSpoke), "ClusterRole/vexplain-spoke-report-viewer")
}

// grantsOnTheGroups returns the verbs that rules grant on the API groups of the two servers, sorted, by group and
// resource.
func grantsOnTheGroups(rules []rbacv1.PolicyRule) map[string][]string {
	return grantsOf(rules, reachesTheGroups)
}

// grantsOf returns the verbs that the rules that keep takes grant, sorted, by group and resource.
func grantsOf(rules []rbacv1.PolicyRule, keep func(rbacv1.PolicyRule) bool) map[string][]string {
	grants := map[string][]string{}
	for _, rule := range rules {
		if !keep(rule) {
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

// recordWrites are the verbs with which the collectors' streams keep their records and heartbeats in an API server.
var recordWrites = []string{verbCreate, verbDelete, verbGet, verbList, verbUpdate, verbWatch}

// managerGrants are what the manager holds on the two servers' groups, through manager-hub: the engine reads the hub's
// evidence and keeps its results there, the streams of the hub's collectors keep their records there, the report
// builders read the results, the copiers write the copies and the workers controller deletes a cluster's, the triage
// controller watches the runs' submissions in the ledger and deletes the entries of a deleted Assessment, and the
// heartbeat writer keeps a heartbeat of each of the hub's Collectors. It holds nothing on the spoke's group: each
// Spoke's set reads its cluster's records and writes its reports with the hub's credential on that cluster, the hub's own
// included.
var managerGrants = map[string][]string{
	groupHub + "/" + hubEvidences:  recordWrites,
	groupHub + "/results":          {verbCreate, "delete", verbGet, verbList, verbUpdate, "watch"},
	groupHub + "/" + ledgerEntries: {verbDelete, verbList, verbWatch},
	groupHub + "/" + heartbeats:    recordWrites,
}

// The engine reads the evidence in the hub API server and stores its results there, the workers controller runs each
// Spoke's copier and report builder, the Rule and Playbook controllers write the status of what they compile, and the
// Spoke controller writes the status of each Spoke and keeps the hub's token for each spoke in a Secret: only the hub
// runs them, so manager-hub holds what they use. No other role of hub/role.yaml, the namespaced manager-hub included,
// grants anything on the two servers' groups.
func TestTheHubsRoleHoldsWhatTheHubsControllersUse(t *testing.T) {
	roles := rolesIn(t, filepath.Join("hub", "role.yaml"))
	require.Contains(t, roles, clusterRoleHub)
	role := roles[clusterRoleHub]
	require.Equal(t, managerGrants, grantsOnTheGroups(role.Rules))
	for _, resource := range []string{"playbooks", "rules"} {
		require.Equal(t, readVerbs, verbsOn(role.Rules, groupConfig, resource), resource)
		require.Equal(t, []string{verbGet, verbPatch, verbUpdate}, verbsOn(role.Rules, groupConfig, resource+"/status"), resource)
	}
	require.Equal(t, []string{verbGet, verbList, verbPatch, verbUpdate, verbWatch}, verbsOn(role.Rules, groupConfig, "spokes"))
	require.Equal(t, []string{verbUpdate}, verbsOn(role.Rules, groupConfig, "spokes/status"))
	// The workers controller holds each Spoke with its finalizer until it has cleaned up after the cluster.
	require.Contains(t, verbsOn(role.Rules, groupConfig, "spokes/finalizers"), verbUpdate)
	require.Contains(t, roles, "Role/manager-hub")
	require.Equal(t, []string{verbCreate, verbGet, verbUpdate}, verbsOn(roles["Role/manager-hub"].Rules, "", "secrets"))
	for name, r := range roles {
		if name != clusterRoleHub {
			require.Empty(t, grantsOnTheGroups(r.Rules), name)
		}
	}
}

// What the Collector deployer, with its scheduler, and the OperatorConfig controller use, by API group and resource:
// cluster-wide, and in the operator's namespace, where the deployer runs the collectors.
var (
	everyModeGrants = map[string][]string{
		groupConfig + "/collectors":              {verbGet, verbList, verbUpdate, verbWatch},
		groupConfig + "/collectors/status":       {verbGet, verbPatch, verbUpdate},
		groupConfig + "/collectors/finalizers":   {verbUpdate},
		groupConfig + "/collectorruntimeconfigs": {verbCreate, verbGet, verbList, verbWatch},
		groupConfig + "/operatorconfigs":         readVerbs,
		groupConfig + "/operatorconfigs/status":  {verbGet, verbPatch, verbUpdate},
		"events.k8s.io/events":                   {verbCreate, verbPatch},
	}
	everyModeNamespacedGrants = map[string][]string{
		"/pods":            readVerbs,
		resourceSecrets:    {verbCreate, verbDelete, verbGet, verbUpdate},
		"/serviceaccounts": {verbCreate, verbGet, verbList, verbUpdate, verbWatch},
		"/services":        {verbCreate, verbGet, verbList, verbUpdate, verbWatch},
		"apps/deployments": {verbCreate, verbGet, verbList, verbUpdate, verbWatch},
	}
)

// streamGrants are what the manager holds on the two servers' groups through manager-role, in every mode: the streams of
// the cluster's collectors keep their records in its spoke API server.
var streamGrants = map[string][]string{groupSpoke + "/" + spokeEvidences: recordWrites}

// Every mode runs the Collector deployer, with the collectors' streams, and the OperatorConfig controller, so
// manager-role keeps every rule that they use. It holds nothing that only the hub's controllers use: nothing on the hub's
// group, nothing but reading on Rules, Playbooks and Spokes, and no write of the reports, so that a spoke's manager,
// which binds it alone, holds no right of the hub's controllers.
func TestTheManagersRoleHoldsWhatEveryModeRunsAndNothingOfTheHub(t *testing.T) {
	roles := rolesIn(t, "role.yaml")
	require.Equal(t, streamGrants, grantsOnTheGroups(roles["ClusterRole/manager-role"].Rules))
	for name, want := range map[string]map[string][]string{
		"ClusterRole/manager-role": everyModeGrants,
		"Role/manager-role":        everyModeNamespacedGrants,
	} {
		require.Contains(t, roles, name)
		for key, verbs := range want {
			group, resource, _ := strings.Cut(key, "/")
			require.Subset(t, verbsOn(roles[name].Rules, group, resource), verbs, "%s: %s", name, key)
		}
	}
	for name, role := range roles {
		for _, rule := range role.Rules {
			require.NotContains(t, rule.APIGroups, groupHub, name)
		}
		for _, resource := range []string{"rules", "rules/status", "playbooks", "playbooks/status", "spokes",
			"spokes/status", "spokes/finalizers"} {
			require.Subset(t, readVerbs, verbsOn(role.Rules, groupConfig, resource), "%s: %s", name, resource)
		}
		for _, resource := range []string{reports, clusterReports} {
			require.Subset(t, readVerbs, verbsOn(role.Rules, groupSpoke, resource), "%s: %s", name, resource)
		}
	}
}

const dashboardRole = "ClusterRole/vexplain-hub-dashboard-reader"

// Evidence, results, the cluster-scoped reports and the ledger reach admins, who hold every right, the SOC, which an
// admin binds to a soc-reader role, and the manager, whose engine reads the hub's evidence and keeps its results, whose
// copiers write the copies, whose triage controller reads the ledger's submissions and deletes a deleted Assessment's
// entries, and whose collectors' streams keep their records: manager-hub holds managerGrants in the installs that run
// the hub, manager-role streamGrants in every install. Beside the hub, vexplain-mcp holds mcpGrants, which
// TestTheInstallsThatRunTheHubRunVexplainMCP pins. The rows reach the SOC too, and dashboards, which an
// admin binds to the dashboard-reader role that TestDashboardsReadTheBuiltInTypesButConfigSecrets pins. No other
// role of an install grants a verb on them, but the hub's reader on a spoke, which
// TestTheHubsAccessOnASpokeIsWhatTheDataPlaneLists pins. A spoke's install ships no manager-hub and no vexplain-mcp, so
// nothing there holds any of the hub's.
func TestEvidenceAndResultsAreForAdminsAndTheSOC(t *testing.T) {
	guarded := []string{spokeEvidences, hubEvidences, results, clusterReports, ledgerEntries, heartbeats, evidenceRows,
		evidenceRows + "/withheld"}
	for _, dir := range []string{installDefault, installHub, installSpoke} {
		objects := render(t, dir)
		require.Equal(t, streamGrants,
			grantsOnTheGroups(as[rbacv1.ClusterRole](t, objects["ClusterRole/vexplain-manager-role"]).Rules), dir)
		if dir == installSpoke {
			require.NotContains(t, objects, "ClusterRole/vexplain-hub-manager-hub", dir)
			require.NotContains(t, objects, "ClusterRole/"+mcpName, dir)
		} else {
			require.Contains(t, objects, "ClusterRole/vexplain-hub-manager-hub", dir)
			require.Equal(t, managerGrants,
				grantsOnTheGroups(as[rbacv1.ClusterRole](t, objects["ClusterRole/vexplain-hub-manager-hub"]).Rules), dir)
			require.Contains(t, objects, "ClusterRole/"+mcpName, dir)
		}
		for key, object := range objects {
			if kind, _, _ := strings.Cut(key, "/"); kind != kindClusterRole && kind != kindRole {
				continue
			}
			if key == "ClusterRole/vexplain-spoke-soc-reader" || key == "ClusterRole/vexplain-hub-soc-reader" ||
				key == "ClusterRole/vexplain-hub-manager-hub" || key == "ClusterRole/vexplain-manager-role" ||
				key == "ClusterRole/"+mcpName || key == "ClusterRole/vexplain-hub-reader" ||
				key == dashboardRole {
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
	socHub := as[rbacv1.ClusterRole](t, hub["ClusterRole/vexplain-hub-soc-reader"]).Rules
	for _, resource := range []string{hubEvidences, results, ledgerEntries, heartbeats} {
		require.Equal(t, readVerbs, verbsOn(socHub, groupHub, resource), resource)
	}
	// The triage kinds are read, and nothing else of that group.
	for _, resource := range []string{investigations, "assessments", verdicts} {
		require.Equal(t, readVerbs, verbsOn(socHub, groupTriage, resource), resource)
	}
	for _, rule := range socHub {
		if slices.Contains(rule.APIGroups, groupTriage) {
			require.ElementsMatch(t, []string{investigations, "assessments", verdicts}, rule.Resources)
		}
	}
	// The rows have no watch.
	require.Equal(t, []string{verbGet, verbList}, verbsOn(socHub, groupHub, evidenceRows))
	require.Equal(t, []string{verbGet}, verbsOn(socHub, groupHub, evidenceRows+"/withheld"))
	socSpoke := as[rbacv1.ClusterRole](t, spoke["ClusterRole/vexplain-spoke-soc-reader"]).Rules
	for _, resource := range []string{spokeEvidences, reports, clusterReports} {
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

// The role for dashboards reads the rows of the built-in types, by name, but those of config-secrets, and lists the
// results, and holds nothing else of the hub's groups. No binding of an install names it: an admin binds it to a
// dashboard's subject.
func TestDashboardsReadTheBuiltInTypesButConfigSecrets(t *testing.T) {
	var types []string
	for _, pattern := range []string{filepath.Join("..", "..", "sdk", "evidence", "schemas", "*.json"),
		filepath.Join("..", "..", "collectors", "*", "internal", "*", "schema", "*.json")} {
		files, err := filepath.Glob(pattern)
		require.NoError(t, err)
		for _, file := range files {
			if name := strings.TrimSuffix(filepath.Base(file), ".json"); name != "ch.bedag.vexplain.config-secrets.v1" {
				types = append(types, name)
			}
		}
	}
	slices.Sort(types)
	require.Len(t, types, 6)
	for _, dir := range []string{installDefault, installHub, installSpoke} {
		objects := render(t, dir)
		for key, object := range objects {
			if kind, _, _ := strings.Cut(key, "/"); kind == kindClusterRoleBinding || kind == "RoleBinding" {
				require.NotEqual(t, "vexplain-hub-dashboard-reader",
					as[rbacv1.ClusterRoleBinding](t, object).RoleRef.Name, "%s: %s", dir, key)
			}
		}
		if dir == installSpoke {
			require.NotContains(t, objects, dashboardRole)
			continue
		}
		require.Contains(t, objects, dashboardRole, dir)
		rules := as[rbacv1.ClusterRole](t, objects[dashboardRole]).Rules
		require.Equal(t, []rbacv1.PolicyRule{
			{APIGroups: []string{groupHub}, Resources: []string{evidenceRows}, Verbs: []string{verbList}},
			{APIGroups: []string{groupHub}, Resources: []string{evidenceRows, evidenceRows + "/withheld"},
				ResourceNames: types, Verbs: []string{verbGet}},
			{APIGroups: []string{groupHub}, Resources: []string{results}, Verbs: []string{verbList}},
		}, rules, dir)
	}
}
