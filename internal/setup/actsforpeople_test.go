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
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/yaml"

	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
)

// The people of the tests, and the names that vexplain-mcp's account and a ServiceAccount of the SOC have.
const (
	alice    = "idp:alice"
	bob      = "idp:bob"
	socGroup = "idp:soc"
	socSpace = "soc"
	// mcpUser is vexplain-mcp's account, as the component's binding names it.
	mcpUser = "system:serviceaccount:" + triageNamespace + ":" + mcpName
	// robot is a ServiceAccount of the SOC, which holds the people's roles.
	robotName = "robot"
	robot     = "system:serviceaccount:" + socSpace + ":" + robotName
	// authorKey is the annotation that the author's policy writes.
	authorKey = "triage.vexplain.bedag.ch/author"
	playbook  = "container-cves"
)

// cluster is the API server of the tests that need one, with the triage plane's CRDs and RBAC on. It starts when the
// first test needs it, and TestMain stops it.
var cluster struct {
	once  sync.Once
	env   *envtest.Environment
	admin *rest.Config
	mcp   *rest.Config
	err   error
}

func TestMain(m *testing.M) {
	code := m.Run()
	if cluster.env != nil {
		if err := cluster.env.Stop(); err != nil {
			fmt.Fprintln(os.Stderr, "stopping the API server:", err)
			code = 1
		}
	}
	os.Exit(code)
}

// assetsDirectory is where the binaries of the API server are when KUBEBUILDER_ASSETS, which `make test` sets, is not.
func assetsDirectory() string {
	if os.Getenv("KUBEBUILDER_ASSETS") != "" {
		return ""
	}
	root := filepath.Join("..", "..", "bin", "k8s")
	entries, err := os.ReadDir(root)
	if err != nil {
		return ""
	}
	for _, entry := range entries {
		if entry.IsDir() {
			return filepath.Join(root, entry.Name())
		}
	}
	return ""
}

// scheme knows the built-in kinds and the triage plane's.
var scheme = func() *runtime.Scheme {
	s := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(s); err != nil {
		panic(err)
	}
	if err := triagev1alpha1.AddToScheme(s); err != nil {
		panic(err)
	}
	return s
}()

// apiServer starts the API server once. vexplain-mcp is a user of its own there: the admin is in system:masters,
// which the plain impersonation of older clusters lets act for anybody, so a test that wrote as the admin would pass
// without the component.
func apiServer(t *testing.T) {
	t.Helper()
	cluster.once.Do(func() {
		cluster.env = &envtest.Environment{
			BinaryAssetsDirectory: assetsDirectory(),
			CRDDirectoryPaths:     []string{filepath.Join("..", "..", "config", "crd", "bases")},
			ErrorIfCRDPathMissing: true,
		}
		if cluster.admin, cluster.err = cluster.env.Start(); cluster.err != nil {
			return
		}
		user, err := cluster.env.AddUser(envtest.User{Name: mcpUser}, nil)
		if err != nil {
			cluster.err = err
			return
		}
		cluster.mcp = user.Config()
	})
	require.NoError(t, cluster.err,
		"start the API server: KUBEBUILDER_ASSETS names its binaries, which `make setup-envtest` fetches")
}

// clientOf returns a client of the config that names the user and the groups, or of the config itself without a user.
// It maps kinds with the admin's discovery, since the component lets nobody discover the API in a person's name.
func clientOf(t *testing.T, cfg *rest.Config, user string, groups ...string) client.Client {
	t.Helper()
	httpClient, err := rest.HTTPClientFor(cluster.admin)
	require.NoError(t, err)
	mapper, err := apiutil.NewDynamicRESTMapper(cluster.admin, httpClient)
	require.NoError(t, err)
	cfg = rest.CopyConfig(cfg)
	cfg.Impersonate = rest.ImpersonationConfig{UserName: user, Groups: groups}
	c, err := client.New(cfg, client.Options{Scheme: scheme, Mapper: mapper})
	require.NoError(t, err)
	return c
}

// apply creates the objects of a YAML file of config, relative to it, as the admin.
func apply(t *testing.T, admin client.Client, file string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "config", file))
	require.NoError(t, err)
	for doc := range strings.SplitSeq(string(raw), "\n---") {
		object := &unstructured.Unstructured{}
		require.NoError(t, yaml.Unmarshal([]byte(doc), &object.Object), file)
		if len(object.Object) == 0 {
			continue
		}
		require.NoError(t, admin.Create(t.Context(), object), file)
	}
}

// create creates the objects as the admin.
func create(t *testing.T, admin client.Client, objects ...client.Object) {
	t.Helper()
	for _, object := range objects {
		require.NoError(t, admin.Create(t.Context(), object))
	}
}

// investigation and verdict return objects of the kinds, which the tests write.
func investigation(namespace, name string) *triagev1alpha1.Investigation {
	return &triagev1alpha1.Investigation{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
		Spec: triagev1alpha1.InvestigationSpec{
			PlaybookRef: triagev1alpha1.PlaybookReference{Name: playbook},
			MaxCases:    50,
		},
	}
}

func verdict(name string) *triagev1alpha1.Verdict {
	return &triagev1alpha1.Verdict{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: triagev1alpha1.VerdictSpec{
			AssessmentSelector: metav1.LabelSelector{
				MatchLabels: map[string]string{triagev1alpha1.LabelPlaybook: playbook},
			},
			Outcome: triagev1alpha1.OutcomePass,
			Message: "fixed",
		},
	}
}

// merge is a merge patch.
func merge(patch string) client.Patch {
	return client.RawPatch(types.MergePatchType, []byte(patch))
}

// stop, reword and relabel are the patches of the tests: an Investigation's state, a Verdict's message, and a label.
var (
	stop    = merge(`{"spec":{"state":"Disabled"}}`)
	reword  = merge(`{"spec":{"message":"fixed upstream"}}`)
	relabel = merge(`{"metadata":{"labels":{"team":"a"}}}`)
)

// requireNotActedFor checks that the API server refused to let vexplain-mcp act for somebody in a request.
func requireNotActedFor(t *testing.T, err error, request string) {
	t.Helper()
	require.True(t, apierrors.IsForbidden(err), "%s: %v", request, err)
	require.Contains(t, err.Error(), "impersonate", request)
}

// requireGone checks that the object is not in the API server.
func requireGone(t *testing.T, admin client.Client, object client.Object) {
	t.Helper()
	err := admin.Get(t.Context(), client.ObjectKeyFromObject(object), object)
	require.True(t, apierrors.IsNotFound(err), "%s: %v", object.GetName(), err)
}

// With the component and the people's roles, vexplain-mcp starts and stops Investigations and records and takes back
// Verdicts for a person, each as a dry run and for real, and does nothing else for anybody: the person's own rights
// decide where, and the API server refuses every other request, also for an admin, and refuses system:masters, a
// ServiceAccount named with groups, and a request that names nobody. A ServiceAccount with the roles may.
func TestTheComponentActsForPeopleAlone(t *testing.T) {
	apiServer(t)
	ctx := t.Context()
	admin := clientOf(t, cluster.admin, "")
	create(t, admin,
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: socSpace}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "other"}})
	apply(t, admin, "components/mcp-acts-for-people/clusterrole.yaml")
	apply(t, admin, "components/mcp-acts-for-people/clusterrolebinding.yaml")
	apply(t, admin, "triage/people/people-roles.yaml")
	soc := []rbacv1.Subject{
		{Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: socGroup},
		{Kind: rbacv1.ServiceAccountKind, Name: robotName, Namespace: socSpace},
	}
	create(t, admin,
		&rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Namespace: socSpace, Name: "soc-investigator"}, Subjects: soc,
			RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: kindClusterRole, Name: "soc-investigator"}},
		&rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "soc-decider"}, Subjects: soc,
			RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: kindClusterRole, Name: "soc-decider"}},
		// bob may do anything in the cluster, so what vexplain-mcp refuses him is the component's limit alone.
		&rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "bob-admin"},
			Subjects: []rbacv1.Subject{{Kind: rbacv1.UserKind, APIGroup: rbacv1.GroupName, Name: bob}},
			RoleRef:  rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: kindClusterRole, Name: "cluster-admin"}})

	// The four requests, each a dry run first, for alice and for the ServiceAccount.
	for who, through := range map[string]client.Client{
		alice: clientOf(t, cluster.mcp, alice, socGroup),
		robot: clientOf(t, cluster.mcp, robot),
	} {
		name := strings.ReplaceAll(strings.TrimPrefix(who, "system:serviceaccount:"), ":", "-")
		inv, v := investigation(socSpace, name), verdict(name)
		require.NoError(t, through.Create(ctx, inv.DeepCopy(), client.DryRunAll), who)
		requireGone(t, admin, inv.DeepCopy())
		require.NoError(t, through.Create(ctx, inv.DeepCopy()), who)
		for _, dry := range []bool{true, false} {
			var opts []client.PatchOption
			if dry {
				opts = append(opts, client.DryRunAll)
			}
			require.NoError(t, through.Patch(ctx, inv.DeepCopy(), stop, opts...), who)
			got := investigation(socSpace, name)
			require.NoError(t, admin.Get(ctx, client.ObjectKeyFromObject(got), got))
			require.Equal(t, !dry, got.Spec.State != nil && *got.Spec.State == triagev1alpha1.InvestigationDisabled, who)
		}

		require.NoError(t, through.Create(ctx, v.DeepCopy(), client.DryRunAll), who)
		requireGone(t, admin, v.DeepCopy())
		require.NoError(t, through.Create(ctx, v.DeepCopy()), who)
		require.NoError(t, through.Delete(ctx, v.DeepCopy(), client.DryRunAll), who)
		require.NoError(t, admin.Get(ctx, client.ObjectKeyFromObject(v), v.DeepCopy()), who)
		require.NoError(t, through.Delete(ctx, v.DeepCopy()), who)
		requireGone(t, admin, v.DeepCopy())
	}

	// The person's own rights decide: alice may start Investigations in the SOC's namespace alone.
	err := clientOf(t, cluster.mcp, alice, socGroup).Create(ctx, investigation("other", "elsewhere"))
	require.True(t, apierrors.IsForbidden(err), err)
	require.NotContains(t, err.Error(), "impersonate")
	require.ErrorContains(t, err, alice)

	// Nothing else, for alice nor for bob, who may do anything himself.
	create(t, admin, investigation(socSpace, "kept"), verdict("kept"))
	for _, who := range []string{alice, bob} {
		through := clientOf(t, cluster.mcp, who)
		if who == alice {
			through = clientOf(t, cluster.mcp, alice, socGroup)
		}
		requireNotActedFor(t, through.Delete(ctx, investigation(socSpace, "kept")), who+": delete an Investigation")
		requireNotActedFor(t, through.Patch(ctx, verdict("kept"), reword), who+": patch a Verdict")
		requireNotActedFor(t, through.Get(ctx, client.ObjectKey{Namespace: socSpace, Name: "kept"},
			&triagev1alpha1.Investigation{}), who+": get an Investigation")
		requireNotActedFor(t, through.List(ctx, &triagev1alpha1.VerdictList{}), who+": list Verdicts")
		requireNotActedFor(t, through.Create(ctx, &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Namespace: socSpace, Name: "note"}}), who+": create a ConfigMap")
	}

	// Kubernetes refuses system:masters, groups beside a ServiceAccount, and the component grants no plain
	// impersonation, so no request goes through by those.
	requireNotActedFor(t, clientOf(t, cluster.mcp, alice, socGroup, "system:masters").Create(ctx,
		investigation(socSpace, "masters")), "system:masters")
	requireNotActedFor(t, clientOf(t, cluster.mcp, robot, socGroup).Create(ctx,
		investigation(socSpace, "robot-with-groups")), "a ServiceAccount with groups")

	// A request that names nobody runs as vexplain-mcp, which may write neither kind itself.
	nobody := clientOf(t, cluster.mcp, "")
	for _, object := range []client.Object{investigation(socSpace, "nobody"), verdict("nobody")} {
		err := nobody.Create(ctx, object)
		require.True(t, apierrors.IsForbidden(err), err)
		require.ErrorContains(t, err, mcpUser)
	}
	require.True(t, apierrors.IsForbidden(nobody.Delete(ctx, verdict("kept"))))
}

// authorOf returns the author that the API server recorded on an object.
func authorOf(t *testing.T, c client.Client, object client.Object) string {
	t.Helper()
	require.NoError(t, c.Get(t.Context(), client.ObjectKeyFromObject(object), object))
	return object.GetAnnotations()[authorKey]
}

// The API server records who wrote an Investigation or a Verdict: the person who created it, and for a Verdict whoever
// last changed what it says. A name that a request brings along is overwritten, an edit of a label or of the status
// keeps the author, and an object from before the policy reads unknown once it changes.
func TestTheAuthorIsWhoWrote(t *testing.T) {
	apiServer(t)
	ctx := t.Context()
	admin := clientOf(t, cluster.admin, "")
	// The admin writes as each person, with every right, so that the policy alone decides what is recorded.
	as := func(who string) client.Client { return clientOf(t, cluster.admin, who, "system:masters") }
	namespace := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "authors"}}
	create(t, admin, namespace)

	// These two precede the policy only in a fresh API server: under -count=2 the policy is already there.
	oldInvestigation, oldVerdict := investigation(namespace.Name, "before"), verdict("before")
	// An annotation of another's, such as kubectl's, makes the policy look the author up in a map without its key.
	oldInvestigation.Annotations = map[string]string{"kubectl.kubernetes.io/last-applied-configuration": "{}"}
	require.NoError(t, as(alice).Create(ctx, oldInvestigation))
	require.NoError(t, as(alice).Create(ctx, oldVerdict))

	apply(t, admin, "triage/people/author.yaml")
	// The API server takes a moment to load the policy: a dry run says when it has.
	require.Eventually(t, func() bool {
		probe := verdict("probe")
		return as(alice).Create(ctx, probe, client.DryRunAll) == nil && probe.Annotations[authorKey] == alice
	}, 30*time.Second, 100*time.Millisecond)

	// A forged author is overwritten on creation.
	forged := map[string]string{authorKey: bob}
	inv, v := investigation(namespace.Name, "forged"), verdict("forged")
	inv.Annotations, v.Annotations = forged, forged
	require.NoError(t, as(alice).Create(ctx, inv))
	require.NoError(t, as(alice).Create(ctx, v))
	require.Equal(t, alice, authorOf(t, admin, inv))
	require.Equal(t, alice, authorOf(t, admin, v))

	// A Verdict's author is whoever last changed what it says; a label, also with a forged author, changes nothing.
	require.NoError(t, as(bob).Patch(ctx, verdict(v.Name), reword))
	require.Equal(t, bob, authorOf(t, admin, v))
	require.NoError(t, as(alice).Patch(ctx, verdict(v.Name), relabel))
	require.Equal(t, bob, authorOf(t, admin, v))
	require.NoError(t, as(alice).Patch(ctx, verdict(v.Name),
		merge(`{"metadata":{"labels":{"team":"b"},"annotations":{"`+authorKey+`":"`+alice+`"}}}`)))
	require.Equal(t, bob, authorOf(t, admin, v))

	// An Investigation's author is who started it: neither its stop, a forged author, nor its status changes that.
	require.NoError(t, as(bob).Patch(ctx, investigation(namespace.Name, inv.Name), stop))
	require.Equal(t, alice, authorOf(t, admin, inv))
	require.NoError(t, as(bob).Status().Patch(ctx, investigation(namespace.Name, inv.Name),
		merge(`{"status":{"observedGeneration":1}}`)))
	require.Equal(t, alice, authorOf(t, admin, inv))
	require.NoError(t, as(bob).Patch(ctx, investigation(namespace.Name, inv.Name),
		merge(`{"metadata":{"annotations":{"`+authorKey+`":"`+bob+`"}}}`)))
	require.Equal(t, alice, authorOf(t, admin, inv))

	// What was written before the policy says unknown once it changes.
	require.NoError(t, as(bob).Patch(ctx, investigation(namespace.Name, oldInvestigation.Name), relabel))
	require.NoError(t, as(bob).Patch(ctx, verdict(oldVerdict.Name), relabel))
	require.Equal(t, "unknown", authorOf(t, admin, oldInvestigation))
	require.Equal(t, "unknown", authorOf(t, admin, oldVerdict))
}
