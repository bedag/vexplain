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

package config_test

import (
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/cli-utils/pkg/kstatus/status"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	hubconfig "github.com/bedag/vexplain/internal/controller/hub/config"
	"github.com/bedag/vexplain/internal/controller/hub/workers"
	"github.com/bedag/vexplain/internal/remote"
	"github.com/bedag/vexplain/internal/settings"
	"github.com/bedag/vexplain/internal/setup"
	"github.com/bedag/vexplain/internal/testenv"
)

const (
	// kubeSystemPath is the path of the kube-system namespace, which the hub reads for a spoke's identity, and
	// operatorConfigPath the path of the OperatorConfig, which it reads for the name that the spoke gives its cluster.
	kubeSystemPath     = "/api/v1/namespaces/kube-system"
	operatorConfigPath = "/apis/config.vexplain.bedag.ch/v1alpha1/operatorconfigs/default"
)

// answerCheck answers what the check of a spoke reads, as the spoke's API server would, and reports whether r asked for
// it: the kube-system namespace, with the UID uid, and the OperatorConfig, which names the cluster.
func answerCheck(w http.ResponseWriter, r *http.Request, uid, cluster string) bool {
	switch r.URL.Path {
	case kubeSystemPath:
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"kind":"Namespace","apiVersion":"v1","metadata":{"name":"kube-system","uid":%q}}`, uid)
	case operatorConfigPath:
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"kind":"OperatorConfig","apiVersion":"config.vexplain.bedag.ch/v1alpha1",`+
			`"metadata":{"name":"default"},"spec":{"clusterName":%q}}`, cluster)
	default:
		return false
	}
	return true
}

// The suite's manager runs the hub's Spoke controller, and these specs connect it to a spoke: a second API server,
// where the hub's ServiceAccount may read the namespaces and renew its own token, as the spoke's install grants it. The
// hub's own API server has that account too, so a Secret can point the hub at another cluster that accepts its token.
var _ = Describe("Spoke controller", Ordered, func() {
	var (
		spokeCfg *rest.Config
		spokeK8s client.Client
		spokeID  string
	)

	BeforeAll(func() {
		spokeCfg = testenv.StartAPIServer()
		var err error
		spokeK8s, err = client.New(spokeCfg, client.Options{Scheme: k8sClient.Scheme()})
		Expect(err).NotTo(HaveOccurred())
		Expect(spokeK8s.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: operatorNamespace}})).To(Succeed())
		for _, c := range []client.Client{spokeK8s, k8sClient} {
			Expect(testenv.GrantHub(ctx, c, operatorNamespace)).To(Succeed())
		}
		spokeID, err = settings.ClusterID(ctx, spokeK8s)
		Expect(err).NotTo(HaveOccurred())
	})

	// tokenOf returns a token of the hub's ServiceAccount in the cluster of c that lives 10 minutes, as an admin creates
	// the first one.
	tokenOf := func(c client.Client) string {
		GinkgoHelper()
		token, err := testenv.Token(ctx, c, operatorNamespace, testenv.HubAccount, 600)
		Expect(err).NotTo(HaveOccurred())
		return token
	}

	// credentials is what an admin puts into the admin's Secret of a spoke.
	credentials := func(server string, ca []byte, token string) map[string][]byte {
		return map[string][]byte{remote.ServerKey: []byte(server), remote.CAKey: ca, remote.TokenKey: []byte(token)}
	}

	// nameCluster has the cluster that c writes name itself so, in its OperatorConfig, as a spoke's install names its
	// cluster for its Spoke: the hub copies a spoke only under the name that the spoke gives itself.
	nameCluster := func(c client.Client, name string) {
		GinkgoHelper()
		obj := &configv1alpha1.OperatorConfig{ObjectMeta: metav1.ObjectMeta{Name: settings.ConfigName}}
		_, err := controllerutil.CreateOrUpdate(ctx, c, obj, func() error {
			obj.Spec.ClusterName = ptr.To(name)
			return nil
		})
		Expect(err).NotTo(HaveOccurred())
	}

	// newSpoke creates the admin's Secret with data, and a Spoke of the name that names it, and returns the Secret.
	// Both go when the spec ends. The spoke names its cluster as the Spoke.
	newSpoke := func(name string, data map[string][]byte) *corev1.Secret {
		GinkgoHelper()
		nameCluster(spokeK8s, name)
		secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: operatorNamespace, Name: name + "-credentials"},
			Data: data}
		createObject(secret)
		createObject(&configv1alpha1.Spoke{ObjectMeta: metav1.ObjectMeta{Name: name},
			Spec: configv1alpha1.SpokeSpec{CredentialsSecretRef: configv1alpha1.SecretReference{Name: secret.Name}}})
		return secret
	}

	// ownToken gives the Spoke of the name a token of the hub's own, issued by server with the CA bundle ca, as if the
	// hub had renewed it, and returns its Secret, which goes when the spec ends.
	ownToken := func(name, token, server string, ca []byte) *corev1.Secret {
		GinkgoHelper()
		var obj configv1alpha1.Spoke
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: name}, &obj)).To(Succeed())
		own := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: operatorNamespace, Name: remote.TokenSecretName(name)},
			Data: map[string][]byte{remote.TokenKey: []byte(token), remote.ServerKey: []byte(server),
				remote.CAHashKey: []byte(remote.CAHash(ca))},
		}
		Expect(controllerutil.SetControllerReference(&obj, own, k8sClient.Scheme())).To(Succeed())
		createObject(own)
		return own
	}

	// touch changes the labels of the Spoke of the name, which brings a check at once.
	touch := func(name string) {
		GinkgoHelper()
		Eventually(func() error {
			var obj configv1alpha1.Spoke
			if err := k8sClient.Get(ctx, client.ObjectKey{Name: name}, &obj); err != nil {
				return err
			}
			obj.Spec.Labels = map[string]configv1alpha1.LabelValue{
				"example.com/rewrite": configv1alpha1.LabelValue(fmt.Sprint(nameCounter.Add(1))),
			}
			return k8sClient.Update(ctx, &obj)
		}, waitTimeout, waitPoll).Should(Succeed())
	}

	// rewrite writes data into the admin's Secret, and changes the Spoke's labels. The controller reads the Secret at
	// each check, every minute, since the manager's cache holds no Secret, and a change of the Spoke brings a check at
	// once.
	rewrite := func(name string, secret *corev1.Secret, data map[string][]byte) {
		GinkgoHelper()
		secret.Data = data
		Expect(k8sClient.Update(ctx, secret)).To(Succeed())
		touch(name)
	}

	// expectConnected waits until the controller has acted on the Spoke's generation with the Connected condition of
	// the status and reason, and returns the Spoke. While the hub doesn't reach the spoke, Ready says what Connected
	// says, as kstatus expects it; once it does, expectReady checks Ready.
	expectConnected := func(name string, want metav1.ConditionStatus, reason string) *configv1alpha1.Spoke {
		GinkgoHelper()
		got := &configv1alpha1.Spoke{}
		Eventually(func(g Gomega) {
			g.Expect(k8sClient.Get(ctx, client.ObjectKey{Name: name}, got)).To(Succeed())
			g.Expect(ptr.Deref(got.Status.ObservedGeneration, 0)).To(Equal(got.Generation))
			connected := meta.FindStatusCondition(got.Status.Conditions, configv1alpha1.ConditionConnected)
			g.Expect(connected).NotTo(BeNil())
			g.Expect(connected.Reason).To(Equal(reason), connected.Message)
			g.Expect(connected.Status).To(Equal(want))
		}, waitTimeout, waitPoll).Should(Succeed())
		if want != metav1.ConditionTrue {
			ready := meta.FindStatusCondition(got.Status.Conditions, configv1alpha1.ConditionReady)
			Expect(ready).NotTo(BeNil())
			Expect(ready.Status).To(Equal(want))
			Expect(ready.Reason).To(Equal(reason))
		}
		expectConsistentConditions(got.Generation, ptr.Deref(got.Status.ObservedGeneration, 0), got.Status.Conditions)
		return got
	}

	// expectReady waits until the Spoke of the name is Ready, as Connected makes it, and returns it. The hub copies
	// nothing, so the Spoke holds no condition of a copy.
	expectReady := func(name string) *configv1alpha1.Spoke {
		GinkgoHelper()
		got := &configv1alpha1.Spoke{}
		Eventually(func(g Gomega) {
			g.Expect(k8sClient.Get(ctx, client.ObjectKey{Name: name}, got)).To(Succeed())
			ready := meta.FindStatusCondition(got.Status.Conditions, configv1alpha1.ConditionReady)
			g.Expect(ready).NotTo(BeNil())
			g.Expect(ready.Status).To(Equal(metav1.ConditionTrue))
			g.Expect(ready.Reason).To(Equal(configv1alpha1.ReasonConnected))
			g.Expect(meta.FindStatusCondition(got.Status.Conditions, "Synced")).To(BeNil())
		}, waitTimeout, waitPoll).Should(Succeed())
		expectConsistentConditions(got.Generation, ptr.Deref(got.Status.ObservedGeneration, 0), got.Status.Conditions)
		return got
	}

	It("records the spoke's identity at the first contact, and stops at a Secret that points at another cluster", func() {
		name := apiName("cluster-a")
		secret := newSpoke(name, credentials(spokeCfg.Host, spokeCfg.CAData, tokenOf(spokeK8s)))

		got := expectConnected(name, metav1.ConditionTrue, configv1alpha1.ReasonConnected)
		Expect(got.Status.ClusterID).To(HaveValue(Equal(spokeID)))
		Expect(got.Status.TokenExpirationTime).NotTo(BeNil())
		Expect(got.Status.TokenExpirationTime.Time).To(BeTemporally("~", time.Now().Add(10*time.Minute), time.Minute),
			"the bootstrap token, which isn't due for renewal yet")
		Expect(got.Finalizers).NotTo(ContainElement(Not(Equal(workers.Finalizer))),
			"the Spoke controller adds no finalizer: the hub's own Secret goes with the Spoke, which owns it")
		Expect(kstatusOf(expectReady(name))).To(Equal(status.CurrentStatus))

		// The Secret now points at the hub's own API server, with a token that works there: another cluster.
		hubCfg := k8sManager.GetConfig()
		rewrite(name, secret, credentials(hubCfg.Host, hubCfg.CAData, tokenOf(k8sClient)))

		got = expectConnected(name, metav1.ConditionFalse, configv1alpha1.ReasonIdentityChanged)
		Expect(got.Status.ClusterID).To(HaveValue(Equal(spokeID)), "the identity of the first contact stays")
		Expect(kstatusOf(got)).To(Equal(status.FailedStatus))
	})

	// beat creates the heartbeat of the Collector of the cluster name that renewed age ago, in the hub API server.
	beat := func(name, collector string, age time.Duration) {
		GinkgoHelper()
		hb := &fleetv1alpha1.CollectorHeartbeat{
			ObjectMeta: metav1.ObjectMeta{Name: fleetv1alpha1.HeartbeatName(name, collector),
				Labels: map[string]string{fleetv1alpha1.LabelCluster: name,
					fleetv1alpha1.LabelRole: string(configv1alpha1.CollectorRoleSpoke)}},
			Cluster: name, Collector: collector, GraceSeconds: 300, Version: ptr.To("0.3.1"),
			Streams: []configv1alpha1.CollectorStream{{Role: configv1alpha1.CollectorRoleSpoke,
				State: configv1alpha1.CollectorStreamLive, Since: metav1.NewTime(time.Now().Add(-time.Hour)),
				RenewTime: metav1.NewTime(time.Now().Add(-age))}}}
		Expect(hub.Create(ctx, hb)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(hub.Delete(ctx, hb))).To(Succeed()) })
	}

	It("shows its cluster's collectors on a Spoke", func() {
		name := apiName("cluster-b")
		beat(name, "rbac", time.Minute)
		beat(name, "workloads", 19*time.Minute)
		newSpoke(name, credentials(spokeCfg.Host, spokeCfg.CAData, tokenOf(spokeK8s)))

		got := &configv1alpha1.Spoke{}
		Eventually(func(g Gomega) {
			g.Expect(k8sClient.Get(ctx, client.ObjectKey{Name: name}, got)).To(Succeed())
			g.Expect(got.Status.AvailableCollectors).To(HaveValue(Equal("1/2")))
		}, waitTimeout, waitPoll).Should(Succeed())
		cond := meta.FindStatusCondition(got.Status.Conditions, configv1alpha1.ConditionCollectorsAvailable)
		Expect(cond).NotTo(BeNil())
		Expect(cond.Status).To(Equal(metav1.ConditionFalse))
		Expect(cond.Reason).To(Equal(configv1alpha1.ReasonCollectorsUnavailable))
		Expect(cond.Message).To(Equal("workloads: no heartbeat for 19m (grace 5m), stream was Live"))
		Expect(got.Status.Collectors).To(HaveLen(2))
		Expect(got.Status.Collectors[0].Name).To(Equal("rbac"))
		Expect(got.Status.Collectors[0].Roles[0].Available).To(Equal(metav1.ConditionTrue))
		Expect(got.Status.Collectors[1].Roles[0].Available).To(Equal(metav1.ConditionFalse))
	})

	It("shows the collectors of a Spoke that isn't Ready as Unknown", func() {
		name := apiName("cluster-b")
		beat(name, "workloads", time.Minute)
		expired := testenv.UnsignedToken(operatorNamespace, testenv.HubAccount,
			time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour))
		newSpoke(name, credentials(spokeCfg.Host, spokeCfg.CAData, expired))

		expectConnected(name, metav1.ConditionFalse, configv1alpha1.ReasonTokenExpired)
		got := &configv1alpha1.Spoke{}
		Eventually(func(g Gomega) {
			g.Expect(k8sClient.Get(ctx, client.ObjectKey{Name: name}, got)).To(Succeed())
			g.Expect(got.Status.AvailableCollectors).To(HaveValue(Equal("0/1")))
		}, waitTimeout, waitPoll).Should(Succeed())
		cond := meta.FindStatusCondition(got.Status.Conditions, configv1alpha1.ConditionCollectorsAvailable)
		Expect(cond).NotTo(BeNil())
		Expect(cond.Status).To(Equal(metav1.ConditionUnknown))
		Expect(cond.Reason).To(Equal(configv1alpha1.ReasonCollectorsUnknown))
		Expect(got.Status.Collectors[0].Roles[0].Available).To(Equal(metav1.ConditionUnknown))
	})

	It("records what it found of a cluster, and says its collectors are unknown, when it can't read the heartbeats", func() {
		scheme := k8sClient.Scheme()
		spoke := &configv1alpha1.Spoke{ObjectMeta: metav1.ObjectMeta{Name: "cluster-b"},
			Spec: configv1alpha1.SpokeSpec{CredentialsSecretRef: configv1alpha1.SecretReference{Name: "missing"}}}
		kube := fake.NewClientBuilder().WithScheme(scheme).WithObjects(spoke).
			WithStatusSubresource(&configv1alpha1.Spoke{}).Build()
		failing := interceptor.NewClient(kube, interceptor.Funcs{List: func(context.Context, client.WithWatch,
			client.ObjectList, ...client.ListOption) error {
			return errors.New("the hub API server is down")
		}})
		reconciler := &hubconfig.SpokeReconciler{Client: kube, Scheme: scheme, APIReader: kube, Heartbeats: failing,
			OperatorNamespace: operatorNamespace, Renewer: &remote.Renewer{}}

		_, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(spoke)})

		Expect(err).To(MatchError(ContainSubstring("the hub API server is down")))
		var got configv1alpha1.Spoke
		Expect(kube.Get(ctx, client.ObjectKeyFromObject(spoke), &got)).To(Succeed())
		Expect(meta.FindStatusCondition(got.Status.Conditions, configv1alpha1.ConditionConnected)).NotTo(BeNil(),
			"the check's own result is written")
		cond := meta.FindStatusCondition(got.Status.Conditions, configv1alpha1.ConditionCollectorsAvailable)
		Expect(cond).NotTo(BeNil())
		Expect(cond.Status).To(Equal(metav1.ConditionUnknown))
		Expect(cond.Message).To(ContainSubstring("heartbeats"))
	})

	It("marks a Spoke whose token expired before the hub could renew it TokenExpired, until an admin puts a new one", func() {
		name := apiName("cluster-b")
		expired := testenv.UnsignedToken(operatorNamespace, testenv.HubAccount,
			time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour))
		secret := newSpoke(name, credentials(spokeCfg.Host, spokeCfg.CAData, expired))

		got := expectConnected(name, metav1.ConditionFalse, configv1alpha1.ReasonTokenExpired)
		Expect(kstatusOf(got)).To(Equal(status.FailedStatus))
		for _, c := range got.Status.Conditions {
			for part := range strings.SplitSeq(expired, ".") {
				Expect(c.Message).NotTo(ContainSubstring(part), "a condition holds the token")
			}
		}

		rewrite(name, secret, credentials(spokeCfg.Host, spokeCfg.CAData, tokenOf(spokeK8s)))
		expectConnected(name, metav1.ConditionTrue, configv1alpha1.ReasonConnected)
	})

	It("marks a Spoke that can't be reached Unreachable: Reconciling within the grace, and Stalled after it", func() {
		// A port that nothing listens on.
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		Expect(err).NotTo(HaveOccurred())
		address := listener.Addr().String()
		Expect(listener.Close()).To(Succeed())
		name := apiName("cluster-c")
		token := testenv.UnsignedToken(operatorNamespace, testenv.HubAccount, time.Now(), time.Now().Add(time.Hour))
		secret := newSpoke(name, credentials("https://"+address, spokeCfg.CAData, token))

		got := expectConnected(name, metav1.ConditionFalse, configv1alpha1.ReasonUnreachable)
		Expect(meta.IsStatusConditionTrue(got.Status.Conditions, configv1alpha1.ConditionReconciling)).To(BeTrue())
		Expect(kstatusOf(got)).To(Equal(status.InProgressStatus))

		// The hub lost the spoke longer ago than the grace.
		Eventually(func() error {
			if err := k8sClient.Get(ctx, client.ObjectKey{Name: name}, got); err != nil {
				return err
			}
			connected := meta.FindStatusCondition(got.Status.Conditions, configv1alpha1.ConditionConnected)
			connected.LastTransitionTime = metav1.NewTime(connected.LastTransitionTime.Add(-3 * time.Minute))
			return k8sClient.Status().Update(ctx, got)
		}, waitTimeout, waitPoll).Should(Succeed())
		rewrite(name, secret, secret.Data)

		Eventually(func(g Gomega) {
			g.Expect(k8sClient.Get(ctx, client.ObjectKey{Name: name}, got)).To(Succeed())
			g.Expect(ptr.Deref(got.Status.ObservedGeneration, 0)).To(Equal(got.Generation))
			g.Expect(meta.IsStatusConditionTrue(got.Status.Conditions, configv1alpha1.ConditionStalled)).To(BeTrue())
		}, waitTimeout, waitPoll).Should(Succeed())
		Expect(kstatusOf(got)).To(Equal(status.FailedStatus))
	})

	// fakeSpoke serves answer over TLS, in place of a spoke's API server, and returns its URL and the certificate that
	// a ca.crt names for it.
	fakeSpoke := func(answer http.HandlerFunc) (string, []byte) {
		GinkgoHelper()
		server := httptest.NewTLSServer(answer)
		DeferCleanup(func() {
			// A request that never got an answer would hold Close up.
			server.CloseClientConnections()
			server.Close()
		})
		return server.URL, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	}

	It("marks a Spoke whose API server never answers Unreachable within the bound of a call", func() {
		server, ca := fakeSpoke(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
		name := apiName("cluster-f")
		newSpoke(name, credentials(server, ca,
			testenv.UnsignedToken(operatorNamespace, testenv.HubAccount, time.Now(), time.Now().Add(time.Hour))))

		expectConnected(name, metav1.ConditionFalse, configv1alpha1.ReasonUnreachable)
	})

	It("marks a Spoke whose token the hub can't renew CredentialsInvalid, though the spoke takes it", func() {
		const uid = "00000000-0000-4000-8000-00000000000a"
		name := apiName("cluster-g")
		server, ca := fakeSpoke(func(w http.ResponseWriter, r *http.Request) {
			if !answerCheck(w, r, uid, name) {
				http.NotFound(w, r)
			}
		})
		newSpoke(name, credentials(server, ca, "an-opaque-token"))

		got := expectConnected(name, metav1.ConditionFalse, configv1alpha1.ReasonCredentialsInvalid)
		Expect(got.Status.ClusterID).To(HaveValue(Equal(uid)), "the spoke answered")
		Expect(kstatusOf(got)).To(Equal(status.FailedStatus))
	})

	// The identity of a cluster is the UID of its kube-system namespace, which every Kubernetes API server gives as a
	// UUID. Anything else is the text of a server that the Secret shouldn't name, which the hub records nowhere.
	It("marks a Spoke whose API server answers an identity that is no UUID CredentialsInvalid, and records none", func() {
		name := apiName("cluster-l")
		server, ca := fakeSpoke(func(w http.ResponseWriter, r *http.Request) {
			if !answerCheck(w, r, "uid-of-no-api-server", name) {
				http.NotFound(w, r)
			}
		})
		newSpoke(name, credentials(server, ca,
			testenv.UnsignedToken(operatorNamespace, testenv.HubAccount, time.Now(), time.Now().Add(time.Hour))))

		got := expectConnected(name, metav1.ConditionFalse, configv1alpha1.ReasonCredentialsInvalid)
		Expect(meta.FindStatusCondition(got.Status.Conditions, configv1alpha1.ConditionConnected).Message).
			To(ContainSubstring("no UUID"))
		Expect(got.Status.ClusterID).To(BeNil())
		Expect(kstatusOf(got)).To(Equal(status.FailedStatus))
	})

	// The name that a spoke gives its cluster is what its records carry. A check that can't read it fails as any call
	// to the spoke does, and is no ClusterNameMismatch: the hub stops copying, and keeps its copies.
	It("marks a Spoke whose OperatorConfig the hub can't read Unreachable, not ClusterNameMismatch", func() {
		const uid = "00000000-0000-4000-8000-00000000000b"
		name := apiName("cluster-m")
		server, ca := fakeSpoke(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == operatorConfigPath {
				http.Error(w, "the store is down", http.StatusInternalServerError)
				return
			}
			if !answerCheck(w, r, uid, name) {
				http.NotFound(w, r)
			}
		})
		newSpoke(name, credentials(server, ca,
			testenv.UnsignedToken(operatorNamespace, testenv.HubAccount, time.Now(), time.Now().Add(time.Hour))))

		got := expectConnected(name, metav1.ConditionFalse, configv1alpha1.ReasonUnreachable)
		Expect(got.Status.ClusterID).To(BeNil(), "the check didn't end")
	})

	// expectNoToken checks that no condition of got, and no line that the suite logged, holds a part of the tokens.
	expectNoToken := func(got *configv1alpha1.Spoke, tokens ...string) {
		GinkgoHelper()
		for _, token := range tokens {
			for part := range strings.SplitSeq(token, ".") {
				for _, c := range got.Status.Conditions {
					Expect(c.Message).NotTo(ContainSubstring(part), "the %s condition holds a token", c.Type)
				}
				Expect(suiteLog.String()).NotTo(ContainSubstring(part), "the log holds a token")
			}
		}
	}

	// echoed sets a Warning on the answer that echoes the Authorization header of the request, as a spoke's API server
	// may, and returns the echo.
	echoed := func(w http.ResponseWriter, r *http.Request) string {
		echo := "no such token: " + r.Header.Get("Authorization")
		w.Header().Set("Warning", fmt.Sprintf("299 - %q", echo))
		w.Header().Set("Content-Type", "application/json")
		return echo
	}

	It("withholds the tokens that it sent from the messages and the log, though the spoke echoes them", func() {
		server, ca := fakeSpoke(func(w http.ResponseWriter, r *http.Request) {
			echo := echoed(w, r)
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = fmt.Fprintf(w, `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"Unauthorized",`+
				`"code":401,"message":%q}`, echo)
		})
		admin := testenv.UnsignedToken(operatorNamespace, testenv.HubAccount, time.Now(), time.Now().Add(time.Hour))
		name := apiName("cluster-i")
		secret := newSpoke(name, credentials(server, ca, admin))
		// The hub holds a token of its own for that server, which the spoke refuses too, so the check sends both.
		own := testenv.UnsignedToken(operatorNamespace, testenv.HubAccount, time.Now(), time.Now().Add(2*time.Hour))
		ownToken(name, own, server, ca)
		rewrite(name, secret, secret.Data)

		got := expectConnected(name, metav1.ConditionFalse, configv1alpha1.ReasonCredentialsInvalid)
		Expect(meta.FindStatusCondition(got.Status.Conditions, configv1alpha1.ConditionConnected).Message).
			To(ContainSubstring("no such token"), "the spoke's answer")
		expectNoToken(got, own, admin)
	})

	It("logs none of the spoke's warnings when it renews the token", func() {
		name := apiName("cluster-j")
		server, ca := fakeSpoke(func(w http.ResponseWriter, r *http.Request) {
			echoed(w, r)
			switch {
			case r.Method == http.MethodGet && answerCheck(w, r, "00000000-0000-4000-8000-00000000000c", name):
			case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/serviceaccounts/"+testenv.HubAccount+"/token"):
				_, _ = fmt.Fprintf(w, `{"kind":"TokenRequest","apiVersion":"authentication.k8s.io/v1",`+
					`"status":{"token":"a-renewed-token","expirationTimestamp":%q}}`,
					time.Now().Add(24*time.Hour).UTC().Format(time.RFC3339))
			default:
				http.NotFound(w, r)
			}
		})
		// A token that has lived half its lifetime, so the check renews it.
		token := testenv.UnsignedToken(operatorNamespace, testenv.HubAccount, time.Now().Add(-time.Hour),
			time.Now().Add(time.Hour))
		newSpoke(name, credentials(server, ca, token))
		DeferCleanup(func() {
			own := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: operatorNamespace,
				Name: remote.TokenSecretName(name)}}
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, own))).To(Succeed())
		})

		got := expectConnected(name, metav1.ConditionTrue, configv1alpha1.ReasonConnected)
		Expect(got.Status.TokenExpirationTime.Time).To(BeTemporally("~", time.Now().Add(24*time.Hour), time.Minute),
			"the renewed token")
		expectNoToken(got, token)
	})

	It("marks a Spoke whose ca.crt is of another authority CredentialsInvalid", func() {
		name := apiName("cluster-h")
		newSpoke(name, credentials(spokeCfg.Host, k8sManager.GetConfig().CAData, tokenOf(spokeK8s)))

		got := expectConnected(name, metav1.ConditionFalse, configv1alpha1.ReasonCredentialsInvalid)
		Expect(meta.FindStatusCondition(got.Status.Conditions, configv1alpha1.ConditionConnected).Message).
			To(ContainSubstring("x509"))
	})

	It("marks a Spoke whose Secret is missing CredentialsInvalid, and lets it go once deleted", func() {
		name := apiName("cluster-d")
		obj := &configv1alpha1.Spoke{ObjectMeta: metav1.ObjectMeta{Name: name},
			Spec: configv1alpha1.SpokeSpec{CredentialsSecretRef: configv1alpha1.SecretReference{Name: name + "-missing"}}}
		Expect(k8sClient.Create(ctx, obj)).To(Succeed())

		got := expectConnected(name, metav1.ConditionFalse, configv1alpha1.ReasonCredentialsInvalid)
		Expect(kstatusOf(got)).To(Equal(status.FailedStatus))

		Expect(k8sClient.Delete(ctx, obj)).To(Succeed())
		letGo(name)
		Eventually(func() error {
			return k8sClient.Get(ctx, client.ObjectKey{Name: name}, &configv1alpha1.Spoke{})
		}, waitTimeout, waitPoll).Should(Satisfy(apierrors.IsNotFound))
	})

	// nameHub has the hub's own cluster name itself so, in its OperatorConfig, as an install that names its cluster does.
	// The hub's own Spoke takes the cluster's name. The name goes when the spec ends.
	nameHub := func(name string) {
		GinkgoHelper()
		nameCluster(k8sClient, name)
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, &configv1alpha1.OperatorConfig{
				ObjectMeta: metav1.ObjectMeta{Name: settings.ConfigName}}))).To(Succeed())
		})
	}

	// ownSpoke creates the Spoke of the hub's own cluster, which the hub reaches in-cluster with the token of the account
	// namespace/account, as the install declares it, names the hub's own cluster as the Spoke, and returns the Spoke's
	// name. The Spoke goes when the spec ends, and so does the hub's own Secret of it, which envtest runs no garbage
	// collector to delete.
	ownSpoke := func(namespace, account string) string {
		GinkgoHelper()
		name := apiName("cluster-a")
		nameHub(name)
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{
				Namespace: operatorNamespace, Name: remote.TokenSecretName(name)}}))).To(Succeed())
		})
		createObject(&configv1alpha1.Spoke{ObjectMeta: metav1.ObjectMeta{Name: name},
			Spec: configv1alpha1.SpokeSpec{InCluster: configv1alpha1.SpokeInCluster{
				ServiceAccountRef: configv1alpha1.ServiceAccountReference{Namespace: namespace, Name: account}}}})
		return name
	}

	// ownTokenOf returns the token in the hub's own Secret of the Spoke of the name, and the Secret.
	ownTokenOf := func(name string) (string, *corev1.Secret) {
		GinkgoHelper()
		own := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: operatorNamespace, Name: remote.TokenSecretName(name)},
			own)).To(Succeed())
		return string(own.Data[remote.TokenKey]), own
	}

	// The hub reaches its own cluster as a spoke like any other, with a token that it requests itself, at the address
	// and with the CA bundle of its in-cluster config, for the account that the Spoke names.
	It("connects the hub's own cluster with a token that it requests for vexplain-hub", func() {
		hubID, err := settings.ClusterID(ctx, k8sClient)
		Expect(err).NotTo(HaveOccurred())
		name := ownSpoke(operatorNamespace, testenv.HubAccount)

		got := expectConnected(name, metav1.ConditionTrue, configv1alpha1.ReasonConnected)
		Expect(kstatusOf(expectReady(name))).To(Equal(status.CurrentStatus))
		Expect(got.Status.ClusterID).To(HaveValue(Equal(hubID)))
		Expect(got.Status.TokenExpirationTime).NotTo(BeNil())
		Expect(got.Status.TokenExpirationTime.Time).To(BeTemporally("~",
			time.Now().Add(setup.DefaultSpokeTokenLifetime), time.Minute), "a token of the hub's lifetime")

		token, own := ownTokenOf(name)
		Expect(metav1.IsControlledBy(own, got)).To(BeTrue(), "the Spoke owns the hub's Secret")
		local := localConfig.Load()
		Expect(string(own.Data[remote.ServerKey])).To(Equal(local.Host))
		Expect(string(own.Data[remote.CAHashKey])).To(Equal(remote.CAHash(local.CAData)))
		asToken := rest.AnonymousClientConfig(local)
		asToken.BearerToken = token
		c, err := client.New(asToken, client.Options{Scheme: k8sClient.Scheme()})
		Expect(err).NotTo(HaveOccurred())
		review := &authenticationv1.SelfSubjectReview{}
		Expect(c.Create(ctx, review)).To(Succeed())
		Expect(review.Status.UserInfo.Username).To(Equal(
			"system:serviceaccount:" + operatorNamespace + ":" + testenv.HubAccount))
		expectNoToken(got, token)
	})

	// The hub requests the token of vexplain-hub alone, though its manager's roles grant the token of the manager's own
	// account too: a Spoke that names another account, which exists, is refused, as is one that names the manager's own,
	// and the hub holds no token of either.
	It("refuses an inCluster Spoke whose account the hub may not request a token of", func() {
		createObject(&corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Namespace: operatorNamespace,
			Name: "vexplain-other"}})
		for _, account := range []rbacv1.Subject{{Namespace: operatorNamespace, Name: "vexplain-other"}, hubManager} {
			name := ownSpoke(account.Namespace, account.Name)

			got := expectConnected(name, metav1.ConditionFalse, configv1alpha1.ReasonCredentialsInvalid)
			Expect(meta.IsStatusConditionTrue(got.Status.Conditions, configv1alpha1.ConditionStalled)).To(BeTrue())
			Expect(kstatusOf(got)).To(Equal(status.FailedStatus))
			message := meta.FindStatusCondition(got.Status.Conditions, configv1alpha1.ConditionConnected).Message
			Expect(message).To(ContainSubstring(account.Namespace + "/" + account.Name))
			Expect(message).To(ContainSubstring("may request tokens of vexplain-hub alone"))
			Expect(got.Status.ClusterID).To(BeNil(), "the hub reached no cluster")
			Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: operatorNamespace,
				Name: remote.TokenSecretName(name)}, &corev1.Secret{})).To(Satisfy(apierrors.IsNotFound))
		}
	})

	// The hub's own Secret of a Spoke that names another account may hold a valid token of that account, written by
	// anything but the hub: the hub never sends it, not even to read the cluster's identity, so it records none.
	It("sends no token of another account that the hub's own Secret holds", func() {
		name := ownSpoke(hubManager.Namespace, hubManager.Name)
		planted, err := testenv.Token(ctx, k8sClient, hubManager.Namespace, hubManager.Name, 3600)
		Expect(err).NotTo(HaveOccurred())
		local := localConfig.Load()
		ownToken(name, planted, local.Host, local.CAData)
		touch(name)

		got := expectConnected(name, metav1.ConditionFalse, configv1alpha1.ReasonCredentialsInvalid)
		Expect(meta.IsStatusConditionTrue(got.Status.Conditions, configv1alpha1.ConditionStalled)).To(BeTrue())
		Expect(meta.FindStatusCondition(got.Status.Conditions, configv1alpha1.ConditionConnected).Message).
			To(ContainSubstring("may request tokens of vexplain-hub alone"))
		Expect(got.Status.ClusterID).To(BeNil(), "the hub read the cluster's identity with the token")
		Expect(got.Status.TokenExpirationTime).To(BeNil())
		expectNoToken(got, planted)
	})

	// A token whose claims are valid may still be refused, as once vexplain-hub is made anew: the hub requests a new one
	// at once, rather than wait for the old one to be due.
	It("requests a new token at once when its own cluster refuses the one that the hub holds", func() {
		name := ownSpoke(operatorNamespace, testenv.HubAccount)
		expectConnected(name, metav1.ConditionTrue, configv1alpha1.ReasonConnected)

		By("putting a token into the hub's own Secret that its claims say is valid, and the cluster refuses")
		refused := testenv.UnsignedToken(operatorNamespace, testenv.HubAccount, time.Now(), time.Now().Add(time.Hour))
		_, own := ownTokenOf(name)
		local := localConfig.Load()
		own.Data = map[string][]byte{remote.TokenKey: []byte(refused), remote.ServerKey: []byte(local.Host),
			remote.CAHashKey: []byte(remote.CAHash(local.CAData))}
		Expect(k8sClient.Update(ctx, own)).To(Succeed())
		touch(name)

		got := expectConnected(name, metav1.ConditionTrue, configv1alpha1.ReasonConnected)
		renewed, _ := ownTokenOf(name)
		Expect(renewed).NotTo(Equal(refused), "the hub's own Secret holds a new token")
		Expect(got.Status.TokenExpirationTime.Time).To(BeTemporally("~",
			time.Now().Add(setup.DefaultSpokeTokenLifetime), time.Minute), "the new token")
		expectNoToken(got, refused, renewed)
	})

	It("renews the hub's own cluster's token at half its lifetime", func() {
		name := ownSpoke(operatorNamespace, testenv.HubAccount)
		first := expectConnected(name, metav1.ConditionTrue, configv1alpha1.ReasonConnected).Status.TokenExpirationTime
		issued, _ := ownTokenOf(name)

		By("moving the clock of the hub's tokens past half their lifetime")
		tokenClockAhead.Store(int64(setup.DefaultSpokeTokenLifetime/2 + time.Hour))
		DeferCleanup(func() { tokenClockAhead.Store(0) })
		// Each check renews the token now; one at least a second after the first moves its expiry, which the API keeps
		// in whole seconds.
		Eventually(func(g Gomega) {
			touch(name)
			var got configv1alpha1.Spoke
			g.Expect(k8sClient.Get(ctx, client.ObjectKey{Name: name}, &got)).To(Succeed())
			g.Expect(meta.IsStatusConditionTrue(got.Status.Conditions, configv1alpha1.ConditionConnected)).To(BeTrue())
			g.Expect(got.Status.TokenExpirationTime.Time).To(BeTemporally(">", first.Time))
		}, waitTimeout, time.Second).Should(Succeed())
		renewed, _ := ownTokenOf(name)
		Expect(renewed).NotTo(Equal(issued), "the hub's own Secret holds a new token")
	})

	// The hub's own cluster is reached through its Spoke alone, and nothing marks another way there: a Spoke whose
	// Secret reaches it, under the name that the cluster gives itself, is a Spoke like any other.
	It("connects a Spoke whose Secret reaches the hub's own cluster", func() {
		hubID, err := settings.ClusterID(ctx, k8sClient)
		Expect(err).NotTo(HaveOccurred())
		name := apiName("cluster-a")
		nameHub(name)
		hubCfg := k8sManager.GetConfig()
		newSpoke(name, credentials(hubCfg.Host, hubCfg.CAData, tokenOf(k8sClient)))

		got := expectConnected(name, metav1.ConditionTrue, configv1alpha1.ReasonConnected)
		Expect(got.Status.ClusterID).To(HaveValue(Equal(hubID)))
	})

	// The hub's own records carry no name of their own any more: its cluster is a Spoke like any other, so another
	// cluster may have the name that the hub's OperatorConfig gives.
	It("connects a Spoke that has the hub's own cluster's name", func() {
		name := apiName("cluster-q")
		nameHub(name)
		newSpoke(name, credentials(spokeCfg.Host, spokeCfg.CAData, tokenOf(spokeK8s)))

		got := expectConnected(name, metav1.ConditionTrue, configv1alpha1.ReasonConnected)
		Expect(got.Status.ClusterID).To(HaveValue(Equal(spokeID)))
	})

	// An admin accepts another cluster behind a Spoke by clearing status.clusterID: until then, a Secret that points at
	// another cluster never acts under the Spoke's name, and the hub's next contact after it records the other cluster.
	It("marks a Spoke whose Secret points at another cluster IdentityChanged, until an admin clears its clusterID", func() {
		otherCfg := testenv.StartAPIServer()
		otherK8s, err := client.New(otherCfg, client.Options{Scheme: k8sClient.Scheme()})
		Expect(err).NotTo(HaveOccurred())
		Expect(otherK8s.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: operatorNamespace}})).To(Succeed())
		Expect(testenv.GrantHub(ctx, otherK8s, operatorNamespace)).To(Succeed())
		otherID, err := settings.ClusterID(ctx, otherK8s)
		Expect(err).NotTo(HaveOccurred())
		name := apiName("cluster-s")
		nameCluster(otherK8s, name)
		// The Spoke goes before the other API server stops.
		DeferCleanup(func() {
			Eventually(func() bool {
				return apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKey{Name: name}, &configv1alpha1.Spoke{}))
			}, waitTimeout, waitPoll).Should(BeTrue())
		})
		secret := newSpoke(name, credentials(spokeCfg.Host, spokeCfg.CAData, tokenOf(spokeK8s)))
		Expect(expectReady(name).Status.ClusterID).To(HaveValue(Equal(spokeID)))

		rewrite(name, secret, credentials(otherCfg.Host, otherCfg.CAData, tokenOf(otherK8s)))
		got := expectConnected(name, metav1.ConditionFalse, configv1alpha1.ReasonIdentityChanged)
		Expect(kstatusOf(got)).To(Equal(status.FailedStatus))
		Expect(got.Status.ClusterID).To(HaveValue(Equal(spokeID)), "the identity of the first contact stays")

		By("clearing status.clusterID, as an admin who accepts the other cluster does")
		Eventually(func() error {
			var obj configv1alpha1.Spoke
			if err := k8sClient.Get(ctx, client.ObjectKey{Name: name}, &obj); err != nil {
				return err
			}
			obj.Status.ClusterID = nil
			return k8sClient.Status().Update(ctx, &obj)
		}, waitTimeout, waitPoll).Should(Succeed())
		rewrite(name, secret, secret.Data)
		Expect(expectReady(name).Status.ClusterID).To(HaveValue(Equal(otherID)))
	})

	// A cluster has one Spoke. A first contact with a cluster whose identity another Spoke records is refused, and records
	// no identity, so that two Spokes never act for one cluster. Once the other Spoke is gone, the first contact is made.
	It("marks a second Spoke of a cluster IdentityInUse, until the first Spoke is gone", func() {
		first := apiName("cluster-n")
		newSpoke(first, credentials(spokeCfg.Host, spokeCfg.CAData, tokenOf(spokeK8s)))
		expectConnected(first, metav1.ConditionTrue, configv1alpha1.ReasonConnected)

		second := apiName("cluster-o")
		secret := newSpoke(second, credentials(spokeCfg.Host, spokeCfg.CAData, tokenOf(spokeK8s)))
		got := expectConnected(second, metav1.ConditionFalse, configv1alpha1.ReasonIdentityInUse)
		Expect(kstatusOf(got)).To(Equal(status.FailedStatus))
		Expect(meta.FindStatusCondition(got.Status.Conditions, configv1alpha1.ConditionConnected).Message).
			To(ContainSubstring(first))
		Expect(got.Status.ClusterID).To(BeNil(), "the hub records no identity")

		By("deleting the first Spoke")
		Expect(k8sClient.Delete(ctx, &configv1alpha1.Spoke{ObjectMeta: metav1.ObjectMeta{Name: first}})).To(Succeed())
		rewrite(second, secret, secret.Data)
		got = expectConnected(second, metav1.ConditionTrue, configv1alpha1.ReasonConnected)
		Expect(got.Status.ClusterID).To(HaveValue(Equal(spokeID)))
	})

	// The name that a spoke gives its cluster is the name that its records carry, so it must be the Spoke's. A spoke left
	// at the default name is refused, and records no identity, until it takes the Spoke's name; a renamed one is refused
	// again.
	It("marks a Spoke whose spoke names its cluster otherwise ClusterNameMismatch, until it takes the Spoke's name", func() {
		name := apiName("cluster-p")
		By("leaving the spoke at the default name")
		Expect(client.IgnoreNotFound(spokeK8s.Delete(ctx, &configv1alpha1.OperatorConfig{
			ObjectMeta: metav1.ObjectMeta{Name: settings.ConfigName}}))).To(Succeed())
		secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: operatorNamespace, Name: name + "-credentials"},
			Data: credentials(spokeCfg.Host, spokeCfg.CAData, tokenOf(spokeK8s))}
		createObject(secret)
		createObject(&configv1alpha1.Spoke{ObjectMeta: metav1.ObjectMeta{Name: name},
			Spec: configv1alpha1.SpokeSpec{CredentialsSecretRef: configv1alpha1.SecretReference{Name: secret.Name}}})

		got := expectConnected(name, metav1.ConditionFalse, configv1alpha1.ReasonClusterNameMismatch)
		Expect(kstatusOf(got)).To(Equal(status.FailedStatus))
		Expect(meta.FindStatusCondition(got.Status.Conditions, configv1alpha1.ConditionConnected).Message).
			To(ContainSubstring(`"` + settings.DefaultClusterName + `"`))
		Expect(got.Status.ClusterID).To(BeNil(), "the hub records no identity")

		By("naming the spoke's cluster as its Spoke")
		nameCluster(spokeK8s, name)
		rewrite(name, secret, secret.Data)
		got = expectConnected(name, metav1.ConditionTrue, configv1alpha1.ReasonConnected)
		Expect(got.Status.ClusterID).To(HaveValue(Equal(spokeID)))

		By("renaming the spoke's cluster")
		nameCluster(spokeK8s, name+"-renamed")
		rewrite(name, secret, secret.Data)
		expectConnected(name, metav1.ConditionFalse, configv1alpha1.ReasonClusterNameMismatch)
	})

	// A spoke refuses every token of a ServiceAccount that was made anew, whatever their expiry says, so a token that
	// the spoke refuses is no valid token of the hub's. This spec makes the account anew, so it runs last.
	It("falls back to the admin's token when the spoke refuses the hub's own, and renews from it at once", func() {
		// asHub reads the spoke's identity with token.
		asHub := func(token string) error {
			cfg := rest.AnonymousClientConfig(spokeCfg)
			cfg.BearerToken = token
			c, err := client.New(cfg, client.Options{})
			if err != nil {
				return err
			}
			_, err = settings.ClusterID(ctx, c)
			return err
		}
		name := apiName("cluster-e")
		secret := newSpoke(name, credentials(spokeCfg.Host, spokeCfg.CAData, tokenOf(spokeK8s)))
		expectConnected(name, metav1.ConditionTrue, configv1alpha1.ReasonConnected)

		// The hub holds a token of its own, an hour long, as if it had renewed it a moment ago.
		refused, err := testenv.Token(ctx, spokeK8s, operatorNamespace, testenv.HubAccount, 3600)
		Expect(err).NotTo(HaveOccurred())
		own := ownToken(name, refused, spokeCfg.Host, spokeCfg.CAData)
		rewrite(name, secret, secret.Data)
		got := expectConnected(name, metav1.ConditionTrue, configv1alpha1.ReasonConnected)
		Expect(got.Status.TokenExpirationTime.Time).To(BeTemporally("~", time.Now().Add(time.Hour), time.Minute),
			"the hub's own token")

		By("making the hub's ServiceAccount anew on the spoke, which refuses the hub's own token and the admin's")
		account := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Namespace: operatorNamespace,
			Name: testenv.HubAccount}}
		Expect(spokeK8s.Delete(ctx, account)).To(Succeed())
		Eventually(func() error {
			return spokeK8s.Create(ctx, &corev1.ServiceAccount{ObjectMeta: account.ObjectMeta})
		}, waitTimeout, waitPoll).Should(Succeed())
		Eventually(func() error { return asHub(refused) }, waitTimeout, waitPoll).Should(Satisfy(apierrors.IsUnauthorized))
		rewrite(name, secret, secret.Data)
		expectConnected(name, metav1.ConditionFalse, configv1alpha1.ReasonCredentialsInvalid)

		By("applying the admin's Secret again with an expired token")
		rewrite(name, secret, credentials(spokeCfg.Host, spokeCfg.CAData, testenv.UnsignedToken(operatorNamespace,
			testenv.HubAccount, time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour))))
		expectConnected(name, metav1.ConditionFalse, configv1alpha1.ReasonTokenExpired)

		By("putting a new bootstrap token into the admin's Secret")
		rewrite(name, secret, credentials(spokeCfg.Host, spokeCfg.CAData, tokenOf(spokeK8s)))
		got = expectConnected(name, metav1.ConditionTrue, configv1alpha1.ReasonConnected)
		Expect(got.Status.TokenExpirationTime.Time).To(BeTemporally("~", time.Now().Add(24*time.Hour), time.Minute),
			"a token renewed at once, of the hub's lifetime")
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(own), own)).To(Succeed())
		renewed := string(own.Data[remote.TokenKey])
		Expect(renewed).NotTo(Equal(refused), "the hub's own Secret holds a new token")
		Expect(asHub(renewed)).To(Succeed())
	})
})
