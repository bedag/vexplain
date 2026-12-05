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

package identity_test

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/stretchr/testify/require"
	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	k8stesting "k8s.io/client-go/testing"
	clocktesting "k8s.io/utils/clock/testing"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/bedag/vexplain/internal/agent/identity"
	"github.com/bedag/vexplain/internal/testenv"
)

const (
	// namespace is where the specs' ServiceAccounts are.
	namespace = "vexplain-system"
	// agentAccount is the ServiceAccount of the runner, whose tokens the specs review.
	agentAccount = "vexplain-agent"
	// readerAccount is a ServiceAccount that a Role lets read Assessments.
	readerAccount = "reader-a"
	// triageGroup is the API group of the Assessments.
	triageGroup = "triage.vexplain.bedag.ch"
)

var (
	ctx = context.Background()
	// k8sClient reads and writes through the API server, as its admin, without a cache.
	k8sClient client.Client
	// tokens asks the API server for tokens of the ServiceAccounts in namespace.
	tokens *kubernetes.Clientset
)

// The specs that need an API server, which issues and reviews the tokens, are a Ginkgo suite, as every suite of
// internal/testenv is; the tests of the TokenSource's clock and of a token file need none.
func TestReviews(t *testing.T) {
	RegisterFailHandler(Fail)

	RunSpecs(t, "Identity Suite")
}

var _ = BeforeSuite(func() {
	cfg := testenv.StartAPIServer()
	var err error
	k8sClient, err = client.New(cfg, client.Options{Scheme: clientgoscheme.Scheme})
	Expect(err).NotTo(HaveOccurred())
	tokens, err = kubernetes.NewForConfig(cfg)
	Expect(err).NotTo(HaveOccurred())

	Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace}})).To(Succeed())
	for _, account := range []string{agentAccount, readerAccount} {
		Expect(k8sClient.Create(ctx, &corev1.ServiceAccount{
			ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: account}})).To(Succeed())
	}
})

// tokenOf asks the API server for a token of the ServiceAccount account, issued for audience.
func tokenOf(account, audience string) string {
	GinkgoHelper()
	token, err := identity.NewTokenSource(tokens.CoreV1().ServiceAccounts(namespace), account).Token(ctx, audience)
	Expect(err).NotTo(HaveOccurred())
	Expect(token).NotTo(BeEmpty())
	return token
}

// randomToken returns a token that no API server issued.
func randomToken() string {
	raw := make([]byte, 48)
	_, _ = rand.Read(raw) // crypto/rand never fails
	return base64.RawURLEncoding.EncodeToString(raw)
}

// expectNoPieceOf fails when text holds a piece of token: any eight characters of it in a row.
func expectNoPieceOf(token, text string) {
	GinkgoHelper()
	const piece = 8
	Expect(len(token)).To(BeNumerically(">=", piece))
	for i := 0; i+piece <= len(token); i++ {
		Expect(text).NotTo(ContainSubstring(token[i:i+piece]), "the text holds a piece of the token")
	}
}

var _ = Describe("Review", func() {
	It("refuses a token for another audience, and names no part of it", func() {
		token := tokenOf(agentAccount, identity.AudienceAgent)
		_, err := identity.Review(ctx, k8sClient, token, identity.AudienceMCP)
		Expect(err).To(MatchError(auth.ErrInvalidToken))
		expectNoPieceOf(token, err.Error())

		By("taking the same token for its own audience")
		_, err = identity.Review(ctx, k8sClient, token, identity.AudienceAgent)
		Expect(err).NotTo(HaveOccurred())
	})

	It("refuses a token that the API server doesn't authenticate, and names no part of it", func() {
		token := randomToken()
		_, err := identity.Review(ctx, k8sClient, token, identity.AudienceMCP)
		Expect(err).To(MatchError(auth.ErrInvalidToken))
		expectNoPieceOf(token, err.Error())
	})

	It("refuses an empty token", func() {
		_, err := identity.Review(ctx, k8sClient, "", identity.AudienceMCP)
		Expect(err).To(MatchError(auth.ErrInvalidToken))
	})

	It("names the ServiceAccount and its groups", func() {
		caller, err := identity.Review(ctx, k8sClient, tokenOf(agentAccount, identity.AudienceMCP), identity.AudienceMCP)
		Expect(err).NotTo(HaveOccurred())
		Expect(caller.Name).To(Equal("system:serviceaccount:vexplain-system:vexplain-agent"))
		Expect(caller.Name).To(Equal(identity.ServiceAccountName(namespace, agentAccount)))
		Expect(caller.Groups).To(ContainElement("system:serviceaccounts:vexplain-system"))
	})
})

var _ = Describe("Allowed", func() {
	It("follows RBAC", func() {
		for _, obj := range []client.Object{
			&rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: readerAccount},
				Rules: []rbacv1.PolicyRule{{APIGroups: []string{triageGroup}, Resources: []string{"assessments"},
					Verbs: []string{"get"}}}},
			&rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: readerAccount},
				RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: readerAccount},
				Subjects: []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Namespace: namespace,
					Name: readerAccount}}},
		} {
			Expect(k8sClient.Create(ctx, obj)).To(Succeed())
		}
		reader, err := identity.Review(ctx, k8sClient, tokenOf(readerAccount, identity.AudienceMCP),
			identity.AudienceMCP)
		Expect(err).NotTo(HaveOccurred())

		allowed := func(who identity.Caller, verb, ns string) bool {
			GinkgoHelper()
			ok, err := identity.Allowed(ctx, k8sClient, who, verb, triageGroup, "assessments", ns, "assessment-a")
			Expect(err).NotTo(HaveOccurred())
			return ok
		}
		Expect(allowed(reader, "get", namespace)).To(BeTrue())
		Expect(allowed(reader, "delete", namespace)).To(BeFalse())
		Expect(allowed(reader, "get", "team-a")).To(BeFalse(), "the Role holds in its namespace alone")
		Expect(allowed(identity.Caller{Name: identity.ServiceAccountName(namespace, agentAccount)}, "get",
			namespace)).To(BeFalse(), "another ServiceAccount isn't bound")
	})
})

var _ = Describe("Verifier", func() {
	// serve sends a request with token to a handler behind the MCP SDK's check of a bearer token, and returns the
	// answer, with the TokenInfo that reached the handler.
	serve := func(token string) (*httptest.ResponseRecorder, *auth.TokenInfo) {
		var info *auth.TokenInfo
		handler := auth.RequireBearerToken(identity.Verifier(k8sClient, identity.AudienceMCP),
			&auth.RequireBearerTokenOptions{AllowMissingExpiration: true})(
			http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				info = auth.TokenInfoFromContext(r.Context())
			}))
		request := httptest.NewRequestWithContext(ctx, http.MethodPost, "/mcp", nil)
		request.Header.Set("Authorization", "Bearer "+token)
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)
		return recorder, info
	}

	It("gives the handler the caller's name and groups", func() {
		recorder, info := serve(tokenOf(agentAccount, identity.AudienceMCP))
		Expect(recorder.Code).To(Equal(http.StatusOK))
		Expect(info).NotTo(BeNil())
		Expect(info.UserID).To(Equal(identity.ServiceAccountName(namespace, agentAccount)))
		Expect(info.Extra).To(HaveKeyWithValue("groups", ContainElement("system:serviceaccounts:vexplain-system")))
	})

	It("answers a token for another audience with 401, and names no part of it", func() {
		token := tokenOf(agentAccount, identity.AudienceAgent)
		recorder, info := serve(token)
		Expect(recorder.Code).To(Equal(http.StatusUnauthorized))
		Expect(info).To(BeNil())
		expectNoPieceOf(token, recorder.Body.String())
	})
})

// tokenAPI is a fake of the TokenRequest API that counts the tokens it issues. Each lives as long as it was asked
// to, from the time on clock.
type tokenAPI struct {
	clock  *clocktesting.FakeClock
	issued atomic.Int32
}

// serviceAccounts returns the fake's ServiceAccounts of namespace.
func (f *tokenAPI) serviceAccounts(t *testing.T) *fake.Clientset {
	clientset := fake.NewClientset()
	clientset.PrependReactor("create", "serviceaccounts",
		func(action k8stesting.Action) (bool, runtime.Object, error) {
			create := action.(k8stesting.CreateAction)
			require.Equal(t, "token", create.GetSubresource())
			request := create.GetObject().(*authenticationv1.TokenRequest)
			require.Len(t, request.Spec.Audiences, 1)
			require.NotNil(t, request.Spec.ExpirationSeconds)
			f.issued.Add(1)
			expires := f.clock.Now().Add(time.Duration(*request.Spec.ExpirationSeconds) * time.Second)
			return true, &authenticationv1.TokenRequest{Status: authenticationv1.TokenRequestStatus{
				Token:               randomToken(),
				ExpirationTimestamp: metav1.NewTime(expires),
			}}, nil
		})
	return clientset
}

func TestTheTokenSourceKeepsATokenUntilFourFifthsOfItsLife(t *testing.T) {
	api := &tokenAPI{clock: clocktesting.NewFakeClock(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))}
	source := identity.NewTokenSource(api.serviceAccounts(t).CoreV1().ServiceAccounts(namespace), agentAccount)
	identity.SetClock(source, api.clock)

	first, err := source.Token(ctx, identity.AudienceMCP)
	require.NoError(t, err)
	require.EqualValues(t, 1, api.issued.Load())

	api.clock.Step(47 * time.Minute)
	again, err := source.Token(ctx, identity.AudienceMCP)
	require.NoError(t, err)
	require.Equal(t, first, again, "kept within four fifths of an hour")
	require.EqualValues(t, 1, api.issued.Load())

	api.clock.Step(time.Minute)
	renewed, err := source.Token(ctx, identity.AudienceMCP)
	require.NoError(t, err)
	require.NotEqual(t, first, renewed, "issued again at four fifths of an hour")
	require.EqualValues(t, 2, api.issued.Load())

	other, err := source.Token(ctx, identity.AudienceAgent)
	require.NoError(t, err)
	require.NotEqual(t, renewed, other, "a token of its own for another audience")
	require.EqualValues(t, 3, api.issued.Load())
	kept, err := source.Token(ctx, identity.AudienceMCP)
	require.NoError(t, err)
	require.Equal(t, renewed, kept)
	require.EqualValues(t, 3, api.issued.Load())
}

func TestTheTokenSourceIssuesOnceForCallsAtOnce(t *testing.T) {
	api := &tokenAPI{clock: clocktesting.NewFakeClock(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))}
	source := identity.NewTokenSource(api.serviceAccounts(t).CoreV1().ServiceAccounts(namespace), agentAccount)
	identity.SetClock(source, api.clock)

	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			_, err := source.Token(ctx, identity.AudienceMCP)
			require.NoError(t, err)
		})
	}
	wg.Wait()
	require.EqualValues(t, 1, api.issued.Load())
}

func TestAFileTokenIsReadOnEveryCall(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	read := identity.FileToken(path)

	_, err := read()
	require.Error(t, err, "no file yet")

	for range 2 {
		token := randomToken()
		require.NoError(t, os.WriteFile(path, []byte(token+"\n"), 0o600))
		got, err := read()
		require.NoError(t, err)
		require.Equal(t, token, got)
	}

	require.NoError(t, os.WriteFile(path, nil, 0o600))
	_, err = read()
	require.Error(t, err, "an empty file holds no token")
}
