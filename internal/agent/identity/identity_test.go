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
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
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
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	k8stesting "k8s.io/client-go/testing"
	clocktesting "k8s.io/utils/clock/testing"
	"sigs.k8s.io/controller-runtime/pkg/client"
	ctrlfake "sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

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
	token, err := identity.NewTokenSource(tokens.CoreV1().ServiceAccounts(namespace), tokens.AuthenticationV1().TokenReviews(),
		account).Token(ctx, audience)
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

var _ = Describe("TokenSource", func() {
	// The API server's own audience is the one that a token request without audiences gets: a token of the manager for
	// it would act on the Kubernetes API as the manager, wherever it is sent.
	It("refuses a token that the API server itself takes, and names its audience", func() {
		answer, err := tokens.CoreV1().ServiceAccounts(namespace).CreateToken(ctx, agentAccount,
			&authenticationv1.TokenRequest{}, metav1.CreateOptions{})
		Expect(err).NotTo(HaveOccurred())
		Expect(answer.Spec.Audiences).NotTo(BeEmpty())
		own := answer.Spec.Audiences[0]

		source := identity.NewTokenSource(tokens.CoreV1().ServiceAccounts(namespace), tokens.AuthenticationV1().TokenReviews(),
			agentAccount)
		token, err := source.Token(ctx, own)
		Expect(err).To(MatchError(identity.ErrAPIAudience))
		Expect(err.Error()).To(ContainSubstring(own))
		Expect(token).To(BeEmpty())

		By("issuing a token for an audience of its own")
		token, err = source.Token(ctx, "agent-a")
		Expect(err).NotTo(HaveOccurred())
		Expect(token).NotTo(BeEmpty())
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
		handler := auth.RequireBearerToken(identity.Verifier(k8sClient, identity.AudienceMCP, nil),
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

// givenLife is how long a token of tokenAPI lives: shorter than the hour that a TokenSource asks for, so that a source
// that renewed by the life it asked for would keep a token too long.
const givenLife = 10 * time.Minute

// tokenAPI is a fake of the TokenRequest API that counts the tokens it issues. It answers with status, or, when status
// is nil, with a new token that lives givenLife from the time on clock. Its reactor runs on the goroutine of the call,
// so it asserts and never requires.
type tokenAPI struct {
	clock  *clocktesting.FakeClock
	status func(now time.Time) authenticationv1.TokenRequestStatus
	issued atomic.Int32
	// apiServerTakes makes the API server authenticate every token that it reviews, and reviewed counts the reviews.
	apiServerTakes atomic.Bool
	reviewed       atomic.Int32
}

// A token for an audience is checked once it is issued, before it is first sent: one that the API server takes for
// its own audiences is refused, with an error that names the audience, and nothing of it is kept.
func TestTheTokenSourceRefusesATokenThatTheAPIServerTakes(t *testing.T) {
	api, source := newTokenSource(t)
	api.apiServerTakes.Store(true)
	token, err := source.Token(ctx, "https://kubernetes.default.svc")
	require.ErrorIs(t, err, identity.ErrAPIAudience)
	require.ErrorContains(t, err, "https://kubernetes.default.svc")
	require.Empty(t, token)

	api.apiServerTakes.Store(false)
	token, err = source.Token(ctx, "agent-a")
	require.NoError(t, err)
	require.NotEmpty(t, token)
	kept, err := source.Token(ctx, "agent-a")
	require.NoError(t, err)
	require.Equal(t, token, kept)
	require.EqualValues(t, 2, api.reviewed.Load(), "a kept token isn't reviewed again")
}

// newTokenSource returns a fake of the TokenRequest API, and a TokenSource that asks it for tokens of agentAccount on
// the fake's clock.
func newTokenSource(t *testing.T) (*tokenAPI, *identity.TokenSource) {
	api := &tokenAPI{clock: clocktesting.NewFakeClock(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))}
	clientset := fake.NewClientset()
	clientset.PrependReactor("create", "serviceaccounts",
		func(action k8stesting.Action) (bool, runtime.Object, error) {
			create := action.(k8stesting.CreateAction)
			assert.Equal(t, "token", create.GetSubresource())
			request := create.GetObject().(*authenticationv1.TokenRequest)
			assert.Len(t, request.Spec.Audiences, 1)
			if assert.NotNil(t, request.Spec.ExpirationSeconds) {
				assert.EqualValues(t, 3600, *request.Spec.ExpirationSeconds, "asks for an hour")
			}
			api.issued.Add(1)
			status := authenticationv1.TokenRequestStatus{Token: randomToken(),
				ExpirationTimestamp: metav1.NewTime(api.clock.Now().Add(givenLife))}
			if api.status != nil {
				status = api.status(api.clock.Now())
			}
			return true, &authenticationv1.TokenRequest{Status: status}, nil
		})
	clientset.PrependReactor("create", "tokenreviews",
		func(action k8stesting.Action) (bool, runtime.Object, error) {
			review := action.(k8stesting.CreateAction).GetObject().(*authenticationv1.TokenReview)
			assert.Empty(t, review.Spec.Audiences, "the review names no audience, so the API server's own apply")
			api.reviewed.Add(1)
			return true, &authenticationv1.TokenReview{Status: authenticationv1.TokenReviewStatus{
				Authenticated: api.apiServerTakes.Load()}}, nil
		})
	source := identity.NewTokenSource(clientset.CoreV1().ServiceAccounts(namespace), clientset.AuthenticationV1().TokenReviews(),
		agentAccount)
	identity.SetClock(source, api.clock)
	return api, source
}

func TestTheTokenSourceKeepsATokenUntilFourFifthsOfItsLife(t *testing.T) {
	api, source := newTokenSource(t)

	first, err := source.Token(ctx, identity.AudienceMCP)
	require.NoError(t, err)
	require.EqualValues(t, 1, api.issued.Load())

	api.clock.Step(7 * time.Minute)
	again, err := source.Token(ctx, identity.AudienceMCP)
	require.NoError(t, err)
	require.Equal(t, first, again, "kept within four fifths of the life that the API server gave")
	require.EqualValues(t, 1, api.issued.Load())

	api.clock.Step(time.Minute)
	renewed, err := source.Token(ctx, identity.AudienceMCP)
	require.NoError(t, err)
	require.NotEqual(t, first, renewed, "issued again at four fifths of the life that the API server gave")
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
	api, source := newTokenSource(t)

	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			_, err := source.Token(ctx, identity.AudienceMCP)
			assert.NoError(t, err)
		})
	}
	wg.Wait()
	require.EqualValues(t, 1, api.issued.Load())
}

func TestTheTokenSourceRefusesAnAnswerWithoutALife(t *testing.T) {
	for name, status := range map[string]func(now time.Time) authenticationv1.TokenRequestStatus{
		"no token": func(now time.Time) authenticationv1.TokenRequestStatus {
			return authenticationv1.TokenRequestStatus{ExpirationTimestamp: metav1.NewTime(now.Add(givenLife))}
		},
		"no expiration": func(time.Time) authenticationv1.TokenRequestStatus {
			return authenticationv1.TokenRequestStatus{Token: randomToken()}
		},
		"expired": func(now time.Time) authenticationv1.TokenRequestStatus {
			return authenticationv1.TokenRequestStatus{Token: randomToken(),
				ExpirationTimestamp: metav1.NewTime(now.Add(-time.Second))}
		},
		"expiring now": func(now time.Time) authenticationv1.TokenRequestStatus {
			return authenticationv1.TokenRequestStatus{Token: randomToken(), ExpirationTimestamp: metav1.NewTime(now)}
		},
	} {
		t.Run(name, func(t *testing.T) {
			api, source := newTokenSource(t)
			api.status = status
			_, err := source.Token(ctx, identity.AudienceMCP)
			require.Error(t, err)

			api.status = nil
			_, err = source.Token(ctx, identity.AudienceMCP)
			require.NoError(t, err)
			require.EqualValues(t, 2, api.issued.Load(), "nothing of the refused answer was kept")
		})
	}
}

// reviewer returns a client whose TokenReviews the API server answers with status, or fails with err.
func reviewer(status authenticationv1.TokenReviewStatus, err error) client.Client {
	return ctrlfake.NewClientBuilder().WithInterceptorFuncs(interceptor.Funcs{
		Create: func(_ context.Context, _ client.WithWatch, obj client.Object, _ ...client.CreateOption) error {
			if err != nil {
				return err
			}
			obj.(*authenticationv1.TokenReview).Status = status
			return nil
		},
	}).Build()
}

func TestAReviewChecksTheAudiencesThatTheAPIServerReturns(t *testing.T) {
	user := authenticationv1.UserInfo{Username: identity.ServiceAccountName(namespace, agentAccount)}
	token := randomToken()

	caller, err := identity.Review(ctx, reviewer(authenticationv1.TokenReviewStatus{Authenticated: true, User: user,
		Audiences: []string{identity.AudienceMCP}}, nil), token, identity.AudienceMCP)
	require.NoError(t, err)
	require.Equal(t, user.Username, caller.Name)

	for name, status := range map[string]authenticationv1.TokenReviewStatus{
		"no audiences":     {Authenticated: true, User: user},
		"another audience": {Authenticated: true, User: user, Audiences: []string{identity.AudienceAgent}},
		"no user":          {Authenticated: true, Audiences: []string{identity.AudienceMCP}},
	} {
		_, err := identity.Review(ctx, reviewer(status, nil), token, identity.AudienceMCP)
		require.ErrorIs(t, err, auth.ErrInvalidToken, name)
		requireNoPieceOf(t, token, err.Error())
	}
}

func TestAFailedReviewTellsTheCallerNothingOfIt(t *testing.T) {
	failure := errors.New("the API server of cluster-a is unreachable")
	c := reviewer(authenticationv1.TokenReviewStatus{}, failure)

	_, err := identity.Review(ctx, c, randomToken(), identity.AudienceMCP)
	require.ErrorIs(t, err, failure, "Review's Go caller gets the whole error")

	handler := auth.RequireBearerToken(identity.Verifier(c, identity.AudienceMCP, nil),
		&auth.RequireBearerTokenOptions{AllowMissingExpiration: true})(
		http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("the handler ran") }))
	request := httptest.NewRequestWithContext(ctx, http.MethodPost, "/mcp", nil)
	request.Header.Set("Authorization", "Bearer "+randomToken())
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	require.NotEqual(t, http.StatusOK, recorder.Code)
	require.Contains(t, recorder.Body.String(), identity.ErrReviewFailed.Error())
	require.NotContains(t, recorder.Body.String(), "cluster-a")
	require.NotContains(t, recorder.Body.String(), "unreachable")
}

// requireNoPieceOf fails when text holds a piece of token: any eight characters of it in a row.
func requireNoPieceOf(t *testing.T, token, text string) {
	t.Helper()
	for i := 0; i+8 <= len(token); i++ {
		require.NotContains(t, text, token[i:i+8], "the text holds a piece of the token")
	}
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

// issuer is the stand-in provider's issuer, which its discovery document names and its tokens carry; the document
// itself is at the stand-in's own address.
const issuer = "https://idp.example"

// keyID is the key id under which the stand-in provider publishes its key, and under which every token is signed.
const keyID = "key-a"

// standIn is a stand-in identity provider of the issuer: a TLS server with the discovery document and a JWKS of one RSA
// key.
type standIn struct {
	server *httptest.Server
	key    *rsa.PrivateKey
}

// newStandIn starts a stand-in provider, which the test closes.
func newStandIn(t *testing.T) *standIn {
	t.Helper()
	p := &standIn{key: newKey(t)}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(t, w, map[string]any{
			"issuer":                                issuer,
			"jwks_uri":                              p.server.URL + "/keys",
			"authorization_endpoint":                p.server.URL + "/authorize",
			"token_endpoint":                        p.server.URL + "/token",
			"response_types_supported":              []string{"code"},
			"subject_types_supported":               []string{"public"},
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(t, w, map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "use": "sig", "alg": "RS256", "kid": keyID,
			"n": base64.RawURLEncoding.EncodeToString(p.key.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(p.key.E)).Bytes()),
		}}})
	})
	p.server = httptest.NewTLSServer(mux)
	t.Cleanup(p.server.Close)
	return p
}

func newKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	return key
}

func writeJSON(t *testing.T, w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	assert.NoError(t, json.NewEncoder(w).Encode(v))
}

// claims returns the claims of a valid token of the stand-in for vexplain-mcp: alice, in the group soc.
func (p *standIn) claims() map[string]any {
	now := time.Now()
	return map[string]any{
		"iss": issuer, "aud": identity.AudienceMCP, "sub": "1f0c2a",
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		nameClaim: "alice", groupsClaim: []string{"soc"},
	}
}

// sign returns a JWT of claims, signed with key under keyID.
func sign(t *testing.T, key *rsa.PrivateKey, claims map[string]any) string {
	t.Helper()
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT","kid":"` + keyID + `"}`))
	body, err := json.Marshal(claims)
	require.NoError(t, err)
	signed := header + "." + base64.RawURLEncoding.EncodeToString(body)
	digest := sha256.Sum256([]byte(signed))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	require.NoError(t, err)
	return signed + "." + base64.RawURLEncoding.EncodeToString(signature)
}

// The claims of the stand-in's tokens that name the person and their groups.
const (
	nameClaim   = "preferred_username"
	groupsClaim = "groups"
)

// mappings are the claim mappings of a file, for the name and for the groups.
func mappings(username, groups map[string]any) map[string]any {
	return map[string]any{"username": username, "groups": groups}
}

// claim maps a claim with the prefix idp:.
func claim(name string) map[string]any {
	return map[string]any{"claim": name, "prefix": "idp:"}
}

// expression maps a CEL expression.
func expression(e string) map[string]any {
	return map[string]any{"expression": e}
}

// prefixed are the claim mappings of a well configured provider: the name and the groups with the prefix idp:.
var prefixed = mappings(claim(nameClaim), claim(groupsClaim))

// load writes an AuthenticationConfiguration that names the stand-in with mappings, loads it, and waits until the
// stand-in's keys are known.
func (p *standIn) load(t *testing.T, mappings map[string]any) *identity.Providers {
	t.Helper()
	providers, err := identity.LoadProviders(t.Context(),
		p.file(t, mappings, p.server.URL+"/.well-known/openid-configuration"))
	require.NoError(t, err)
	require.Eventually(t, func() bool { return identity.HealthCheck(providers) == nil }, 10*time.Second,
		10*time.Millisecond, "the stand-in's keys are known")
	return providers
}

// file writes a file of providers with one entry, the stand-in's issuer found at discovery, and returns its path.
func (p *standIn) file(t *testing.T, mappings map[string]any, discovery string) string {
	t.Helper()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.server.Certificate().Raw})
	file, err := json.Marshal(map[string]any{
		"apiVersion": "apiserver.config.k8s.io/v1",
		"kind":       "AuthenticationConfiguration",
		"jwt": []map[string]any{{
			"issuer": map[string]any{"url": issuer, "audiences": []string{identity.AudienceMCP},
				"discoveryURL":         discovery,
				"certificateAuthority": string(ca)},
			"claimMappings": mappings,
		}},
	})
	require.NoError(t, err)
	return writeFile(t, string(file))
}

// writeFile writes content into a file of the test's own, and returns its path.
func writeFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "authentication.yaml")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

// A request in a person's name carries their groups; one in a ServiceAccount's carries its name alone, since Kubernetes
// knows its groups and refuses any other beside it. Neither carries extras or a UID, which acting for people doesn't
// grant, and the config it was made from stays as it was.
func TestImpersonatingNamesThePersonOrTheServiceAccount(t *testing.T) {
	own := &rest.Config{Host: "https://kubernetes.example", BearerToken: "own"}

	const alice, soc = "idp:alice", "idp:soc"
	person := identity.Impersonating(own, identity.Caller{Name: alice, Groups: []string{soc}})
	require.Equal(t, rest.ImpersonationConfig{UserName: alice, Groups: []string{soc}}, person.Impersonate)
	require.Equal(t, "own", person.BearerToken, "the request carries vexplain-mcp's own token")

	robot := identity.Impersonating(own, identity.Caller{Name: identity.ServiceAccountName("soc", "robot"),
		Groups: []string{"system:serviceaccounts", "system:serviceaccounts:soc"}})
	require.Equal(t, rest.ImpersonationConfig{UserName: "system:serviceaccount:soc:robot"}, robot.Impersonate)

	require.Empty(t, own.Impersonate, "the own config acts for nobody")
}
