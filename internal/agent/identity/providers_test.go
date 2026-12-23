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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/go-logr/logr/funcr"
	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/stretchr/testify/require"
	authenticationv1 "k8s.io/api/authentication/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	ctrlfake "sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/bedag/vexplain/internal/agent/identity"
)

func TestAProvidersTokenSignsIn(t *testing.T) {
	p := newStandIn(t)
	providers := p.load(t, prefixed)
	require.Equal(t, []string{issuer}, providers.Issuers())

	who, claimed, err := providers.Authenticate(ctx, sign(t, p.key, p.claims()))
	require.NoError(t, err)
	require.True(t, claimed)
	require.Equal(t, identity.Caller{Name: "idp:alice", Groups: []string{"idp:soc"}}, who)

	// The Verifier passes the caller on to the MCP SDK, without a TokenReview.
	c := ctrlfake.NewClientBuilder().WithInterceptorFuncs(interceptor.Funcs{
		Create: func(context.Context, client.WithWatch, client.Object, ...client.CreateOption) error {
			t.Error("a provider's token went to the TokenReview")
			return nil
		},
	}).Build()
	recorder, info := serveWith(identity.Verifier(c, identity.AudienceMCP, providers), sign(t, p.key, p.claims()))
	require.Equal(t, http.StatusOK, recorder.Code)
	require.Equal(t, "idp:alice", info.UserID)
	require.Equal(t, []string{"idp:soc"}, info.Extra["groups"])
}

func TestTokensThatAreRefused(t *testing.T) {
	p := newStandIn(t)
	for name, c := range map[string]struct {
		mappings map[string]any
		otherKey bool
		change   func(claims map[string]any)
	}{
		"another key": {otherKey: true},
		"another audience": {change: func(claims map[string]any) {
			claims["aud"] = identity.AudienceAgent
		}},
		"expired": {change: func(claims map[string]any) {
			claims["iat"] = time.Now().Add(-time.Hour).Unix()
			claims["exp"] = time.Now().Add(-time.Minute).Unix()
		}},
		"without a name": {change: func(claims map[string]any) { delete(claims, nameClaim) }},
		"a name in system: from an expression": {
			mappings: mappings(expression("'system:admin'"), claim(groupsClaim))},
		"a group in system: from an expression": {
			mappings: mappings(claim(nameClaim), expression("['system:masters']"))},
	} {
		t.Run(name, func(t *testing.T) {
			mappings := c.mappings
			if mappings == nil {
				mappings = prefixed
			}
			providers := p.load(t, mappings)
			claims := p.claims()
			if c.change != nil {
				c.change(claims)
			}
			key := p.key
			if c.otherKey {
				key = newKey(t)
			}
			token := sign(t, key, claims)

			var logged strings.Builder
			log := funcr.New(func(prefix, args string) { logged.WriteString(prefix + " " + args + "\n") },
				funcr.Options{})
			who, claimed, err := providers.Authenticate(logr.NewContext(ctx, log), token)
			require.True(t, claimed, "the issuer is the file's")
			require.ErrorIs(t, err, auth.ErrInvalidToken)
			require.Empty(t, who)
			require.Contains(t, logged.String(), issuer, "the log names the issuer")
			for what, text := range map[string]string{"the error": err.Error(), "the log": logged.String()} {
				requireNoPieceOf(t, token, text)
				// The claims' values, and the audience that the provider's own error would quote.
				for _, claim := range []string{"alice", "admin", "masters", "soc", identity.AudienceAgent} {
					require.NotContains(t, text, claim, "%s quotes no claim", what)
				}
			}
		})
	}
}

func TestAFileWithoutAPrefixIsRefused(t *testing.T) {
	for name, mappings := range map[string]string{
		"username": `
      username: {claim: preferred_username, prefix: ""}
      groups: {claim: groups, prefix: "idp:"}`,
		"groups": `
      username: {claim: preferred_username, prefix: "idp:"}
      groups: {claim: groups, prefix: ""}`,
		"username without the key": `
      username: {claim: preferred_username}
      groups: {claim: groups, prefix: "idp:"}`,
		"groups without the key": `
      username: {claim: preferred_username, prefix: "idp:"}
      groups: {claim: groups}`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := identity.LoadProviders(t.Context(), writeFile(t, `apiVersion: apiserver.config.k8s.io/v1
kind: AuthenticationConfiguration
jwt:
  - issuer:
      url: https://idp.example
      audiences: [vexplain-mcp]
    claimMappings:`+mappings+"\n"))
			require.ErrorContains(t, err, "prefix")
		})
	}
}

func TestAFileWithoutAnIssuerIsRefused(t *testing.T) {
	_, err := identity.LoadProviders(t.Context(), writeFile(t, `apiVersion: apiserver.config.k8s.io/v1
kind: AuthenticationConfiguration
jwt: []
`))
	require.ErrorContains(t, err, "names no issuer")
}

func TestAFileThatLetsAnybodyInIsRefused(t *testing.T) {
	_, err := identity.LoadProviders(t.Context(), writeFile(t, `apiVersion: apiserver.config.k8s.io/v1
kind: AuthenticationConfiguration
anonymous:
  enabled: true
jwt:
  - issuer:
      url: https://idp.example
      audiences: [vexplain-mcp]
    claimMappings:
      username: {claim: preferred_username, prefix: "idp:"}
      groups: {claim: groups, prefix: "idp:"}
`))
	require.ErrorContains(t, err, "anonymous")
}

func TestAServiceAccountsTokenStillWorks(t *testing.T) {
	p := newStandIn(t)
	providers := p.load(t, prefixed)
	account := identity.ServiceAccountName(namespace, agentAccount)
	var reviewed []string
	c := ctrlfake.NewClientBuilder().WithInterceptorFuncs(interceptor.Funcs{
		Create: func(_ context.Context, _ client.WithWatch, obj client.Object, _ ...client.CreateOption) error {
			review := obj.(*authenticationv1.TokenReview)
			reviewed = append(reviewed, review.Spec.Token)
			review.Status = authenticationv1.TokenReviewStatus{Authenticated: true,
				User: authenticationv1.UserInfo{Username: account}, Audiences: review.Spec.Audiences}
			return nil
		},
	}).Build()
	verify := identity.Verifier(c, identity.AudienceMCP, providers)

	another := p.claims()
	another["iss"] = "https://kubernetes.default.svc.cluster.local"
	tokens := []string{randomToken(), sign(t, p.key, another)}
	for _, token := range tokens {
		recorder, info := serveWith(verify, token)
		require.Equal(t, http.StatusOK, recorder.Code)
		require.Equal(t, account, info.UserID)
	}
	require.Equal(t, tokens, reviewed, "a token of an issuer that the file doesn't name goes to the TokenReview")

	recorder, _ := serveWith(verify, sign(t, p.key, p.claims()))
	require.Equal(t, http.StatusOK, recorder.Code)
	require.Len(t, reviewed, len(tokens), "the file's issuer's token doesn't")
}

// serveWith sends a request with token to a handler behind the MCP SDK's check of a bearer token by verify, and
// returns the answer, with the TokenInfo that reached the handler.
func serveWith(verify auth.TokenVerifier, token string) (*httptest.ResponseRecorder, *auth.TokenInfo) {
	var info *auth.TokenInfo
	handler := auth.RequireBearerToken(verify, &auth.RequireBearerTokenOptions{AllowMissingExpiration: true})(
		http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			info = auth.TokenInfoFromContext(r.Context())
		}))
	request := httptest.NewRequestWithContext(ctx, http.MethodPost, "/mcp", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	return recorder, info
}

// A provider's keys are fetched after the start: a token that comes before them is refused, and the refusal says why.
func TestATokenBeforeTheKeysIsRefused(t *testing.T) {
	p := newStandIn(t)
	unreachable := httptest.NewTLSServer(http.NotFoundHandler())
	unreachable.Close()
	providers, err := identity.LoadProviders(t.Context(),
		p.file(t, prefixed, unreachable.URL+"/.well-known/openid-configuration"))
	require.NoError(t, err)

	_, claimed, err := providers.Authenticate(ctx, sign(t, p.key, p.claims()))
	require.True(t, claimed)
	require.ErrorIs(t, err, auth.ErrInvalidToken)
	require.EqualError(t, err, auth.ErrInvalidToken.Error()+": the identity provider's keys aren't loaded yet")
}
