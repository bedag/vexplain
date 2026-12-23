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

// Package identity says who calls the triage plane's servers, and what the caller may read: a caller presents a
// Kubernetes ServiceAccount token issued for the server's audience, which the API server reviews, and a
// SubjectAccessReview says what it may do. A person can present a token of an identity provider instead, which
// Providers checks as the kube-apiserver would. It also gives the manager and the runner tokens of their own to call
// with.
//
// No error of the package holds a token or a part of one.
package identity

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/auth"
	authenticationv1 "k8s.io/api/authentication/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	"k8s.io/apiserver/pkg/authentication/serviceaccount"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
)

// The audiences that the triage plane's servers take tokens for.
const (
	AudienceMCP   = "vexplain-mcp"
	AudienceAgent = "vexplain-agent"
)

// Caller is who a valid token names.
type Caller struct {
	// Name is the user that the token names, such as system:serviceaccount:<namespace>:<name>.
	Name string
	// Groups are the groups that the API server gives the user.
	Groups []string
}

// Review asks the API server, with a TokenReview, who the token names, for the audience. It refuses an empty token, a
// token that the API server doesn't authenticate and a token issued for another audience, with an error that wraps
// auth.ErrInvalidToken and names the reason alone.
//
// shortcut: a review is asked on every call and never cached; cache it when a run's calls show up in the API server's
// load.
func Review(ctx context.Context, c client.Client, token, audience string) (Caller, error) {
	if audience == "" {
		return Caller{}, fmt.Errorf("no audience to review the token for")
	}
	if token == "" {
		return Caller{}, fmt.Errorf("%w: the token is empty", auth.ErrInvalidToken)
	}
	review := &authenticationv1.TokenReview{Spec: authenticationv1.TokenReviewSpec{
		Token: token, Audiences: []string{audience}}}
	if err := c.Create(ctx, review); err != nil {
		return Caller{}, fmt.Errorf("review the token: %w", err)
	}
	// The status's error is the API server's text, which could quote what it failed to parse of the token.
	if !review.Status.Authenticated || review.Status.User.Username == "" {
		return Caller{}, fmt.Errorf("%w: the API server doesn't authenticate the token for the audience %s",
			auth.ErrInvalidToken, audience)
	}
	// An authenticator that knows no audiences can authenticate a token whatever its audience; it says none.
	if !slices.Contains(review.Status.Audiences, audience) {
		return Caller{}, fmt.Errorf("%w: the token isn't issued for the audience %s", auth.ErrInvalidToken, audience)
	}
	return Caller{Name: review.Status.User.Username, Groups: review.Status.User.Groups}, nil
}

// ErrReviewFailed is what Verifier answers when the TokenReview itself fails: the SDK writes a verifier's error into
// the answer, so a caller that isn't authenticated learns nothing of the API server's error.
var ErrReviewFailed = errors.New("the token can't be reviewed now")

// Verifier is Review as the MCP SDK's auth.TokenVerifier: TokenInfo.UserID is the caller's name, Extra["groups"] its
// groups, as a []string. A token whose issuer p names is checked by p alone, and never reviewed; p may be nil. A
// refused token gives an error that wraps auth.ErrInvalidToken; a review that fails gives ErrReviewFailed, and the
// context's log gets its error. It sets no expiration, since a TokenReview returns none and every call is checked
// anew: its auth.RequireBearerToken needs AllowMissingExpiration.
func Verifier(c client.Client, audience string, p *Providers) auth.TokenVerifier {
	return func(ctx context.Context, token string, _ *http.Request) (*auth.TokenInfo, error) {
		if p != nil {
			if caller, claimed, err := p.Authenticate(ctx, token); claimed {
				if err != nil {
					return nil, err
				}
				return tokenInfo(caller), nil
			}
		}
		caller, err := Review(ctx, c, token, audience)
		if errors.Is(err, auth.ErrInvalidToken) {
			return nil, err
		}
		if err != nil {
			logf.FromContext(ctx).Error(err, "Could not review a token", "audience", audience)
			return nil, ErrReviewFailed
		}
		return tokenInfo(caller), nil
	}
}

func tokenInfo(caller Caller) *auth.TokenInfo {
	return &auth.TokenInfo{UserID: caller.Name, Extra: map[string]any{"groups": caller.Groups}}
}

// Allowed asks, with a SubjectAccessReview, whether the caller may do verb on the resource of the API group, in the
// namespace ("" for a cluster-scoped resource) and by name ("" for every name).
func Allowed(ctx context.Context, c client.Client, who Caller, verb, group, resource, namespace, name string) (
	bool, error) {
	review := &authorizationv1.SubjectAccessReview{Spec: authorizationv1.SubjectAccessReviewSpec{
		User:   who.Name,
		Groups: who.Groups,
		ResourceAttributes: &authorizationv1.ResourceAttributes{
			Verb: verb, Group: group, Resource: resource, Namespace: namespace, Name: name},
	}}
	if err := c.Create(ctx, review); err != nil {
		return false, fmt.Errorf("ask whether %s may %s %s: %w", who.Name, verb, resource, err)
	}
	return review.Status.Allowed, nil
}

// ServiceAccountName returns the user that a token of the ServiceAccount namespace/name names:
// system:serviceaccount:<namespace>:<name>.
func ServiceAccountName(namespace, name string) string {
	return serviceaccount.MakeUsername(namespace, name)
}

// Impersonating returns a copy of cfg whose requests act for who: a person with the groups from their token, or a
// ServiceAccount by its name alone, since Kubernetes knows its groups and refuses any other beside it. It sets neither
// extras nor a UID, which the right to act for people doesn't grant. A caller without a name makes a config that acts
// for nobody, whose requests run as cfg's own account: a caller of this refuses such a caller first.
func Impersonating(cfg *rest.Config, who Caller) *rest.Config {
	acting := rest.CopyConfig(cfg)
	acting.Impersonate = rest.ImpersonationConfig{UserName: who.Name}
	if !strings.HasPrefix(who.Name, serviceaccount.ServiceAccountUsernamePrefix) {
		acting.Impersonate.Groups = slices.Clone(who.Groups)
	}
	return acting
}
