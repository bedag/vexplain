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

package identity

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	authenticationv1client "k8s.io/client-go/kubernetes/typed/authentication/v1"
	corev1client "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/utils/clock"
)

// tokenLifetime is how long a token that a TokenSource asks for lives.
const tokenLifetime = time.Hour

// ErrAPIAudience is the error of a token for an audience that the API server itself takes: wherever it went, it would
// act on the Kubernetes API as the manager, so it is never sent.
var ErrAPIAudience = errors.New("the API server itself takes a token for the audience")

// TokenSource issues the manager's own token for an audience, through the TokenRequest API, and keeps it for four
// fifths of its life. A token that the API server takes for its own audiences is never given out. It is safe for use
// from several goroutines.
type TokenSource struct {
	tokens         corev1client.ServiceAccountInterface
	reviews        authenticationv1client.TokenReviewInterface
	serviceAccount string
	clock          clock.PassiveClock

	// mu guards kept, and is held while a token is issued, so that calls at once issue one token.
	mu   sync.Mutex
	kept map[string]keptToken
}

// keptToken is a token, and when it is issued anew.
type keptToken struct {
	token   string
	renewal time.Time
}

// NewTokenSource returns a TokenSource of the ServiceAccount serviceAccount, whose tokens it asks of tokens: the
// ServiceAccounts of its namespace, and checks with reviews.
func NewTokenSource(tokens corev1client.ServiceAccountInterface, reviews authenticationv1client.TokenReviewInterface,
	serviceAccount string) *TokenSource {
	return &TokenSource{tokens: tokens, reviews: reviews, serviceAccount: serviceAccount, clock: clock.RealClock{},
		kept: map[string]keptToken{}}
}

// Token returns a token of the ServiceAccount for the audience: the one it keeps, until four fifths of its life as the
// API server returned it have passed, or else a new one.
func (s *TokenSource) Token(ctx context.Context, audience string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.clock.Now()
	if kept, ok := s.kept[audience]; ok && now.Before(kept.renewal) {
		return kept.token, nil
	}
	seconds := int64(tokenLifetime / time.Second)
	answer, err := s.tokens.CreateToken(ctx, s.serviceAccount, &authenticationv1.TokenRequest{
		Spec: authenticationv1.TokenRequestSpec{Audiences: []string{audience}, ExpirationSeconds: &seconds},
	}, metav1.CreateOptions{})
	if err != nil {
		return "", fmt.Errorf("ask for a token of the ServiceAccount %s for the audience %s: %w",
			s.serviceAccount, audience, err)
	}
	// An answer without a token, or with a token that has no life left, is refused and nothing of it kept.
	if answer.Status.Token == "" {
		return "", fmt.Errorf("the API server gave no token of the ServiceAccount %s for the audience %s",
			s.serviceAccount, audience)
	}
	if !answer.Status.ExpirationTimestamp.After(now) {
		return "", fmt.Errorf("the API server gave a token of the ServiceAccount %s for the audience %s that "+
			"expires at %s, not after now", s.serviceAccount, audience, answer.Status.ExpirationTimestamp.UTC())
	}
	// A review that names no audience checks the token against the API server's own: an audience such as the API
	// server's would make the token a credential of the cluster wherever it goes.
	review, err := s.reviews.Create(ctx, &authenticationv1.TokenReview{
		Spec: authenticationv1.TokenReviewSpec{Token: answer.Status.Token}}, metav1.CreateOptions{})
	if err != nil {
		return "", fmt.Errorf("check that the API server doesn't take the token for the audience %s: %w", audience, err)
	}
	if review.Status.Authenticated {
		return "", fmt.Errorf("%w %s, so it is never sent", ErrAPIAudience, audience)
	}
	life := answer.Status.ExpirationTimestamp.Sub(now)
	s.kept[audience] = keptToken{token: answer.Status.Token, renewal: now.Add(life * 4 / 5)}
	return answer.Status.Token, nil
}

// FileToken reads a projected token on every call, since the kubelet renews the file.
func FileToken(path string) func() (string, error) {
	return func() (string, error) {
		raw, err := os.ReadFile(path)
		if err != nil {
			return "", fmt.Errorf("read the token: %w", err)
		}
		token := strings.TrimSpace(string(raw))
		if token == "" {
			return "", fmt.Errorf("the token file %s is empty", path)
		}
		return token, nil
	}
}
