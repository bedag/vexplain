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
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/serializer"
	"k8s.io/apiserver/pkg/apis/apiserver"
	"k8s.io/apiserver/pkg/apis/apiserver/install"
	"k8s.io/apiserver/pkg/apis/apiserver/validation"
	authenticationcel "k8s.io/apiserver/pkg/authentication/cel"
	"k8s.io/apiserver/pkg/server/dynamiccertificates"
	"k8s.io/apiserver/plugin/pkg/authenticator/token/oidc"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
)

// Providers checks the tokens of the issuers that an AuthenticationConfiguration names, with the kube-apiserver's own
// code: each issuer's keys, audiences, claim mappings and validation rules apply as they would there.
type Providers struct {
	issuers        []string
	authenticators []oidc.AuthenticatorTokenWithHealthCheck
}

// LoadProviders reads and validates the file, and refuses a claim mapping without a prefix for the name or the
// groups, a file that names no issuer and one that lets anonymous callers in. The providers fetch their keys in the
// background for as long as ctx lives; a token that comes before an issuer's keys are known is refused.
func LoadProviders(ctx context.Context, path string) (*Providers, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read the authentication configuration: %w", err)
	}
	scheme := runtime.NewScheme()
	install.Install(scheme)
	decoded, err := runtime.Decode(serializer.NewCodecFactory(scheme, serializer.EnableStrict).UniversalDecoder(), data)
	if err != nil {
		return nil, fmt.Errorf("decode the authentication configuration %s: %w", path, err)
	}
	conf, ok := decoded.(*apiserver.AuthenticationConfiguration)
	if !ok {
		return nil, fmt.Errorf("%s holds a %T, not an AuthenticationConfiguration", path, decoded)
	}
	if conf.Anonymous != nil {
		return nil, fmt.Errorf("%s sets anonymous, which vexplain-mcp doesn't take: every caller needs a token", path)
	}
	if len(conf.JWT) == 0 {
		return nil, fmt.Errorf("%s names no issuer under jwt, so nobody could sign in with it", path)
	}
	compiler := authenticationcel.NewDefaultCompiler()
	if err := validation.ValidateAuthenticationConfiguration(compiler, conf, nil).ToAggregate(); err != nil {
		return nil, fmt.Errorf("the authentication configuration %s isn't valid: %w", path, err)
	}
	p := &Providers{}
	for i, jwt := range conf.JWT {
		// A claim's value lands in the provider's namespace of names only with a prefix; an expression adds its own.
		for field, mapping := range map[string]apiserver.PrefixedClaimOrExpression{
			"username": jwt.ClaimMappings.Username, "groups": jwt.ClaimMappings.Groups} {
			if mapping.Claim != "" && (mapping.Prefix == nil || *mapping.Prefix == "") {
				return nil, fmt.Errorf("jwt[%d].claimMappings.%s of %s needs a prefix, so that the issuer's names "+
					"match no binding made for somebody else", i, field, path)
			}
		}
		var ca oidc.CAContentProvider
		if jwt.Issuer.CertificateAuthority != "" {
			if ca, err = dynamiccertificates.NewStaticCAContent("oidc-authenticator",
				[]byte(jwt.Issuer.CertificateAuthority)); err != nil {
				return nil, fmt.Errorf("the certificate authority of jwt[%d] of %s: %w", i, path, err)
			}
		}
		a, err := oidc.New(ctx, oidc.Options{JWTAuthenticator: jwt, CAContentProvider: ca, Compiler: compiler,
			SupportedSigningAlgs: oidc.AllValidSigningAlgorithms()})
		if err != nil {
			return nil, fmt.Errorf("jwt[%d] of %s: %w", i, path, err)
		}
		p.issuers = append(p.issuers, jwt.Issuer.URL)
		p.authenticators = append(p.authenticators, a)
	}
	return p, nil
}

// Authenticate checks a token whose issuer the file names; claimed is false for any other token. It refuses a token
// that the issuer's entry doesn't take, and one that names nobody, or a user or a group in system:, with an error that
// wraps auth.ErrInvalidToken. The error and the context's log say why in a fixed text, the log with the issuer;
// neither quotes the token, its claims or the provider's own error, which can hold a claim's value.
func (p *Providers) Authenticate(ctx context.Context, token string) (who Caller, claimed bool, err error) {
	for i, a := range p.authenticators {
		refuse := func(why string) error {
			logf.FromContext(ctx).Info("Refused a token of an identity provider", "issuer", p.issuers[i], "why", why)
			return fmt.Errorf("%w: %s", auth.ErrInvalidToken, why)
		}
		answer, ok, err := a.AuthenticateToken(ctx, token)
		switch {
		case err != nil && a.HealthCheck() != nil:
			// The keys are fetched after the start, and a token of the issuer comes before them.
			return Caller{}, true, refuse("the identity provider's keys aren't loaded yet")
		case err != nil:
			return Caller{}, true, refuse("the identity provider's token isn't valid")
		}
		if !ok {
			continue
		}
		who = Caller{Name: answer.User.GetName(), Groups: answer.User.GetGroups()}
		if who.Name == "" {
			return Caller{}, true, refuse("the identity provider's token names nobody")
		}
		if system(who.Name) || slices.ContainsFunc(who.Groups, system) {
			return Caller{}, true, refuse("the identity provider's token names a user or a group that starts " +
				"with system:, which are Kubernetes' own")
		}
		return who, true, nil
	}
	return Caller{}, false, nil
}

// system says whether a name or a group is one of Kubernetes' own.
func system(name string) bool {
	return strings.HasPrefix(name, "system:")
}

// Issuers returns the issuers' URLs, in the file's order, for the metadata.
func (p *Providers) Issuers() []string {
	return slices.Clone(p.issuers)
}
