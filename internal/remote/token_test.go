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

package remote_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/go-logr/logr/funcr"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/bedag/vexplain/internal/remote"
	"github.com/bedag/vexplain/internal/testenv"
)

// A renewed token goes into the hub's own Secret of the spoke, labelled with the Spoke's name and owned by the Spoke,
// so that it goes with the Spoke, and the admin's Secret stays as the admin wrote it. The spoke's TokenRequest API
// gives the new token, which works on the spoke and renews itself in turn.
func TestTheRenewedTokenGoesIntoTheHubsOwnSecret(t *testing.T) {
	obj := newSpoke(t, spokeCredentials(t))
	admin := adminSecret(t, obj)

	renewer := dueRenewer()
	// The first renewal creates the hub's Secret, and the second, with the first's token, updates it.
	for range 2 {
		cfg, err := remote.Config(ctx, hub.client, namespace, obj)
		require.NoError(t, err)
		expires, err := renewer.Renew(ctx, obj, cfg)
		require.NoError(t, err)
		require.WithinDuration(t, time.Now().Add(time.Hour), expires, time.Minute)

		own := ownSecret(t, obj)
		require.Equal(t, spoke.cfg.Host, string(own.Data[remote.ServerKey]), "the server that issued the token")
		require.Equal(t, remote.CAHash(spoke.cfg.CAData), string(own.Data[remote.CAHashKey]), "the CA bundle it was issued with")
		require.Equal(t, obj.Name, own.Labels[remote.SpokeLabel])
		require.True(t, metav1.IsControlledBy(own, obj), "the Spoke owns the hub's Secret")
		require.NotEqual(t, cfg.BearerToken, string(own.Data[remote.TokenKey]), "a new token")
	}

	require.Equal(t, admin.ResourceVersion, adminSecret(t, obj).ResourceVersion, "the admin's Secret is never written")
	cfg, err := remote.Config(ctx, hub.client, namespace, obj)
	require.NoError(t, err)
	id, err := clusterID(cfg)
	require.NoError(t, err)
	require.Equal(t, spokeID(t), id)
}

// verboseLog is a logger at the highest verbosity, as the manager's with --zap-log-level=10, which keeps what it logs.
type verboseLog struct {
	mu    sync.Mutex
	lines strings.Builder
}

// logger returns the logger, which logs every level.
func (v *verboseLog) logger() logr.Logger {
	return funcr.New(func(prefix, args string) {
		v.mu.Lock()
		defer v.mu.Unlock()
		fmt.Fprintln(&v.lines, prefix, args)
	}, funcr.Options{Verbosity: 10})
}

// String returns what the logger logged.
func (v *verboseLog) String() string {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.lines.String()
}

// client-go logs a call through its context's logger: from V(4) on its debug lines, and from V(8) on the bodies of the
// request and of the answer, which hold a token in a renewal, in the TokenRequest's answer and in the hub's own Secret.
// A renewal, with the config that the seam gives, logs neither, whatever the verbosity of the manager's logger.
func TestARenewalLogsNoTokenAtAnyVerbosity(t *testing.T) {
	log := &verboseLog{}
	verbose := logr.NewContext(ctx, log.logger())
	obj := newSpoke(t, spokeCredentials(t))

	cfg, err := remote.Config(verbose, hub.client, namespace, obj)
	require.NoError(t, err)
	_, err = dueRenewer().Renew(verbose, obj, cfg)
	require.NoError(t, err)

	renewed := string(ownSecret(t, obj).Data[remote.TokenKey])
	for _, part := range append(strings.Split(renewed, "."), base64.StdEncoding.EncodeToString([]byte(renewed)),
		base64.StdEncoding.EncodeToString([]byte(cfg.BearerToken))) {
		require.NotContains(t, log.String(), part, "the log holds the token")
	}
	require.NotContains(t, log.String(), "Response Body")
	require.NotContains(t, log.String(), "Request Body")
}

// The hub renews a token once it has lived half its lifetime, by its claims, and not before. It asks for a token of the
// lifetime that the hub sets, of the ServiceAccount that the token names.
func TestTheTokenIsRenewedAtHalfItsLifetime(t *testing.T) {
	// The test hands Renew the config itself, so the admin's Secret plays no part.
	obj := newSpoke(t, nil)
	issued := time.Date(2026, 11, 24, 8, 0, 0, 0, time.UTC)
	cfg := &rest.Config{BearerToken: testenv.UnsignedToken(namespace, testenv.HubAccount, issued, issued.Add(2*time.Hour))}
	now := issued
	var asked []string
	renewer := &remote.Renewer{Client: hub.client, Namespace: namespace, Lifetime: 24 * time.Hour,
		Now: func() time.Time { return now },
		Request: func(_ context.Context, got *rest.Config, ns, account string, seconds int64) (string, time.Time, error) {
			require.Same(t, cfg, got, "the request goes through the seam's config")
			asked = append(asked, fmt.Sprintf("%s/%s for %ds", ns, account, seconds))
			return "token-b", now.Add(24 * time.Hour), nil
		}}

	now = issued.Add(time.Hour - time.Second)
	expires, err := renewer.Renew(ctx, obj, cfg)
	require.NoError(t, err)
	require.WithinDuration(t, issued.Add(2*time.Hour), expires, 0, "the token in use")
	require.Empty(t, asked)
	err = hub.client.Get(ctx, client.ObjectKey{Namespace: namespace, Name: remote.TokenSecretName(obj.Name)},
		&corev1.Secret{})
	require.True(t, apierrors.IsNotFound(err), "no Secret of the hub's yet: %v", err)

	now = issued.Add(time.Hour)
	expires, err = renewer.Renew(ctx, obj, cfg)
	require.NoError(t, err)
	require.WithinDuration(t, now.Add(24*time.Hour), expires, 0, "the new token")
	require.Equal(t, []string{"vexplain-system/vexplain-hub for 86400s"}, asked)
	require.Equal(t, "token-b", string(ownSecret(t, obj).Data[remote.TokenKey]))
}

// A token from a Secret of type kubernetes.io/service-account-token, as Kubernetes made them before bound tokens,
// names its ServiceAccount in its subject and in flat claims only, and says no expiry. The hub renews it at once, for
// the account of its subject.
func TestALegacyTokenIsRenewedForTheAccountOfItsSubject(t *testing.T) {
	obj := newSpoke(t, nil)
	encode := func(v any) string {
		raw, err := json.Marshal(v)
		require.NoError(t, err)
		return base64.RawURLEncoding.EncodeToString(raw)
	}
	legacy := encode(map[string]string{"alg": "RS256"}) + "." + encode(map[string]string{
		"iss":                                    "kubernetes/serviceaccount",
		"kubernetes.io/serviceaccount/namespace": namespace,
		"kubernetes.io/serviceaccount/service-account.name": testenv.HubAccount,
		"sub": "system:serviceaccount:" + namespace + ":" + testenv.HubAccount,
	}) + ".unsigned"
	var asked []string
	renewer := &remote.Renewer{Client: hub.client, Namespace: namespace, Lifetime: time.Hour,
		Request: func(_ context.Context, _ *rest.Config, ns, account string, _ int64) (string, time.Time, error) {
			asked = append(asked, ns+"/"+account)
			return "token-b", time.Now().Add(time.Hour), nil
		}}

	_, err := renewer.Renew(ctx, obj, &rest.Config{BearerToken: legacy})
	require.NoError(t, err)
	require.Equal(t, []string{namespace + "/" + testenv.HubAccount}, asked)
}

// The hub learns from a token which ServiceAccount to renew, so a token that names none, or whose claims can't be
// read, is refused, and the spoke is asked nothing.
func TestATokenThatNamesNoServiceAccountIsNotRenewed(t *testing.T) {
	obj := newSpoke(t, nil)
	renewer := &remote.Renewer{Client: hub.client, Namespace: namespace, Lifetime: time.Hour,
		Request: func(context.Context, *rest.Config, string, string, int64) (string, time.Time, error) {
			t.Fatal("the spoke was asked for a token")
			return "", time.Time{}, nil
		}}
	for _, token := range []string{
		testenv.UnsignedToken("", "", time.Now().Add(-time.Hour), time.Now()),
		"an-opaque-token",
	} {
		_, err := renewer.Renew(ctx, obj, &rest.Config{BearerToken: token})
		require.ErrorIs(t, err, remote.ErrNotRenewable)
		require.NotContains(t, err.Error(), token, "the error holds no token")
	}
}

// The hub requests the token of its own cluster itself: through its in-cluster config, with the hub manager's own
// credentials, for the account that the Spoke names, when it holds none, when the one it holds has lived half its
// lifetime, or at once. It writes the token into its own Secret, pinned to the in-cluster address and CA bundle, and
// owned by the Spoke.
func TestRenewInClusterAsksForTheNamedAccountThroughTheHubsCredentials(t *testing.T) {
	obj := inClusterSpoke(t, testenv.HubAccount)
	local := spoke.cfg
	issued := time.Date(2026, 11, 24, 8, 0, 0, 0, time.UTC)
	now := issued
	var asked []string
	renewer := &remote.Renewer{Client: hub.client, Namespace: namespace, Lifetime: 24 * time.Hour,
		Now: func() time.Time { return now },
		Request: func(_ context.Context, got *rest.Config, ns, account string, seconds int64) (string, time.Time, error) {
			require.Same(t, local, got, "the request goes with the hub manager's own credentials")
			asked = append(asked, fmt.Sprintf("%s/%s for %ds", ns, account, seconds))
			return fmt.Sprintf("token-%d", len(asked)), now.Add(24 * time.Hour), nil
		}}

	expires, err := renewer.RenewInCluster(ctx, obj, local, nil, false)
	require.NoError(t, err)
	require.WithinDuration(t, now.Add(24*time.Hour), expires, 0)
	require.Equal(t, []string{"vexplain-system/vexplain-hub for 86400s"}, asked)
	own := ownSecret(t, obj)
	require.Equal(t, "token-1", string(own.Data[remote.TokenKey]))
	require.Equal(t, local.Host, string(own.Data[remote.ServerKey]))
	require.Equal(t, remote.CAHash(local.CAData), string(own.Data[remote.CAHashKey]))
	require.Equal(t, obj.Name, own.Labels[remote.SpokeLabel])
	require.True(t, metav1.IsControlledBy(own, obj), "the Spoke owns the hub's Secret")

	held := &rest.Config{BearerToken: testenv.UnsignedToken(namespace, testenv.HubAccount, issued, issued.Add(2*time.Hour))}
	now = issued.Add(time.Hour - time.Second)
	expires, err = renewer.RenewInCluster(ctx, obj, local, held, false)
	require.NoError(t, err)
	require.WithinDuration(t, issued.Add(2*time.Hour), expires, 0, "the token in use")
	require.Len(t, asked, 1)
	_, err = renewer.RenewInCluster(ctx, obj, local, held, true)
	require.NoError(t, err)
	require.Len(t, asked, 2, "at once")
	now = issued.Add(time.Hour)
	_, err = renewer.RenewInCluster(ctx, obj, local, held, false)
	require.NoError(t, err)
	require.Len(t, asked, 3, "at half its lifetime")
	require.Equal(t, "token-3", string(ownSecret(t, obj).Data[remote.TokenKey]))
}

// The hub requests the token of vexplain-hub alone, whatever its manager's roles grant: they grant the token of the
// manager's own account too, which no Spoke may take. A Spoke that names another account is refused before any request,
// though the hub holds a token of it that isn't due, with a refusal that names the account and says why, and the hub
// writes no Secret. The cluster's own refusal of vexplain-hub's token reads the same.
func TestRenewInClusterRequestsNoTokenOfAnotherAccount(t *testing.T) {
	var asked []string
	renewer := &remote.Renewer{Client: hub.client, Namespace: namespace, Lifetime: time.Hour,
		Request: func(_ context.Context, _ *rest.Config, _, account string, _ int64) (string, time.Time, error) {
			asked = append(asked, account)
			if account == testenv.HubAccount {
				return "", time.Time{}, apierrors.NewForbidden(schema.GroupResource{Resource: "serviceaccounts"}, account,
					errors.New("the role is missing"))
			}
			return "token-a", time.Now().Add(time.Hour), nil
		}}
	held := &rest.Config{BearerToken: testenv.UnsignedToken(namespace, "vexplain-hub-controller-manager", time.Now(),
		time.Now().Add(time.Hour))}

	for _, account := range []string{"vexplain-hub-controller-manager", "vexplain-other"} {
		obj := inClusterSpoke(t, account)
		for _, cfg := range []*rest.Config{nil, held} {
			_, err := renewer.RenewInCluster(ctx, obj, spoke.cfg, cfg, false)
			require.ErrorIs(t, err, remote.ErrNotRenewable)
			require.ErrorContains(t, err, namespace+"/"+account)
			require.ErrorContains(t, err, "may request tokens of vexplain-hub alone")
		}
		err := hub.client.Get(ctx, client.ObjectKey{Namespace: namespace, Name: remote.TokenSecretName(obj.Name)},
			&corev1.Secret{})
		require.True(t, apierrors.IsNotFound(err), "no Secret of the hub's: %v", err)
	}
	require.Empty(t, asked, "the hub asked for a token of another account")

	_, err := renewer.RenewInCluster(ctx, inClusterSpoke(t, testenv.HubAccount), spoke.cfg, nil, true)
	require.True(t, apierrors.IsForbidden(err), "%v", err)
	require.ErrorContains(t, err, "may request tokens of vexplain-hub alone")
	require.Equal(t, []string{testenv.HubAccount}, asked)
}

// A write of the hub's own Secret can fail with a text that echoes what it was sent, as an admission webhook's denial
// can: the error of a renewal never carries the token that the cluster just issued, whichever cluster issued it.
func TestARenewalWhoseWriteFailsHoldsNoNewToken(t *testing.T) {
	const issued = "a-token-that-the-cluster-just-issued"
	hubClient, err := client.NewWithWatch(hub.cfg, client.Options{Scheme: scheme})
	require.NoError(t, err)
	echoing := interceptor.NewClient(hubClient, interceptor.Funcs{
		Create: func(_ context.Context, _ client.WithWatch, obj client.Object, _ ...client.CreateOption) error {
			return fmt.Errorf("denied the Secret holding %s", obj.(*corev1.Secret).Data[remote.TokenKey])
		}})
	renewer := &remote.Renewer{Client: echoing, Namespace: namespace, Lifetime: time.Hour,
		Request: func(context.Context, *rest.Config, string, string, int64) (string, time.Time, error) {
			return issued, time.Now().Add(time.Hour), nil
		}}
	held := &rest.Config{Host: spoke.cfg.Host, TLSClientConfig: rest.TLSClientConfig{CAData: spoke.cfg.CAData},
		BearerToken: testenv.UnsignedToken(namespace, testenv.HubAccount, time.Now(), time.Now().Add(time.Hour))}

	_, err = renewer.RenewNow(ctx, newSpoke(t, nil), held)
	require.ErrorContains(t, err, "denied the Secret", "a remote spoke")
	_, inCluster := renewer.RenewInCluster(ctx, inClusterSpoke(t, testenv.HubAccount), spoke.cfg, nil, true)
	require.ErrorContains(t, inCluster, "denied the Secret", "the hub's own cluster")
	for _, err := range []error{err, inCluster} {
		require.NotContains(t, err.Error(), issued)
	}
}
