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
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/go-logr/logr/funcr"

	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	"github.com/bedag/vexplain/internal/remote"
	"github.com/bedag/vexplain/internal/testenv"
)

// A call to a spoke runs with a context whose logger drops the lines past V(3), whatever the logger's verbosity:
// client-go logs a call's debug lines from V(4) on, which can carry what the spoke answers. The context keeps its
// deadline and its cancellation, and a context without a logger gets one that logs nothing.
func TestQuietDropsTheDebugLinesOfACall(t *testing.T) {
	var lines []string
	verbose := funcr.New(func(_, args string) { lines = append(lines, args) }, funcr.Options{Verbosity: 10})
	deadline := time.Now().Add(time.Hour)
	parent, cancel := context.WithDeadline(logr.NewContext(ctx, verbose.WithName("call")), deadline)
	defer cancel()

	quiet := remote.Quiet(parent)
	logger := logr.FromContextOrDiscard(quiet)
	logger.V(3).Info("kept", "level", 3)
	logger.V(4).Info("dropped", "level", 4)
	logger.WithValues("spoke", "cluster-a").V(9).Info("dropped", "level", 9)
	logger.Error(errors.New("refused"), "kept")

	require.Len(t, lines, 2)
	require.Contains(t, lines[0], `"level"=3`)
	got, ok := quiet.Deadline()
	require.True(t, ok)
	require.Equal(t, deadline, got)
	cancel()
	require.ErrorIs(t, quiet.Err(), context.Canceled)
	require.False(t, logr.FromContextOrDiscard(remote.Quiet(context.Background())).Enabled())
}

// A worker's log lines carry a spoke's text, which can echo what the hub sent: the message, the error and the values
// come out with the tokens withheld, also through a name and values added on the way, and the rest stays as it was.
func TestWithholdLogsWithholdsTheTokensFromEveryLine(t *testing.T) {
	const token = "header.payload-of-the-token.signature-of-the-token"
	var lines []string
	logger := funcr.New(func(prefix, args string) { lines = append(lines, prefix+" "+args) }, funcr.Options{})
	withheld := logr.FromContextOrDiscard(remote.WithholdLogs(logr.NewContext(ctx, logger), []string{token}))

	withheld.WithName("copier").WithValues("sent", token).Info("echoed "+token, "answer", errors.New("bad "+token),
		"count", 3)
	withheld.Error(fmt.Errorf("refused %s", token), "failed", "url", &url.URL{Scheme: "https", Host: "a.example",
		Path: "/" + token})

	require.Len(t, lines, 2)
	for _, line := range lines {
		require.NotContains(t, line, "payload-of-the-token", line)
		require.Contains(t, line, "[withheld]", line)
	}
	require.Contains(t, lines[0], "copier")
	require.Contains(t, lines[0], `"count"=3`)
	require.False(t, logr.FromContextOrDiscard(remote.WithholdLogs(context.Background(), []string{token})).Enabled())
}

// TLS to a spoke is verified against the ca.crt of the admin's Secret, and nothing turns that off: a ca.crt of another
// authority fails the call with an x509 error, whatever else the Secret holds. A Secret without a certificate, or with
// a server that isn't https, gives no config at all, rather than one that trusts the system's roots or sends the token
// in the clear.
func TestTheSeamVerifiesTheSpokesCertificate(t *testing.T) {
	data := credentials(spoke.cfg.Host, hub.cfg.CAData, bootstrapToken(t))
	data["insecure-skip-tls-verify"] = []byte("true")
	obj := newSpoke(t, data)

	cfg, err := remote.Config(ctx, hub.client, namespace, obj)
	require.NoError(t, err)
	require.False(t, cfg.Insecure)
	_, err = clusterID(cfg)
	var unknown x509.UnknownAuthorityError
	require.ErrorAs(t, err, &unknown)

	for name, test := range map[string]struct {
		change  func(map[string][]byte)
		refusal string
	}{
		"no ca.crt": {func(d map[string][]byte) { delete(d, remote.CAKey) }, "no PEM certificate"},
		"a ca.crt that is no certificate": {func(d map[string][]byte) { d[remote.CAKey] = []byte("not a certificate") },
			"no PEM certificate"},
		"a server over http": {func(d map[string][]byte) {
			d[remote.ServerKey] = []byte(strings.Replace(spoke.cfg.Host, "https://", "http://", 1))
		}, "no https URL"},
		"a server with user information": {func(d map[string][]byte) {
			d[remote.ServerKey] = []byte(strings.Replace(spoke.cfg.Host, "https://", "https://admin:secret@", 1))
		}, "no https URL"},
	} {
		t.Run(name, func(t *testing.T) {
			data := spokeCredentials(t)
			test.change(data)
			_, err := remote.Config(ctx, hub.client, namespace, newSpoke(t, data))
			require.ErrorContains(t, err, test.refusal)
		})
	}
}

// An admin often writes the Secret from files, whose values end with a line break: the seam takes them as meant.
func TestTheSeamTakesValuesThatEndWithALineBreak(t *testing.T) {
	data := spokeCredentials(t)
	for _, key := range []string{remote.ServerKey, remote.TokenKey} {
		data[key] = append(data[key], '\n')
	}

	cfg, err := remote.Config(ctx, hub.client, namespace, newSpoke(t, data))
	require.NoError(t, err)
	id, err := clusterID(cfg)
	require.NoError(t, err)
	require.Equal(t, spokeID(t), id)
}

// The hub renews into a Secret of its own, so that a pipeline that applies the admin's Secret again, with the bootstrap
// token that has expired since, takes nothing from the hub: it connects with its own token while that is valid.
func TestTheHubKeepsItsOwnTokenWhenTheAdminsSecretIsAppliedAgain(t *testing.T) {
	obj := newSpoke(t, spokeCredentials(t))
	cfg, err := remote.Config(ctx, hub.client, namespace, obj)
	require.NoError(t, err)
	_, err = dueRenewer().Renew(ctx, obj, cfg)
	require.NoError(t, err)
	own := string(ownSecret(t, obj).Data[remote.TokenKey])

	admin := adminSecret(t, obj)
	admin.Data[remote.TokenKey] = []byte(expiredToken())
	require.NoError(t, hub.client.Update(ctx, admin))

	cfg, err = remote.Config(ctx, hub.client, namespace, obj)
	require.NoError(t, err)
	require.Equal(t, own, cfg.BearerToken)
	id, err := clusterID(cfg)
	require.NoError(t, err)
	require.Equal(t, spokeID(t), id)
}

// The hub's own token renews itself, so it goes to no server but the one that issued it. Once the admin's Secret names
// another server, whether by a mistake or by a pipeline that may write it, the hub sends the admin's token there, and
// an API server that moved needs a new bootstrap token.
func TestTheHubsOwnTokenGoesOnlyToTheServerItWasIssuedFor(t *testing.T) {
	obj := newSpoke(t, spokeCredentials(t))
	cfg, err := remote.Config(ctx, hub.client, namespace, obj)
	require.NoError(t, err)
	_, err = dueRenewer().Renew(ctx, obj, cfg)
	require.NoError(t, err)
	own := string(ownSecret(t, obj).Data[remote.TokenKey])

	// Only the server changes: spokes can share one CA, and the CA's check alone would not stop the token then. The test
	// connects nowhere, so the CA bundle may stay the spoke's.
	admin := adminSecret(t, obj)
	admin.Data[remote.ServerKey] = []byte(hub.cfg.Host)
	require.NoError(t, hub.client.Update(ctx, admin))

	cfg, err = remote.Config(ctx, hub.client, namespace, obj)
	require.NoError(t, err)
	require.Equal(t, hub.cfg.Host, cfg.Host)
	require.NotEqual(t, own, cfg.BearerToken, "the hub's own token went to another server")
	require.Equal(t, string(admin.Data[remote.TokenKey]), cfg.BearerToken)
}

// A pipeline that renders the admin's Secret again can write the same server and CA bundle in another text: the bundle
// with other line endings, and the server with a slash at its end. The hub's own token goes on, since the pin compares
// the certificates and the URL, and not their bytes.
func TestTheHubKeepsItsOwnTokenWhenTheSecretIsRenderedAgain(t *testing.T) {
	obj := newSpoke(t, spokeCredentials(t))
	cfg, err := remote.Config(ctx, hub.client, namespace, obj)
	require.NoError(t, err)
	_, err = dueRenewer().Renew(ctx, obj, cfg)
	require.NoError(t, err)
	own := string(ownSecret(t, obj).Data[remote.TokenKey])

	admin := adminSecret(t, obj)
	admin.Data[remote.CAKey] = bytes.ReplaceAll(spoke.cfg.CAData, []byte("\n"), []byte("\r\n"))
	admin.Data[remote.ServerKey] = []byte(spoke.cfg.Host + "/")
	admin.Data[remote.TokenKey] = []byte(expiredToken())
	require.NoError(t, hub.client.Update(ctx, admin))

	cfg, err = remote.Config(ctx, hub.client, namespace, obj)
	require.NoError(t, err)
	require.Equal(t, own, cfg.BearerToken)
	id, err := clusterID(cfg)
	require.NoError(t, err)
	require.Equal(t, spokeID(t), id)
}

// The pin of the hub's own token compares the URLs of the API server as a URL means them: the scheme and the host in
// any case, the default port given or not, and a path with or without slashes at its end.
func TestThePinComparesTheServersURL(t *testing.T) {
	const server = "https://cluster-a.example"
	for _, same := range [][2]string{
		{server, "HTTPS://Cluster-A.example/"},
		{server + ":443", server},
		{server + ":6443/", server + ":6443"},
		{"https://[2001:db8::1]:443", "https://[2001:DB8::1]"},
		{server + "/k8s/clusters/c-1", server + "/k8s/clusters/c-1/"},
	} {
		require.Equal(t, remote.NormalServer(same[0]), remote.NormalServer(same[1]), same)
	}
	for _, other := range [][2]string{
		{server, "https://cluster-b.example"},
		{server + ":6443", server},
		{server + "/k8s/clusters/c-1", server + "/k8s/clusters/c-2"},
	} {
		require.NotEqual(t, remote.NormalServer(other[0]), remote.NormalServer(other[1]), other)
	}
}

// The hub's own token goes with no CA bundle but the one that it was issued with. Whoever can write the admin's Secret,
// and steer the server's traffic, could otherwise swap the CA and take the token. A CA that rotates needs a new
// bootstrap token.
func TestTheHubsOwnTokenGoesOnlyWithTheCAItWasIssuedWith(t *testing.T) {
	obj := newSpoke(t, spokeCredentials(t))
	cfg, err := remote.Config(ctx, hub.client, namespace, obj)
	require.NoError(t, err)
	_, err = dueRenewer().Renew(ctx, obj, cfg)
	require.NoError(t, err)
	own := string(ownSecret(t, obj).Data[remote.TokenKey])

	// A bundle that still verifies the spoke, with another authority's certificate beside its own.
	admin := adminSecret(t, obj)
	admin.Data[remote.CAKey] = append(append([]byte{}, spoke.cfg.CAData...), hub.cfg.CAData...)
	require.NoError(t, hub.client.Update(ctx, admin))

	cfg, err = remote.Config(ctx, hub.client, namespace, obj)
	require.NoError(t, err)
	require.NotEqual(t, own, cfg.BearerToken, "the hub's own token went with another CA bundle")
	require.Equal(t, string(admin.Data[remote.TokenKey]), cfg.BearerToken)

	// A Secret of the hub's that doesn't say which CA bundle its token was issued with is set aside too.
	admin = adminSecret(t, obj)
	admin.Data[remote.CAKey] = spoke.cfg.CAData
	require.NoError(t, hub.client.Update(ctx, admin))
	unrecorded := ownSecret(t, obj)
	delete(unrecorded.Data, remote.CAHashKey)
	require.NoError(t, hub.client.Update(ctx, unrecorded))
	cfg, err = remote.Config(ctx, hub.client, namespace, obj)
	require.NoError(t, err)
	require.Equal(t, string(admin.Data[remote.TokenKey]), cfg.BearerToken)
}

// The hub's own token gives way once it has expired, as after an outage of the hub that outlasted it: the hub then
// connects with the admin's token, which an admin put into the admin's Secret anew.
func TestAnExpiredOwnTokenGivesWayToTheAdmins(t *testing.T) {
	data := spokeCredentials(t)
	obj := newSpoke(t, data)
	own := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: remote.TokenSecretName(obj.Name)},
		Data: map[string][]byte{remote.TokenKey: []byte(expiredToken()),
			remote.ServerKey: []byte(spoke.cfg.Host), remote.CAHashKey: []byte(remote.CAHash(spoke.cfg.CAData))},
	}
	require.NoError(t, controllerutil.SetControllerReference(obj, own, hub.client.Scheme()))
	require.NoError(t, hub.client.Create(ctx, own))

	cfg, err := remote.Config(ctx, hub.client, namespace, obj)
	require.NoError(t, err)
	require.Equal(t, string(data[remote.TokenKey]), cfg.BearerToken)
}

// The hub writes its own Secret of a spoke and never the admin's, so the seam takes no other Secret for its own: not
// an admin's Secret that has its name, and not a Secret of that name that the Spoke doesn't own.
func TestTheSeamTakesNoOtherSecretForTheHubsOwn(t *testing.T) {
	obj := newSpoke(t, spokeCredentials(t))
	foreign := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: remote.TokenSecretName(obj.Name)},
		Data:       map[string][]byte{remote.TokenKey: []byte(bootstrapToken(t))},
	}
	require.NoError(t, hub.client.Create(ctx, foreign))
	_, err := remote.Config(ctx, hub.client, namespace, obj)
	require.ErrorContains(t, err, "doesn't own it")

	obj.Spec.CredentialsSecretRef.Name = foreign.Name
	_, err = remote.Config(ctx, hub.client, namespace, obj)
	require.ErrorContains(t, err, "can't be the admin's")
}

// The hub reaches its own cluster at the address and with the CA bundle of its pod's in-cluster config, which names the
// CA bundle by its file, and with the token of the Spoke's account from its own Secret, never with the manager's own
// credentials.
func TestInClusterConfigTakesTheLocalAddressAndCA(t *testing.T) {
	obj := inClusterSpoke(t, testenv.HubAccount)
	token := bootstrapToken(t)
	writeOwnToken(t, obj, token, spoke.cfg.Host, spoke.cfg.CAData)
	file := filepath.Join(t.TempDir(), "ca.crt")
	require.NoError(t, os.WriteFile(file, spoke.cfg.CAData, 0o600))
	fromFile := rest.CopyConfig(spoke.cfg)
	fromFile.CAData, fromFile.CAFile = nil, file

	for _, local := range []*rest.Config{spoke.cfg, fromFile} {
		cfg, err := remote.InClusterConfig(ctx, hub.client, namespace, obj, local)
		require.NoError(t, err)
		require.Equal(t, spoke.cfg.Host, cfg.Host)
		require.Equal(t, spoke.cfg.CAData, cfg.CAData)
		require.Equal(t, token, cfg.BearerToken)
		require.Empty(t, cfg.CertData, "the manager's own credentials")
		require.Empty(t, cfg.KeyData, "the manager's own credentials")
		id, err := clusterID(cfg)
		require.NoError(t, err)
		require.Equal(t, spokeID(t), id)
	}
}

// The hub holds a valid token of its own cluster only while its own Secret holds one that was issued at the address
// and with the CA bundle of its in-cluster config. Otherwise it holds none, and requests one: a Secret of that name
// that the Spoke doesn't own is no token of the hub's, and is never taken for one.
func TestInClusterConfigIsExpiredWithoutAValidOwnToken(t *testing.T) {
	obj := inClusterSpoke(t, testenv.HubAccount)
	_, err := remote.InClusterConfig(ctx, hub.client, namespace, obj, spoke.cfg)
	require.ErrorIs(t, err, remote.ErrTokenExpired, "no Secret of the hub's")

	valid := testenv.UnsignedToken(namespace, testenv.HubAccount, time.Now(), time.Now().Add(time.Hour))
	for name, own := range map[string]struct {
		token, server string
		ca            []byte
	}{
		"an expired token":                      {expiredToken(), spoke.cfg.Host, spoke.cfg.CAData},
		"a token issued at another address":     {valid, hub.cfg.Host, spoke.cfg.CAData},
		"a token issued with another CA bundle": {valid, spoke.cfg.Host, hub.cfg.CAData},
	} {
		writeOwnToken(t, obj, own.token, own.server, own.ca)
		_, err := remote.InClusterConfig(ctx, hub.client, namespace, obj, spoke.cfg)
		require.ErrorIs(t, err, remote.ErrTokenExpired, name)
	}

	foreign := inClusterSpoke(t, testenv.HubAccount)
	require.NoError(t, hub.client.Create(ctx, &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: remote.TokenSecretName(foreign.Name)},
		Data: map[string][]byte{remote.TokenKey: []byte(valid), remote.ServerKey: []byte(spoke.cfg.Host),
			remote.CAHashKey: []byte(remote.CAHash(spoke.cfg.CAData))},
	}))
	_, err = remote.InClusterConfig(ctx, hub.client, namespace, foreign, spoke.cfg)
	require.ErrorContains(t, err, "doesn't own it")
	require.NotErrorIs(t, err, remote.ErrTokenExpired)
}

// One seam picks a Spoke's credential: the admin's Secret for a remote spoke, and the hub's own in-cluster config for
// the hub's own cluster, which it reads only then, so that a hub that runs outside a cluster still reaches its remote
// spokes. A Spoke that names neither, which the API refuses, gives no config.
func TestSpokeConfigTakesTheSpokesCredential(t *testing.T) {
	asked := 0
	local := func() (*rest.Config, error) {
		asked++
		return spoke.cfg, nil
	}

	remoteSpoke := newSpoke(t, spokeCredentials(t))
	cfg, err := remote.SpokeConfig(ctx, hub.client, namespace, remoteSpoke, local)
	require.NoError(t, err)
	require.Equal(t, string(adminSecret(t, remoteSpoke).Data[remote.TokenKey]), cfg.BearerToken)
	require.Zero(t, asked, "a remote spoke needs no in-cluster config")

	own := inClusterSpoke(t, testenv.HubAccount)
	token := bootstrapToken(t)
	writeOwnToken(t, own, token, spoke.cfg.Host, spoke.cfg.CAData)
	cfg, err = remote.SpokeConfig(ctx, hub.client, namespace, own, local)
	require.NoError(t, err)
	require.Equal(t, token, cfg.BearerToken)
	require.Equal(t, 1, asked)
	_, err = remote.SpokeConfig(ctx, hub.client, namespace, own, func() (*rest.Config, error) {
		return nil, rest.ErrNotInCluster
	})
	require.ErrorIs(t, err, rest.ErrNotInCluster, "a hub outside a cluster")
	_, err = remote.Config(ctx, hub.client, namespace, own)
	require.ErrorContains(t, err, "no credentialsSecretRef")

	_, err = remote.SpokeConfig(ctx, hub.client, namespace,
		&configv1alpha1.Spoke{ObjectMeta: metav1.ObjectMeta{Name: "cluster-without-credential"}}, local)
	require.ErrorContains(t, err, "names no credential")
	require.Equal(t, 1, asked)
}

// The hub uses the token of vexplain-hub alone in its own cluster, whatever its own Secret holds: a Spoke that names
// another account gets no config, though the Secret holds a valid token of that account issued for the in-cluster
// address and CA bundle, so that no caller of the seam ever sends it.
func TestSpokeConfigGivesNoConfigForAnotherAccount(t *testing.T) {
	obj := inClusterSpoke(t, "vexplain-hub-controller-manager")
	held := testenv.UnsignedToken(namespace, "vexplain-hub-controller-manager", time.Now(), time.Now().Add(time.Hour))
	writeOwnToken(t, obj, held, spoke.cfg.Host, spoke.cfg.CAData)

	cfg, err := remote.SpokeConfig(ctx, hub.client, namespace, obj, func() (*rest.Config, error) { return spoke.cfg, nil })
	require.Nil(t, cfg)
	require.ErrorIs(t, err, remote.ErrNotRenewable)
	require.ErrorContains(t, err, namespace+"/vexplain-hub-controller-manager")
	require.ErrorContains(t, err, "may request tokens of vexplain-hub alone")
	require.NotContains(t, err.Error(), held)
}

// The Spoke of the hub's own cluster names no admin's Secret, so the tokens that the hub holds for it are its own.
func TestTheTokensOfTheHubsOwnClusterAreItsOwn(t *testing.T) {
	obj := inClusterSpoke(t, testenv.HubAccount)
	token := bootstrapToken(t)
	writeOwnToken(t, obj, token, spoke.cfg.Host, spoke.cfg.CAData)

	tokens, err := remote.Tokens(ctx, hub.client, namespace, obj)
	require.NoError(t, err)
	require.Equal(t, []string{token}, tokens)
}

// The cluster's API Priority and Fairness limits the hub's calls to a spoke, as it limits the manager's own calls:
// neither config of the seam throttles them on the hub's side, where client-go's default of 5 a second would hold a
// cluster's first reports back for minutes.
func TestTheSeamLeavesTheLimitOfItsCallsToTheCluster(t *testing.T) {
	remoteSpoke, err := remote.Config(ctx, hub.client, namespace, newSpoke(t, spokeCredentials(t)))
	require.NoError(t, err)
	own := inClusterSpoke(t, testenv.HubAccount)
	writeOwnToken(t, own, bootstrapToken(t), spoke.cfg.Host, spoke.cfg.CAData)
	ownCluster, err := remote.InClusterConfig(ctx, hub.client, namespace, own, spoke.cfg)
	require.NoError(t, err)

	for name, cfg := range map[string]*rest.Config{"a remote spoke": remoteSpoke, "the hub's own cluster": ownCluster} {
		require.Equal(t, float32(-1), cfg.QPS, name)
	}
}
