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

package scan_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	clienttesting "k8s.io/client-go/testing"
	"sigs.k8s.io/controller-runtime/pkg/client"
	ctrlfake "sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/bedag/vexplain/collectors/scanner/internal/result"
	"github.com/bedag/vexplain/collectors/scanner/internal/scan"
	"github.com/bedag/vexplain/sdk/evidence"
)

// These tests cover a scanner that may not read the pods of other namespaces, or those of some alone: an admin may
// leave that permission out. Its scans go on with the logins that it may read, and a pull that fails says so.

// podsFailing returns a client of the default cluster that answers err for the pods of the names.
func podsFailing(err error, names ...string) client.Client {
	return interceptor.NewClient(ctrlfake.NewClientBuilder().WithObjects(defaultCluster()...).Build(), interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object,
			opts ...client.GetOption) error {
			if _, isPod := obj.(*corev1.Pod); isPod && slices.Contains(names, key.Name) {
				return err
			}
			return c.Get(ctx, key, obj, opts...)
		},
	})
}

// forbidden is the API server's answer to a scanner without the permission on pods.
func forbidden() error {
	return apierrors.NewForbidden(corev1.Resource("pods"), "", errors.New("no permission"))
}

// refusedFixture returns a scanner over the default cluster that may not read the pods of the names.
func refusedFixture(t *testing.T, runner *fakeRunner, names ...string) *fixture {
	t.Helper()
	return newFixtureOver(t, runner, podsFailing(forbidden(), names...))
}

// The platforms come from the presence, so the records are the same as those of a scanner that may read the pods.
func TestAScannerThatMayNotReadThePodsTakesTheAdminsLogins(t *testing.T) {
	const settings = `{"adminPullSecrets": ["admin-a"]}`
	want, err := newFixture(t, newRunner(scanned)).scanner.Invoke(t.Context(), request(settings))
	require.NoError(t, err)
	f := refusedFixture(t, newRunner(scanned), appPod0, appPod1)

	records, err := f.scanner.Invoke(t.Context(), request(settings))

	require.NoError(t, err)
	require.Len(t, records, 2)
	require.Equal(t, want, records)
	require.Equal(t, []string{"no pod " + repository}, f.credentials.calls)
	require.Equal(t, [][]byte{adminConfig("admin-a")}, f.runner.ran()[0].DockerConfigs)
}

func TestAScannerThatMayReadOneOfThePodsTakesItsLogins(t *testing.T) {
	f := refusedFixture(t, newRunner(scanned), appPod0)

	records, err := f.scanner.Invoke(t.Context(), request(""))

	require.NoError(t, err)
	require.Len(t, records, 2)
	require.Equal(t, []string{"team-a/app-1 " + repository}, f.credentials.calls)
	require.Equal(t, [][]byte{dockerConfig}, f.runner.ran()[0].DockerConfigs)
	require.Equal(t, []string{linuxAMD64, linuxARM64}, argsOf(f.runner.ran()[0], "--platform"),
		"the platform of the pod that it may not read too")
}

// A pull that failed says that the scanner may not read some of the pods, since their pull secrets may be what it
// lacked. A failure of the image itself doesn't, as no login would change it, and neither does a pod that is gone.
func TestAFailedPullSaysThatThePodsAreRefused(t *testing.T) {
	both := podsFailing(forbidden(), appPod0, appPod1)
	one := podsFailing(forbidden(), appPod0)
	gone := podsFailing(apierrors.NewNotFound(corev1.Resource("pods"), ""), appPod0, appPod1)
	long := strings.Repeat("x", 240)
	for name, tc := range map[string]struct {
		pods             client.Client
		settings, reason string
		code             codes.Code
		message          string
	}{
		"no login at all": {both, "", unauthorized, codes.PermissionDenied,
			"registry artifacts.example: no credentials worked, no pull secret holds a login for it; the scanner isn't " +
				"allowed to read some of the pods that run the image"},
		"one pod read": {one, "", unauthorized, codes.PermissionDenied,
			"registry artifacts.example: no credentials worked; the scanner isn't allowed to read some of the pods that " +
				"run the image; tried: team-a/regcred"},
		"Secrets whose names don't fit": {both, `{"adminPullSecrets": ["` + long + `-a", "` + long + `-b"]}`, unauthorized,
			codes.PermissionDenied,
			"registry artifacts.example: no credentials worked; the scanner isn't allowed to read some of the pods that " +
				"run the image; tried: 2 Secrets"},
		"not found": {both, "", string(result.ErrorReasonNotFound), codes.NotFound,
			"the scan reported why it failed; the scanner isn't allowed to read some of the pods that run the image"},
		"pull failed": {both, "", string(result.ErrorReasonPullFailed), codes.Unavailable,
			"the scan reported why it failed; the scanner isn't allowed to read some of the pods that run the image"},
		"a failure of the image": {both, "", tooLargeReason, codes.FailedPrecondition,
			"the image unpacks to more than the workspace holds, or the scan's log is more than the collector reads"},
		"both pods gone": {gone, "", unauthorized, codes.PermissionDenied,
			"registry artifacts.example: no credentials worked, no pull secret holds a login for it"},
		"no pod refused": {podsFailing(nil), "", unauthorized, codes.PermissionDenied,
			"registry artifacts.example: no credentials worked; tried: team-a/regcred"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixtureOver(t, newRunner(failedFor(tc.reason)), tc.pods)

			records, err := f.scanner.Invoke(t.Context(), request(tc.settings))

			require.Empty(t, records)
			requireFailure(t, err, tc.code, tc.message)
			require.LessOrEqual(t, len(tc.message), 256, "the spoke keeps the whole message")
		})
	}
}

// The scanner's own cluster pulls the image from its repositories, maybe without any login, so they come before those
// that only other clusters pull from, also where a login covers these.
func TestAScanWithoutAPodTriesItsOwnClustersRepositoriesFirst(t *testing.T) {
	const ownRepository, fourthRepository = "z.example/team-a/app", "d.example/team-a/app"
	covered := []string{repository, secondRepository, thirdRepository, fourthRepository}
	for name, tc := range map[string]struct{ own, want []string }{
		"one of its own": {[]string{ownRepository}, []string{ownRepository, repository, secondRepository, thirdRepository}},
		"four of its own": {
			[]string{ownRepository, "w.example/app", "x.example/app", "y.example/app"},
			[]string{"w.example/app", "x.example/app", "y.example/app", ownRepository},
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := refusedFixture(t, newRunner(failedFor(unauthorized)), appPod0)
			f.credentials.uncovered = []string{"w.example", "x.example", "y.example", "z.example"}
			req := request(`{"adminPullSecrets": ["admin-a"]}`)
			req.Inputs = append(withPresence(tc.own, podAMD64), presenceFrom("cluster-b", evidence.DigestKindRepoDigest,
				covered, podOn{remotePod, linuxAMD64}))

			_, err := f.scanner.Invoke(t.Context(), req)

			require.Equal(t, tc.want, pulledFrom(f.runner))
			require.Len(t, f.credentials.calls, 4, "it reads no login that it doesn't need")
			requireFailure(t, err, codes.PermissionDenied, "registry "+strings.Split(tc.want[0], "/")[0]+
				": no credentials worked, no pull secret holds a login for it; the scanner isn't allowed to read some of the "+
				"pods that run the image; adminPullSecrets without a login for it: admin-a")
		})
	}
}

// Only a pod that is forbidden is passed over. Any other error can be gone at the next try, so the scan fails, and is
// asked again, as it does when a pull secret or a service account of a pod that it may read is forbidden.
func TestAnyOtherErrorOfAPodOrItsPullSecretsFailsTheScan(t *testing.T) {
	for name, podErr := range map[string]error{
		"unauthorized": apierrors.NewUnauthorized("the token has expired"),
		"too many":     apierrors.NewTooManyRequests("slow down", 1),
		"internal":     apierrors.NewInternalError(errors.New("etcd is away")),
		"no answer":    context.DeadlineExceeded,
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixtureOver(t, newRunner(scanned), podsFailing(podErr, appPod0))

			records, err := f.scanner.Invoke(t.Context(), request(""))

			require.Empty(t, records)
			require.ErrorIs(t, err, podErr)
			require.Empty(t, f.runner.ran())
		})
	}
	for _, kind := range []string{"serviceaccounts", "secrets"} {
		t.Run(kind, func(t *testing.T) {
			clientset := fake.NewClientset(serviceAccount("default", "regcred"))
			clientset.PrependReactor("get", kind, func(clienttesting.Action) (bool, runtime.Object, error) {
				return true, nil, apierrors.NewForbidden(corev1.Resource(kind), "", errors.New("no permission"))
			})
			runner := newRunner(scanned)
			scanner := scan.New(scan.Options{
				Name: collectorName, Version: version, Image: func(context.Context) (string, error) { return ownImage, nil },
				Namespace: ownNamespace, Client: podsFailing(forbidden(), appPod0),
				Credentials: scan.NewKeychainCredentials(clientset, ownNamespace), Runner: runner,
				SlotWait: 20 * time.Millisecond,
			})

			records, err := scanner.Invoke(t.Context(), request(""))

			require.Empty(t, records)
			require.True(t, apierrors.IsForbidden(err), err)
			_, isStatus := status.FromError(err)
			require.False(t, isStatus, "it reaches vexplain as unknown")
			require.Empty(t, runner.ran())
		})
	}
}
