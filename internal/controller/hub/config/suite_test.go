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
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
	"k8s.io/klog/v2"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/yaml"

	"github.com/bedag/vexplain/internal/setup"
	"github.com/bedag/vexplain/internal/testenv"
)

// The specs are in the external package config_test, because internal/setup, which the suite runs, imports this
// package.

const (
	// operatorNamespace is the namespace the manager under test runs in, where the hub keeps the Secrets of its spokes.
	operatorNamespace = "vexplain-system"
	// waitTimeout bounds how long a spec waits for a controller of the suite's manager, and waitPoll is how often it
	// looks.
	waitTimeout = 30 * time.Second
	waitPoll    = 100 * time.Millisecond
)

var (
	ctx = context.Background()
	// k8sClient reads and writes through the API server, without a cache.
	k8sClient client.Client
	// k8sManager runs the controllers, wired by setup.Register in Hub mode, as a hub's manager runs them.
	k8sManager ctrl.Manager
	// suiteLog holds every line that the suite logs, the manager's included.
	suiteLog *logRecorder
	// localConfig is the config with which the hub's manager reaches its own cluster, as its pod's in-cluster config:
	// the API server's address and CA bundle, and the token of an account that holds what the install grants the hub's
	// manager there, the Role of config/rbac/own-token.
	localConfig atomic.Pointer[rest.Config]
	// tokenClockAhead is how far the clock by which the hub's tokens are due runs ahead of the real one. A spec moves it
	// past half a token's lifetime, and back.
	tokenClockAhead atomic.Int64
)

func TestControllers(t *testing.T) {
	RegisterFailHandler(Fail)

	RunSpecs(t, "Hub Config Controller Suite")
}

var _ = BeforeSuite(func() {
	suiteLog = &logRecorder{}
	logger := zap.New(zap.WriteTo(io.MultiWriter(GinkgoWriter, suiteLog)), zap.UseDevMode(true))
	logf.SetLogger(logger)
	// client-go logs through klog where its context carries no logger, so the suite records klog's lines too.
	klog.SetLogger(logger)

	env := testenv.Start(setup.Options{OperatorNamespace: operatorNamespace, Mode: setup.ModeHub,
		LocalConfig: func() (*rest.Config, error) {
			if cfg := localConfig.Load(); cfg != nil {
				return cfg, nil
			}
			return nil, rest.ErrNotInCluster
		},
		SpokeTokenClock: func() time.Time { return time.Now().Add(time.Duration(tokenClockAhead.Load())) },
	})
	k8sClient, k8sManager = env.Client, env.Manager

	By("creating the operator namespace")
	Expect(k8sClient.Create(ctx, &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: operatorNamespace},
	})).To(Succeed())

	By("granting the hub's manager what the install grants it on its own cluster")
	localConfig.Store(grantOwnToken())
})

// grantOwnToken creates the Role and the RoleBinding of config/rbac/own-token as the install creates them, with the
// account of the hub's manager that the binding names, and returns the config of the suite's API server with that
// account's token: the address and the CA bundle that the hub reaches its own cluster at, and credentials that may
// request the token of vexplain-hub alone.
func grantOwnToken() *rest.Config {
	GinkgoHelper()
	role, binding := &rbacv1.Role{}, &rbacv1.RoleBinding{}
	for file, obj := range map[string]any{"role.yaml": role, "role_binding.yaml": binding} {
		raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "config", "rbac", "own-token", file))
		Expect(err).NotTo(HaveOccurred())
		Expect(yaml.Unmarshal(raw, obj)).To(Succeed())
	}
	Expect(role.Namespace).To(Equal(operatorNamespace))
	manager := binding.Subjects[0]
	if manager.Namespace != operatorNamespace {
		Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: manager.Namespace}})).
			To(Succeed())
	}
	for _, obj := range []client.Object{
		role, binding, &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Namespace: manager.Namespace, Name: manager.Name}},
	} {
		Expect(k8sClient.Create(ctx, obj)).To(Succeed())
	}
	token, err := testenv.Token(ctx, k8sClient, manager.Namespace, manager.Name, 3600)
	Expect(err).NotTo(HaveOccurred())
	admin := k8sManager.GetConfig()
	return &rest.Config{Host: admin.Host, TLSClientConfig: rest.TLSClientConfig{CAData: admin.CAData}, BearerToken: token}
}

// logRecorder keeps what a logger writes. The manager logs from many goroutines, so it is safe
// for concurrent use.
type logRecorder struct {
	mu    sync.Mutex
	lines strings.Builder
}

func (l *logRecorder) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.lines.Write(p)
}

// String returns everything written so far.
func (l *logRecorder) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.lines.String()
}
