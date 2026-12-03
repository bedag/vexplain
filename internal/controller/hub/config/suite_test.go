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
	"strings"
	"sync"
	"testing"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/klog/v2"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"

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

	env := testenv.Start(setup.Options{OperatorNamespace: operatorNamespace, Mode: setup.ModeHub})
	k8sClient, k8sManager = env.Client, env.Manager

	By("creating the operator namespace")
	Expect(k8sClient.Create(ctx, &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: operatorNamespace},
	})).To(Succeed())
})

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
