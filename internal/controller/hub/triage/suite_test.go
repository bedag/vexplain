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

package triage_test

import (
	"context"
	"fmt"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/klog/v2"
	testingclock "k8s.io/utils/clock/testing"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"

	clusterv1beta1 "github.com/bedag/vexplain/api/cluster/v1beta1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	fleetv1beta1 "github.com/bedag/vexplain/api/fleet/v1beta1"
	"github.com/bedag/vexplain/internal/agent/check"
	"github.com/bedag/vexplain/internal/agent/evidence"
	"github.com/bedag/vexplain/internal/agent/ledger"
	"github.com/bedag/vexplain/internal/agent/ledger/api"
	"github.com/bedag/vexplain/internal/apiserver/server"
	"github.com/bedag/vexplain/internal/apiserver/server/servertest"
	"github.com/bedag/vexplain/internal/apiserver/store"
	"github.com/bedag/vexplain/internal/apitest"
	"github.com/bedag/vexplain/internal/catalog"
	hubconfig "github.com/bedag/vexplain/internal/controller/hub/config"
	"github.com/bedag/vexplain/internal/controller/hub/triage"
	"github.com/bedag/vexplain/internal/fleetclient"
	"github.com/bedag/vexplain/internal/playbook"
	"github.com/bedag/vexplain/internal/setup"
	"github.com/bedag/vexplain/internal/testenv"
)

const (
	// operatorNamespace is the namespace the controller under test runs in.
	operatorNamespace = "vexplain-system"
	// investigationNamespace is where the specs create their Investigations.
	investigationNamespace = "soc"
)

var (
	ctx = context.Background()
	// k8sClient reads and writes through the cluster's API server, without a cache.
	k8sClient client.Client
	// hub is a client of the hub API server that the suite runs in its process.
	hub client.WithWatch
	// fakeClock is the controller's clock: the specs move it, and the controller's ticker follows.
	fakeClock *testingclock.FakeClock
	// reader is the evidence that the controller reads. A spec puts its records into the Fake that it sets.
	reader = &swappable{}
	// suiteT is the test that runs the suite, whose cleanup stops the hub API server.
	suiteT *testing.T
	// runner is the A2A client of the controller: a spec sets its answers, and reads what it was asked.
	runner = &fakeRunner{}
	// hubLedger is the ledger in the suite's hub API server, which the controller reads the runs' submissions from.
	hubLedger ledger.Ledger
	// recordChanges tells the controller of the subjects, by their label values, whose records changed, as a spec changes
	// them.
	recordChanges = make(chan string)
)

// swappable is an evidence.Reader that reads through the Fake that a spec has set, so that a spec changes the records
// that the running controller reads; while unsynced is set, it hasn't read the hub yet.
type swappable struct {
	current  atomic.Pointer[evidence.Fake]
	unsynced atomic.Bool
}

var _ evidence.Reader = (*swappable)(nil)

func (s *swappable) set(f *evidence.Fake) { s.current.Store(f) }

func (s *swappable) Records(ctx context.Context, evidenceType string, subject fleetv1beta1.ObjectRef) (
	[]evidence.Record, error) {
	if s.unsynced.Load() {
		return nil, evidence.ErrNotSynced
	}
	return s.current.Load().Records(ctx, evidenceType, subject)
}

func (s *swappable) Type(evidenceType string) (evidence.Type, bool, error) {
	if s.unsynced.Load() {
		return evidence.Type{}, false, evidence.ErrNotSynced
	}
	return s.current.Load().Type(evidenceType)
}

func (s *swappable) Namers(kind schema.GroupKind) (map[string][]string, error) {
	if s.unsynced.Load() {
		return nil, evidence.ErrNotSynced
	}
	return s.current.Load().Namers(kind)
}

// TestMain discards the klog of the in-process API server, so that the output is the suite's alone.
func TestMain(m *testing.M) {
	klog.SetLogger(logr.Discard())
	os.Exit(m.Run())
}

func TestInvestigationController(t *testing.T) {
	RegisterFailHandler(Fail)
	suiteT = t

	RunSpecs(t, "Triage Controller Suite")
}

var _ = BeforeSuite(func() {
	logf.SetLogger(zap.New(zap.WriteTo(GinkgoWriter), zap.UseDevMode(true)))

	By("starting a hub API server in the process")
	var err error
	hub, err = fleetclient.New(servertest.Start(suiteT, server.ModeHub,
		store.NewMemory(store.Options{History: 100, Buffer: 100})), hubMapper())
	Expect(err).NotTo(HaveOccurred())

	hubLedger = api.New(hub)
	runner.reset()
	fakeClock = testingclock.NewFakeClock(time.Now())
	reader.set(&evidence.Fake{})

	// The manager of the suite runs the hub's controllers in no mode: the controller under test runs beside it, wired
	// as setup wires it, but with the suite's hub API server, evidence and clock.
	env := testenv.Start(setup.Options{OperatorNamespace: operatorNamespace, Mode: setup.ModeSpoke})
	k8sClient = env.Client
	env.StartManager(setup.CacheOptions(operatorNamespace), func(mgr ctrl.Manager) error {
		// The Playbook controller checks the triage sections, as in the hub's manager. Its catalog never loads, so it
		// compiles no rules.
		if err := (&hubconfig.PlaybookReconciler{Client: mgr.GetClient(), Scheme: mgr.GetScheme(), Catalog: catalog.New(),
			Plans: noPlans{}, Triage: check.Triage, Recorder: mgr.GetEventRecorder("vexplain")}).
			SetupWithManager(mgr); err != nil {
			return err
		}
		_, err := triage.Register(mgr, triage.Options{
			Hub: apitest.Paged(hub), Evidence: reader, Ledger: hubLedger, A2A: runner, MCPURL: mcpURL, AgentURL: agentURL,
			OperatorNamespace: operatorNamespace, Clock: fakeClock, RecordChanges: recordChanges,
		})
		return err
	})

	By("creating the namespaces")
	for _, name := range []string{operatorNamespace, investigationNamespace} {
		Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name}})).To(Succeed())
	}
})

// noPlans is a PlanSink that does nothing.
type noPlans struct{}

func (noPlans) SetPlan(*playbook.Plan)    {}
func (noPlans) DeletePlan(string)         {}
func (noPlans) CatalogGeneration() uint64 { return 0 }

// hubMapper knows the fleet Results and LedgerEntries, the kinds that the controller reads from the hub API server.
func hubMapper() meta.RESTMapper {
	m := meta.NewDefaultRESTMapper([]schema.GroupVersion{fleetv1beta1.SchemeGroupVersion, clusterv1beta1.SchemeGroupVersion})
	m.Add(fleetv1beta1.SchemeGroupVersion.WithKind("Result"), meta.RESTScopeRoot)
	m.Add(fleetv1alpha1.SchemeGroupVersion.WithKind("LedgerEntry"), meta.RESTScopeRoot)
	return m
}

// nameCounter numbers the objects that the specs create.
var nameCounter atomic.Int64

// apiName returns a name that no other spec uses and every kind accepts: a DNS-1123 label that starts with prefix.
func apiName(prefix string) string {
	return fmt.Sprintf("%s-%d", prefix, nameCounter.Add(1))
}

// createObject creates obj, and deletes it when the spec ends.
func createObject(obj client.Object) {
	GinkgoHelper()
	Expect(k8sClient.Create(ctx, obj)).To(Succeed())
	DeferCleanup(func() {
		Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, obj))).To(Succeed())
	})
}
