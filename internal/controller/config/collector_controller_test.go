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
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"
	appsv1 "k8s.io/api/apps/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/events"
	clocktesting "k8s.io/utils/clock/testing"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/event"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	"github.com/bedag/vexplain/internal/collector/certs"
	"github.com/bedag/vexplain/internal/collector/records"
	"github.com/bedag/vexplain/internal/collector/streams"
	"github.com/bedag/vexplain/internal/collectorclient"
	configcontroller "github.com/bedag/vexplain/internal/controller/config"
	"github.com/bedag/vexplain/internal/setup"
	collectorv1alpha2 "github.com/bedag/vexplain/sdk/api/collector/v1alpha2"
	"github.com/bedag/vexplain/sdk/collector"
)

// The names and values of the schedules and feeds of the tests.
const (
	cronEverySixHours = "0 */6 * * *"
	cronHourly        = "0 * * * *"
	cronWeekly        = "30 2 * * 0"
	scheduleCompact   = "compact"
	scheduleRefresh   = "refresh"
	databaseFeed      = "vulnerability-db"
	aboutAMissingName = "without a name"
)

// maxMessageBytes is the longest condition message and event note that the deployer writes: the events API takes a
// note of 1 kB at most.
const maxMessageBytes = 1024

// These specs run against the manager that the suite starts through setup.Register, so the deployer under test is
// the production one, wired as cmd/main.go wires it. Each spec serves the collector of its Collector in the suite's
// process, and writes what envtest's missing controllers would: the status of the Deployment, and its pod.
var _ = Describe("Checking a collector", func() {
	It("records the capabilities, the version and the digest of a collector that the SDK serves, and is Healthy", func() {
		name := newCollector(helloSpec(`{"greeting": "hello"}`))
		serveSDK(name, &helloCollector{})

		By("waiting for its Deployment, without asking the collector anything")
		expectReady(name, metav1.ConditionUnknown, configv1alpha1.ReasonProgressing)

		makeAvailable(name, runningDigest)
		got, _ := expectReady(name, metav1.ConditionTrue, configv1alpha1.ReasonHealthy)
		Expect(got.Status.Version).To(HaveValue(Equal("1.2.3")))
		// The deployer reads the pod through the manager's cache, which may see it after the Deployment.
		Eventually(func(g Gomega) *string {
			got, _ := readyOf(name)(g)
			return got.Status.PackageDigest
		}, deployTimeout, deployPoll).Should(HaveValue(Equal(runningDigest)), "the digest that the pod reports")
		Expect(got.Status.LastSuccessTime).NotTo(BeNil(), "the health check succeeded")
		Expect(unhealthyEvents(name)(Default)).To(BeEmpty())
	})

	It("shows the declaration in the status: the kind, the types, the operation, the schedule and the feeds", func() {
		built := time.Date(2026, 11, 8, 3, 0, 0, 0, time.UTC).Add(500 * time.Millisecond)
		name := newCollector(helloSpec(""))
		serveSDK(name, &scheduledHello{helloCollector{feeds: []collector.Feed{{Name: databaseFeed, Version: "v7", BuiltTime: built}}}})
		makeAvailable(name, runningDigest)

		got, _ := expectReady(name, metav1.ConditionTrue, configv1alpha1.ReasonHealthy)
		hello := configv1alpha1.GroupKind{Kind: helloKind}
		Expect(got.Status.Capabilities).To(Equal(&configv1alpha1.CollectorCapabilities{
			Roles: []configv1alpha1.CollectorRole{configv1alpha1.CollectorRoleHub, configv1alpha1.CollectorRoleSpoke},
			Kinds: []configv1alpha1.IntroducedKind{{
				Kind: helloKind, Key: "the name of the greeting", Scope: configv1alpha1.KindScopeCluster,
			}},
			Produces: []configv1alpha1.ProducedType{
				{Type: greetingType, Subjects: []configv1alpha1.GroupKind{hello}, Schema: ptr.To(`{"type": "object", "required": ["text"]}`)},
				{Type: helloType, Subjects: []configv1alpha1.GroupKind{hello}, MaxAgeSeconds: ptr.To[int64](3600),
					Resources: []configv1alpha1.GroupKind{{Group: ptr.To(groupApps), Kind: kindDeployment}}, Schema: ptr.To(`{"type": "object"}`)},
			},
			Watch: configv1alpha1.CollectorWatchSupported,
			Operations: []configv1alpha1.CollectorOperation{{
				Name: greet, Subject: hello, Produces: []string{greetingType}, When: configv1alpha1.OperationWhenEverySubject,
				Consumes:       []configv1alpha1.ConsumedType{{Type: helloType, OnChange: configv1alpha1.OnChangeIgnore}},
				TimeoutSeconds: 600,
			}},
			Schedules: []configv1alpha1.CollectorSchedule{{Name: scheduleRefresh, Cron: cronEverySixHours}},
		}))
		Expect(got.Status.Feeds).To(ConsistOf(And(
			HaveField("Name", databaseFeed),
			HaveField("Version", "v7"),
			HaveField("BuiltTime.Time", BeTemporally("==", built.Truncate(time.Second))))))
	})

	It("records the schedules and the feeds of a collector, and writes the feeds only when they change", func() {
		built := time.Date(2026, 11, 8, 3, 0, 0, 0, time.UTC)
		f := newFakeCollector()
		f.answer(func(info *collectorv1alpha2.GetInfoResponse, caps *collectorv1alpha2.GetCapabilitiesResponse) {
			caps.Schedules = []*collectorv1alpha2.Schedule{
				{Name: scheduleRefresh, Cron: cronEverySixHours}, {Name: scheduleCompact, Cron: cronWeekly},
			}
			info.Feeds = []*collectorv1alpha2.Feed{
				{Name: databaseFeed, Version: "v7", BuiltTime: timestamppb.New(built)},
			}
		})
		name := newCollector(helloSpec(""))
		serveFake(name, f)
		makeAvailable(name, runningDigest)

		got, _ := expectReady(name, metav1.ConditionTrue, configv1alpha1.ReasonHealthy)
		Expect(got.Status.Capabilities.Schedules).To(Equal([]configv1alpha1.CollectorSchedule{
			{Name: scheduleCompact, Cron: cronWeekly}, {Name: scheduleRefresh, Cron: cronEverySixHours},
		}))
		Expect(got.Status.Feeds).To(ConsistOf(And(
			HaveField("Name", databaseFeed),
			HaveField("Version", "v7"),
			HaveField("BuiltTime.Time", BeTemporally("==", built)))))

		By("writing nothing while the feeds stay the same")
		Consistently(func(g Gomega) string {
			got, _ := readyOf(name)(g)
			return got.ResourceVersion
		}, 3*time.Second, 500*time.Millisecond).Should(Equal(got.ResourceVersion))

		By("writing the new version of a feed")
		f.answer(func(info *collectorv1alpha2.GetInfoResponse, _ *collectorv1alpha2.GetCapabilitiesResponse) {
			info.Feeds[0].Version = "v8"
		})
		Eventually(func(g Gomega) []configv1alpha1.CollectorFeed {
			got, _ := readyOf(name)(g)
			return got.Status.Feeds
		}, deployTimeout, deployPoll).Should(ConsistOf(HaveField("Version", "v8")))
	})

	It("is PackageInvalid for a collector whose feeds are malformed, and records none of them", func() {
		f := newFakeCollector()
		f.answer(func(info *collectorv1alpha2.GetInfoResponse, _ *collectorv1alpha2.GetCapabilitiesResponse) {
			info.Feeds = []*collectorv1alpha2.Feed{{Name: databaseFeed}}
		})
		name := newCollector(helloSpec(""))
		serveFake(name, f)
		makeAvailable(name, runningDigest)

		got, ready := expectReady(name, metav1.ConditionFalse, configv1alpha1.ReasonPackageInvalid)
		Expect(ready.Message).To(ContainSubstring(databaseFeed))
		Expect(got.Status.Feeds).To(BeEmpty())
	})

	It("is UnsupportedAPIVersion for a collector that speaks only v1alpha1, records none of its answer, and says so once", func() {
		f := newFakeCollector()
		f.answer(func(info *collectorv1alpha2.GetInfoResponse, _ *collectorv1alpha2.GetCapabilitiesResponse) {
			info.ApiVersions = []string{oldAPIVersion}
		})
		name := newCollector(helloSpec(""))
		serveFake(name, f)
		makeAvailable(name, runningDigest)

		got, ready := expectReady(name, metav1.ConditionFalse, configv1alpha1.ReasonUnsupportedAPIVersion)
		Expect(ready.Message).To(And(ContainSubstring(`"v1alpha1"`), ContainSubstring("v1alpha2")))
		Expect(meta.IsStatusConditionTrue(got.Status.Conditions, configv1alpha1.ConditionStalled)).To(BeTrue())
		Expect(got.Status.Capabilities).To(BeNil())
		Expect(got.Status.Version).To(BeNil())
		Eventually(unhealthyEvents(name), deployTimeout, deployPoll).Should(HaveLen(1))
		Consistently(unhealthyEvents(name), 3*time.Second, 500*time.Millisecond).Should(HaveLen(1))
	})

	It("is PackageInvalid for a collector that declares a type outside the pattern of types, and records none of its capabilities", func() {
		f := newFakeCollector()
		f.answer(func(_ *collectorv1alpha2.GetInfoResponse, caps *collectorv1alpha2.GetCapabilitiesResponse) {
			caps.Produces[0].Type = "Hello Type"
		})
		name := newCollector(helloSpec(""))
		serveFake(name, f)
		makeAvailable(name, runningDigest)

		got, ready := expectReady(name, metav1.ConditionFalse, configv1alpha1.ReasonPackageInvalid)
		Expect(ready.Message).To(ContainSubstring(`"Hello Type"`))
		Expect(got.Status.Capabilities).To(BeNil(), "nothing partial is written")

		By("recording the capabilities once the package declares types that it may")
		f.answer(func(_ *collectorv1alpha2.GetInfoResponse, caps *collectorv1alpha2.GetCapabilitiesResponse) {
			caps.Produces[0].Type = helloType
		})
		got, _ = expectReady(name, metav1.ConditionTrue, configv1alpha1.ReasonHealthy)
		Expect(got.Status.Capabilities).NotTo(BeNil())
		Expect(got.Status.Capabilities.Produces).To(Equal([]configv1alpha1.ProducedType{
			{Type: helloType, Subjects: []configv1alpha1.GroupKind{{Kind: helloKind}}, Schema: ptr.To(`{"type": "object"}`)},
		}))
	})

	It("writes each produced type's schema into the status", func() {
		schemaText := `{"type": "object", "description": "` + strings.Repeat("a", 2048) + `"}`
		f := newFakeCollector()
		f.answer(func(_ *collectorv1alpha2.GetInfoResponse, caps *collectorv1alpha2.GetCapabilitiesResponse) {
			caps.Produces[0].Schema = []byte(schemaText)
		})
		name := newCollector(helloSpec(""))
		serveFake(name, f)
		makeAvailable(name, runningDigest)

		got, _ := expectReady(name, metav1.ConditionTrue, configv1alpha1.ReasonHealthy)
		Expect(got.Status.Capabilities.Produces[0].Schema).To(HaveValue(Equal(schemaText)))
	})

	It("tells the author which types have no table", func() {
		const backups, tapes, extra = "com.example.backups.v1alpha1", "com.example.tapes.v1alpha1", "com.example.disks.v1alpha1"
		declare := func(types ...string) func(*collectorv1alpha2.GetInfoResponse, *collectorv1alpha2.GetCapabilitiesResponse) {
			return func(_ *collectorv1alpha2.GetInfoResponse, caps *collectorv1alpha2.GetCapabilitiesResponse) {
				caps.Produces = caps.Produces[:1]
				caps.Produces[0].Schema = []byte(`{"type": "object", "properties": {"text": {"type": "string"}}}`)
				for _, t := range types {
					p := &collectorv1alpha2.EvidenceType{Type: t, Subjects: []*collectorv1alpha2.GroupKind{{Kind: helloKind}}}
					if t != backups {
						// A schema that compiles, and describes no object, which no table can be made of.
						p.Schema = []byte(`{"type": "string"}`)
					}
					caps.Produces = append(caps.Produces, p)
				}
			}
		}
		f := newFakeCollector()
		f.answer(declare(backups, tapes))
		name := newCollector(helloSpec(""))
		serveFake(name, f)
		makeAvailable(name, runningDigest)

		Eventually(eventsOf(name, configcontroller.EventReasonNoSchema), deployTimeout, deployPoll).Should(HaveLen(1))
		event := eventsOf(name, configcontroller.EventReasonNoSchema)(Default)[0]
		Expect(event.Type).To(Equal(corev1.EventTypeWarning))
		Expect(event.Regarding).To(And(HaveField("Kind", "Collector"), HaveField("Name", name)))
		Expect(event.Note).To(Equal("The hub can't show the data of these types as tables. " +
			backups + ": it declares no schema. " + tapes + ": its schema doesn't describe an object."))
		Consistently(eventsOf(name, configcontroller.EventReasonNoSchema), 3*time.Second, 500*time.Millisecond).Should(HaveLen(1))

		By("naming all three once the collector declares a third")
		f.answer(declare(backups, tapes, extra))
		Eventually(eventsOf(name, configcontroller.EventReasonNoSchema), deployTimeout, deployPoll).Should(HaveLen(2))
		for _, e := range eventsOf(name, configcontroller.EventReasonNoSchema)(Default) {
			if e.Note != event.Note {
				Expect(e.Note).To(And(ContainSubstring(backups), ContainSubstring(tapes), ContainSubstring(extra)))
			}
		}
	})

	It("tells no one of a collector whose types have tables", func() {
		f := newFakeCollector()
		f.answer(func(_ *collectorv1alpha2.GetInfoResponse, caps *collectorv1alpha2.GetCapabilitiesResponse) {
			caps.Produces[0].Schema = []byte(`{"type": "object", "properties": {"text": {"type": "string"}}}`)
		})
		name := newCollector(helloSpec(""))
		serveFake(name, f)
		makeAvailable(name, runningDigest)
		expectReady(name, metav1.ConditionTrue, configv1alpha1.ReasonHealthy)
		Consistently(eventsOf(name, configcontroller.EventReasonNoSchema), 3*time.Second, 500*time.Millisecond).Should(BeEmpty())
	})

	It("refuses a schema above 64 KiB as PackageInvalid, naming the type, its size and the cap", func() {
		f := newFakeCollector()
		f.answer(func(_ *collectorv1alpha2.GetInfoResponse, caps *collectorv1alpha2.GetCapabilitiesResponse) {
			caps.Produces[0].Schema = []byte(`{"description": "` + strings.Repeat("a", 65537-19) + `"}`)
		})
		name := newCollector(helloSpec(""))
		serveFake(name, f)
		makeAvailable(name, runningDigest)

		got, ready := expectReady(name, metav1.ConditionFalse, configv1alpha1.ReasonPackageInvalid)
		Expect(ready.Message).To(ContainSubstring(helloType))
		Expect(ready.Message).To(ContainSubstring("65537 bytes"))
		Expect(ready.Message).To(ContainSubstring("65536"))
		Expect(got.Status.Capabilities).To(BeNil())
	})

	It("refuses schemas above 512 KiB in all as PackageInvalid", func() {
		f := newFakeCollector()
		f.answer(func(_ *collectorv1alpha2.GetInfoResponse, caps *collectorv1alpha2.GetCapabilitiesResponse) {
			big := []byte(`{"type": "object", "description": "` + strings.Repeat("a", 60*1024) + `"}`)
			caps.Produces = nil
			for i := range 9 {
				caps.Produces = append(caps.Produces, &collectorv1alpha2.EvidenceType{
					Type: fmt.Sprintf("com.example.big%d.v1alpha1", i), Subjects: []*collectorv1alpha2.GroupKind{{Kind: helloKind}}, Schema: big,
				})
			}
			caps.Operations = nil
		})
		name := newCollector(helloSpec(""))
		serveFake(name, f)
		makeAvailable(name, runningDigest)

		got, ready := expectReady(name, metav1.ConditionFalse, configv1alpha1.ReasonPackageInvalid)
		Expect(ready.Message).To(ContainSubstring("553293 bytes"))
		Expect(ready.Message).To(ContainSubstring("524288"))
		Expect(got.Status.Capabilities).To(BeNil())
	})

	It("is SettingsInvalid for settings that break the collector's schema, says where, and is Healthy once they are fixed", func() {
		name := newCollector(helloSpec(`{"greeting": 42}`))
		serveSDK(name, &helloCollector{})
		makeAvailable(name, runningDigest)

		got, ready := expectReady(name, metav1.ConditionFalse, configv1alpha1.ReasonSettingsInvalid)
		Expect(ready.Message).To(ContainSubstring("/greeting"))
		Expect(got.Status.Capabilities).NotTo(BeNil(), "the package itself is fine, so what it declares is recorded")

		Eventually(func() error {
			var obj configv1alpha1.Collector
			if err := k8sClient.Get(ctx, client.ObjectKey{Name: name}, &obj); err != nil {
				return err
			}
			obj.Spec.Settings = &runtime.RawExtension{Raw: []byte(`{"greeting": "hello"}`)}
			return k8sClient.Update(ctx, &obj)
		}, deployTimeout, deployPoll).Should(Succeed())
		expectReady(name, metav1.ConditionTrue, configv1alpha1.ReasonHealthy)
	})

	It("is SettingsInvalid when the collector's own check refuses the settings, and gives its problems", func() {
		name := newCollector(helloSpec(`{"greeting": "bonjour"}`))
		serveSDK(name, &helloCollector{refuse: func(json.RawMessage) []string {
			return []string{"the greeting must be in English"}
		}})
		makeAvailable(name, runningDigest)

		_, ready := expectReady(name, metav1.ConditionFalse, configv1alpha1.ReasonSettingsInvalid)
		Expect(ready.Message).To(ContainSubstring("the greeting must be in English"))
	})

	// A collector refuses the operator until it has loaded the certificate that the operator's authority issued
	// for it, so a check that fails within a grace after the certificate was issued says nothing yet. The suite's
	// clock moves past the grace.
	It("is NoData while its health checks fail within the grace, CollectorFailing after it with one event, and Healthy again once it serves", func() {
		f := newFakeCollector()
		f.serve(false)
		name := newCollector(helloSpec(""))
		serveFake(name, f)
		makeAvailable(name, runningDigest)

		got, _ := expectReady(name, metav1.ConditionUnknown, configv1alpha1.ReasonNoData)
		Expect(got.Status.Capabilities).NotTo(BeNil(), "the collector answered everything but its health")
		Consistently(func(g Gomega) string {
			_, ready := readyOf(name)(g)
			return ready.Reason
		}, 3*time.Second, 500*time.Millisecond).Should(Equal(configv1alpha1.ReasonNoData))
		Expect(unhealthyEvents(name)(Default)).To(BeEmpty())

		By("failing once the grace is over")
		clock.advance(3 * time.Minute)
		_, ready := expectReady(name, metav1.ConditionFalse, configv1alpha1.ReasonCollectorFailing)
		Expect(ready.Message).To(ContainSubstring("NOT_SERVING"))
		Eventually(unhealthyEvents(name), deployTimeout, deployPoll).Should(HaveLen(1))
		event := unhealthyEvents(name)(Default)[0]
		Expect(event.Type).To(Equal(corev1.EventTypeWarning))
		Expect(event.Regarding).To(And(HaveField("Kind", "Collector"), HaveField("Name", name)))
		Expect(event.Note).To(Equal(ready.Message))
		By("recording no further event, however often the deployer checks it again")
		Consistently(unhealthyEvents(name), 3*time.Second, 500*time.Millisecond).Should(HaveLen(1))

		By("being Healthy once it answers SERVING again")
		f.serve(true)
		got, _ = expectReady(name, metav1.ConditionTrue, configv1alpha1.ReasonHealthy)
		Expect(got.Status.LastSuccessTime).NotTo(BeNil())
		Expect(unhealthyEvents(name)(Default)).To(HaveLen(1), "recovering records no event")
	})

	// The SDK's server answers SERVING until it stops, so a collector that crash-loops, or is killed for its memory,
	// shows as a Deployment without an available replica: it can't be reached, and after the grace it is failing.
	It("is NoData, and CollectorFailing with one event after the grace, once its Deployment has no available replica", func() {
		name := newCollector(helloSpec(""))
		serveFake(name, newFakeCollector())
		makeAvailable(name, runningDigest)
		expectReady(name, metav1.ConditionTrue, configv1alpha1.ReasonHealthy)

		Eventually(func(g Gomega) {
			var d appsv1.Deployment
			g.Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: operatorNamespace, Name: certs.ServiceName(name)}, &d)).To(Succeed())
			d.Status.AvailableReplicas, d.Status.ReadyReplicas = 0, 0
			g.Expect(k8sClient.Status().Update(ctx, &d)).To(Succeed())
		}, deployTimeout, deployPoll).Should(Succeed())
		expectReady(name, metav1.ConditionUnknown, configv1alpha1.ReasonNoData)
		Expect(unhealthyEvents(name)(Default)).To(BeEmpty(), "within the grace")

		clock.advance(3 * time.Minute)
		_, ready := expectReady(name, metav1.ConditionFalse, configv1alpha1.ReasonCollectorFailing)
		Expect(ready.Message).To(ContainSubstring("0 of 1"))
		Eventually(unhealthyEvents(name), deployTimeout, deployPoll).Should(HaveLen(1))
		Consistently(unhealthyEvents(name), 3*time.Second, 500*time.Millisecond).Should(HaveLen(1))
	})

	// What a collector answers is its own text, and kubectl prints a condition as it is.
	It("makes the collector's text printable, and bounds it, in the condition and in the event", func() {
		f := newFakeCollector()
		f.refuseSettings("\x1b[31mred\u202e" + strings.Repeat("é", 1000))
		name := newCollector(helloSpec(""))
		serveFake(name, f)
		makeAvailable(name, runningDigest)

		_, ready := expectReady(name, metav1.ConditionFalse, configv1alpha1.ReasonSettingsInvalid)
		Expect(len(ready.Message)).To(BeNumerically("<=", maxMessageBytes))
		Expect(utf8.ValidString(ready.Message)).To(BeTrue())
		Expect(strings.ContainsFunc(ready.Message, func(r rune) bool { return !unicode.IsPrint(r) })).To(BeFalse(), ready.Message)
		Expect(ready.Message).To(And(ContainSubstring("[31mred"), HaveSuffix("...")))
		Eventually(unhealthyEvents(name), deployTimeout, deployPoll).Should(HaveLen(1))
		Expect(unhealthyEvents(name)(Default)[0].Note).To(Equal(ready.Message))
	})

	// What the deployer made for a Collector carries it as the controller owner, which the garbage collector of a real
	// cluster follows; envtest runs none. The TLS Secret holds the collector's key, and may never have got its owner,
	// so the finalizer deletes it itself.
	It("deletes the TLS Secret of a deleted Collector, and lets it go", func() {
		name := newCollector(helloSpec(""))
		secret := client.ObjectKey{Namespace: operatorNamespace, Name: certs.SecretName(name)}
		Eventually(func(g Gomega) {
			var obj configv1alpha1.Collector
			g.Expect(k8sClient.Get(ctx, client.ObjectKey{Name: name}, &obj)).To(Succeed())
			g.Expect(obj.Finalizers).To(ContainElement(evidenceFinalizer))
			g.Expect(k8sClient.Get(ctx, secret, &corev1.Secret{})).To(Succeed())
		}, deployTimeout, deployPoll).Should(Succeed())

		By("deleting the Collector")
		Expect(k8sClient.Delete(ctx, &configv1alpha1.Collector{ObjectMeta: metav1.ObjectMeta{Name: name}})).To(Succeed())
		Eventually(func() error {
			return k8sClient.Get(ctx, client.ObjectKey{Name: name}, &configv1alpha1.Collector{})
		}, deployTimeout, deployPoll).Should(Satisfy(apierrors.IsNotFound), "the finalizer lets it go")

		Expect(k8sClient.Get(ctx, secret, &corev1.Secret{})).
			To(Satisfy(apierrors.IsNotFound), "the finalizer deletes the TLS Secret, and its key, itself")
	})

	// The stream workers of a collector that doesn't watch renew their roles at once, and the deployer writes what they
	// report at its next check, through the status, which moves no generation: its own write starts no check.
	It("writes the streams that the runtimes report into the status, and the generation stays", func() {
		f := newFakeCollector()
		f.answer(func(_ *collectorv1alpha2.GetInfoResponse, caps *collectorv1alpha2.GetCapabilitiesResponse) {
			caps.Watches = false
		})
		name := newCollector(helloSpec(""))
		serveFake(name, f)
		makeAvailable(name, runningDigest)
		healthy, _ := expectReady(name, metav1.ConditionTrue, configv1alpha1.ReasonHealthy)

		var got *configv1alpha1.Collector
		Eventually(func(g Gomega) []configv1alpha1.CollectorStream {
			got, _ = readyOf(name)(g)
			return got.Status.Streams
		}, deployTimeout, deployPoll).Should(SatisfyAll(
			HaveExactElements(HaveField("Role", configv1alpha1.CollectorRoleSpoke)),
			HaveEach(SatisfyAll(
				HaveField("State", configv1alpha1.CollectorStreamNone),
				HaveField("RenewTime.Time", BeTemporally("~", time.Now(), time.Minute)),
			)),
		), "an entry for the role that spec.role names, though the package declares both")
		Expect(got.Generation).To(Equal(healthy.Generation), "a status write moves no generation")
	})
})

// --- what a collector answers to GetInfo and GetCapabilities ---

// The tests below run without the suite's API server: they check what the deployer makes of an answer, and how its
// grace works on a clock of their own.

func TestAnAnswerToGetInfoWithoutANameOrAVersionIsPackageInvalid(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(*collectorv1alpha2.GetInfoResponse)
		reason string
		says   string
	}{
		"no name":                        {func(i *collectorv1alpha2.GetInfoResponse) { i.Name = "" }, configv1alpha1.ReasonPackageInvalid, "no name"},
		"no version":                     {func(i *collectorv1alpha2.GetInfoResponse) { i.Version = "" }, configv1alpha1.ReasonPackageInvalid, "no version"},
		"a version of 129 characters":    {func(i *collectorv1alpha2.GetInfoResponse) { i.Version = strings.Repeat("1", 129) }, configv1alpha1.ReasonPackageInvalid, "128"},
		"a version that isn't printable": {func(i *collectorv1alpha2.GetInfoResponse) { i.Version = "1.0\n" }, configv1alpha1.ReasonPackageInvalid, "printable"},
		"no version of the API":          {func(i *collectorv1alpha2.GetInfoResponse) { i.ApiVersions = nil }, configv1alpha1.ReasonUnsupportedAPIVersion, "v1alpha2"},
		"only another version of the API": {func(i *collectorv1alpha2.GetInfoResponse) { i.ApiVersions = []string{"v9", "v1beta1"} },
			configv1alpha1.ReasonUnsupportedAPIVersion, `"v9", "v1beta1"`},
	} {
		t.Run(name, func(t *testing.T) {
			info := newFakeCollector().info
			tc.change(info)

			version, reason, message := configcontroller.CheckInfo(info)

			require.Empty(t, version)
			require.Equal(t, tc.reason, reason)
			require.Contains(t, message, tc.says)
		})
	}

	version, reason, message := configcontroller.CheckInfo(&collectorv1alpha2.GetInfoResponse{
		Name: helloName, Version: "1.2.3", ApiVersions: []string{"v9", speaks},
	})
	require.Equal(t, "1.2.3", version, "a collector that also speaks another version is fine")
	require.Empty(t, reason)
	require.Empty(t, message)
}

// The schema of the Collector requires what status.capabilities holds, and bounds it. An answer that the API would
// refuse, and one that vexplain can't use, is PackageInvalid, and nothing of it is recorded: a partial answer would
// read as a collector that produces less than it does.
func TestAMalformedAnswerToGetCapabilitiesIsPackageInvalidAndNothingOfItIsRecorded(t *testing.T) {
	// What the error of each case says, at least.
	const (
		saysRole          = "role"
		saysTwice         = "twice"
		saysNoCompile     = "doesn't compile"
		saysTooMany       = "32"
		outsideThePattern = "hello"
		saysNamedHello    = `"` + outsideThePattern + `"`
		saysPrintable     = "printable"
		saysLabelLength   = "63"
	)
	// rule returns a permission rule of the groups, resources and verbs.
	rule := func(groups, resources, verbs []string) []*collectorv1alpha2.PolicyRule {
		return []*collectorv1alpha2.PolicyRule{{ApiGroups: groups, Resources: resources, Verbs: verbs}}
	}
	core, secrets, get := []string{""}, []string{"secrets"}, []string{verbGet}
	typeNamed := func(n int) string { return fmt.Sprintf("com.example.type%d.v1alpha1", n) }
	for name, tc := range map[string]struct {
		change func(*collectorv1alpha2.GetCapabilitiesResponse)
		says   string
	}{
		"no role": {func(c *collectorv1alpha2.GetCapabilitiesResponse) {
			c.Roles = []collectorv1alpha2.Role{collectorv1alpha2.Role_ROLE_UNSPECIFIED}
		}, saysRole},
		"a role that no version knows": {func(c *collectorv1alpha2.GetCapabilitiesResponse) {
			c.Roles = []collectorv1alpha2.Role{7}
		}, saysRole},
		"a role listed twice": {func(c *collectorv1alpha2.GetCapabilitiesResponse) {
			c.Roles = []collectorv1alpha2.Role{collectorv1alpha2.Role_ROLE_HUB, collectorv1alpha2.Role_ROLE_HUB}
		}, saysTwice},
		"a produced type without a name": {func(c *collectorv1alpha2.GetCapabilitiesResponse) {
			c.Produces[0].Type = ""
		}, `the type ""`},
		"a produced type outside the pattern of types": {func(c *collectorv1alpha2.GetCapabilitiesResponse) {
			c.Produces[0].Type = outsideThePattern
		}, saysNamedHello},
		"a produced type of 254 characters": {func(c *collectorv1alpha2.GetCapabilitiesResponse) {
			c.Produces[0].Type = "com." + strings.Repeat("a", 241) + ".v1alpha1"
		}, "253"},
		"a produced type without subjects": {func(c *collectorv1alpha2.GetCapabilitiesResponse) {
			c.Produces[0].Subjects = nil
		}, "no subjects"},
		"a subject kind that isn't in CamelCase": {func(c *collectorv1alpha2.GetCapabilitiesResponse) {
			c.Produces[0].Subjects = []*collectorv1alpha2.GroupKind{{Kind: "hello kind"}}
		}, "CamelCase"},
		"a subject kind of an API group that no group is": {func(c *collectorv1alpha2.GetCapabilitiesResponse) {
			c.Produces[0].Subjects = []*collectorv1alpha2.GroupKind{{Group: "Hello_Group", Kind: helloKind}}
		}, "API group"},
		"9 subject kinds": {func(c *collectorv1alpha2.GetCapabilitiesResponse) {
			c.Produces[0].Subjects = nil
			for i := range 9 {
				c.Produces[0].Subjects = append(c.Produces[0].Subjects, &collectorv1alpha2.GroupKind{Kind: "Kind" + strings.Repeat("X", i)})
			}
		}, moreThan8},
		"33 resource kinds": {func(c *collectorv1alpha2.GetCapabilitiesResponse) {
			for i := range 33 {
				c.Produces[0].Resources = append(c.Produces[0].Resources, &collectorv1alpha2.GroupKind{Kind: "Kind" + strings.Repeat("X", i)})
			}
		}, "more than the 32"},
		"a maximum age of 59 seconds": {func(c *collectorv1alpha2.GetCapabilitiesResponse) {
			c.Produces[0].MaxAgeSeconds = 59
		}, "maxAge"},
		"a kind without a key": {func(c *collectorv1alpha2.GetCapabilitiesResponse) {
			c.Kinds = []*collectorv1alpha2.IntroducedKind{{Kind: &collectorv1alpha2.GroupKind{Kind: helloKind},
				Scope: collectorv1alpha2.KindScope_KIND_SCOPE_FLEET}}
		}, "no key"},
		"a kind without a scope": {func(c *collectorv1alpha2.GetCapabilitiesResponse) {
			c.Kinds = []*collectorv1alpha2.IntroducedKind{{Kind: &collectorv1alpha2.GroupKind{Kind: helloKind}, Key: itsName}}
		}, "no scope"},
		"a kind key of 257 characters": {func(c *collectorv1alpha2.GetCapabilitiesResponse) {
			c.Kinds = []*collectorv1alpha2.IntroducedKind{{Kind: &collectorv1alpha2.GroupKind{Kind: helloKind},
				Key: strings.Repeat("k", 257), Scope: collectorv1alpha2.KindScope_KIND_SCOPE_FLEET}}
		}, "256"},
		"17 kinds": {func(c *collectorv1alpha2.GetCapabilitiesResponse) {
			for i := range 17 {
				c.Kinds = append(c.Kinds, &collectorv1alpha2.IntroducedKind{Kind: &collectorv1alpha2.GroupKind{Kind: "Kind" + strings.Repeat("X", i)},
					Key: itsName, Scope: collectorv1alpha2.KindScope_KIND_SCOPE_FLEET})
			}
		}, "more than the 16"},
		"a schema that isn't JSON": {func(c *collectorv1alpha2.GetCapabilitiesResponse) {
			c.Produces[0].Schema = []byte(`{"type":`)
		}, "schema"},
		"a schema that doesn't compile": {func(c *collectorv1alpha2.GetCapabilitiesResponse) {
			c.Produces[0].Schema = []byte(`{"type": 5}`)
		}, saysNoCompile},
		"a schema that refers outside itself": {func(c *collectorv1alpha2.GetCapabilitiesResponse) {
			c.Produces[0].Schema = []byte(`{"$ref": "https://schemas.example/hello.json"}`)
		}, saysNoCompile},
		"a produced type listed twice": {func(c *collectorv1alpha2.GetCapabilitiesResponse) {
			c.Produces = append(c.Produces, c.Produces[0])
		}, saysTwice},
		"33 produced types": {func(c *collectorv1alpha2.GetCapabilitiesResponse) {
			c.Produces = nil
			for i := range 33 {
				c.Produces = append(c.Produces, &collectorv1alpha2.EvidenceType{
					Type: typeNamed(i), Subjects: []*collectorv1alpha2.GroupKind{{Kind: helloKind}}, Schema: []byte(`{}`),
				})
			}
		}, saysTooMany},
		"an operation without a name": {func(c *collectorv1alpha2.GetCapabilitiesResponse) {
			c.Operations[0].Name = ""
		}, "without a name"},
		"an operation of a name of 64 characters": {func(c *collectorv1alpha2.GetCapabilitiesResponse) {
			c.Operations[0].Name = strings.Repeat("o", 64)
		}, saysLabelLength},
		"an operation whose name isn't printable": {func(c *collectorv1alpha2.GetCapabilitiesResponse) {
			c.Operations[0].Name = "greet\n"
		}, saysPrintable},
		"an operation listed twice": {func(c *collectorv1alpha2.GetCapabilitiesResponse) {
			c.Operations = append(c.Operations, c.Operations[0])
		}, "two operations named"},
		"17 operations": {func(c *collectorv1alpha2.GetCapabilitiesResponse) {
			c.Operations = nil
			for i := range 17 {
				c.Operations = append(c.Operations, &collectorv1alpha2.Operation{
					Name: fmt.Sprintf("op-%d", i), Subject: &collectorv1alpha2.GroupKind{Kind: helloKind},
					When: collectorv1alpha2.When_WHEN_EVERY_SUBJECT,
				})
			}
		}, "16"},
		"an operation of a subject kind that its type doesn't have": {func(c *collectorv1alpha2.GetCapabilitiesResponse) {
			c.Operations[0].Subject = &collectorv1alpha2.GroupKind{Kind: "Other"}
			c.Operations[0].Produces = []string{helloType}
		}, "isn't a subject kind"},
		"an operation without a moment": {func(c *collectorv1alpha2.GetCapabilitiesResponse) {
			c.Operations[0].When = collectorv1alpha2.When_WHEN_UNSPECIFIED
		}, "no When"},
		"an operation with a timeout of 3601 seconds": {func(c *collectorv1alpha2.GetCapabilitiesResponse) {
			c.Operations[0].TimeoutSeconds = 3601
		}, "timeout"},
		"an operation that consumes a type outside the pattern of types": {func(c *collectorv1alpha2.GetCapabilitiesResponse) {
			c.Operations[0].Consumes = []*collectorv1alpha2.ConsumedType{{Type: "Findings"}}
		}, `"Findings"`},
		"an operation that consumes 33 types": {func(c *collectorv1alpha2.GetCapabilitiesResponse) {
			c.Operations[0].Consumes = nil
			for i := range 33 {
				c.Operations[0].Consumes = append(c.Operations[0].Consumes, &collectorv1alpha2.ConsumedType{Type: typeNamed(i)})
			}
		}, saysTooMany},
		"an operation that consumes an answer to a change that no version knows": {func(c *collectorv1alpha2.GetCapabilitiesResponse) {
			c.Operations[0].Consumes = []*collectorv1alpha2.ConsumedType{{Type: helloType, OnChange: 7}}
		}, "answer to a change"},
		"an operation that produces a type outside the pattern of types": {func(c *collectorv1alpha2.GetCapabilitiesResponse) {
			c.Operations[0].Produces = []string{outsideThePattern}
		}, saysNamedHello},
		"an operation that consumes a type listed twice": {func(c *collectorv1alpha2.GetCapabilitiesResponse) {
			c.Operations[0].Consumes = []*collectorv1alpha2.ConsumedType{{Type: helloType}, {Type: helloType}}
		}, saysTwice},
		"a settings schema that doesn't compile": {func(c *collectorv1alpha2.GetCapabilitiesResponse) {
			c.SettingsSchema = []byte(`{"properties": []}`)
		}, saysNoCompile},
		"a permission rule without an API group": {func(c *collectorv1alpha2.GetCapabilitiesResponse) {
			c.Permissions = rule(nil, secrets, get)
		}, "API group"},
		"a permission rule without a resource": {func(c *collectorv1alpha2.GetCapabilitiesResponse) {
			c.Permissions = rule(core, nil, get)
		}, "resource"},
		"a permission rule without a verb": {func(c *collectorv1alpha2.GetCapabilitiesResponse) {
			c.Permissions = rule(core, secrets, nil)
		}, "verb"},
		"a permission rule with an empty resource": {func(c *collectorv1alpha2.GetCapabilitiesResponse) {
			c.Permissions = rule(core, []string{""}, get)
		}, "resource"},
		"a permission rule with an empty verb": {func(c *collectorv1alpha2.GetCapabilitiesResponse) {
			c.Permissions = rule(core, secrets, []string{""})
		}, "verb"},
		"an API group of 254 characters": {func(c *collectorv1alpha2.GetCapabilitiesResponse) {
			c.Permissions = rule([]string{strings.Repeat("g", 254)}, secrets, get)
		}, "253"},
		"a resource of 64 characters": {func(c *collectorv1alpha2.GetCapabilitiesResponse) {
			c.Permissions = rule(core, []string{strings.Repeat("r", 64)}, get)
		}, saysLabelLength},
		"a subresource of 64 characters": {func(c *collectorv1alpha2.GetCapabilitiesResponse) {
			c.Permissions = rule(core, []string{"pods/" + strings.Repeat("s", 64)}, get)
		}, saysLabelLength},
		"a verb of 64 characters": {func(c *collectorv1alpha2.GetCapabilitiesResponse) {
			c.Permissions = rule(core, secrets, []string{strings.Repeat("v", 64)})
		}, saysLabelLength},
		"a verb that isn't printable": {func(c *collectorv1alpha2.GetCapabilitiesResponse) {
			c.Permissions = rule(core, secrets, []string{"get\x1b[31m"})
		}, saysPrintable},
		"more permissions than the deployer checks": {func(c *collectorv1alpha2.GetCapabilitiesResponse) {
			verbs := make([]string, 0, 129)
			for i := range 129 {
				verbs = append(verbs, fmt.Sprintf("verb-%d", i))
			}
			c.Permissions = []*collectorv1alpha2.PolicyRule{{ApiGroups: []string{""}, Resources: []string{"secrets"}, Verbs: verbs}}
		}, "128"},
	} {
		t.Run(name, func(t *testing.T) {
			answer := helloCapabilities()
			// The SDK checks what an operation produces first, so the cases of the types reach their own checks.
			answer.Operations[0].Produces = nil
			tc.change(answer)

			recorded, err := configcontroller.CapabilitiesOf(answer)

			require.ErrorContains(t, err, tc.says)
			require.Nil(t, recorded)
		})
	}
}

// What status.capabilities records doesn't depend on the order in which a collector lists what it declares, so a
// collector that answers in another order each time doesn't change the status each time.
func TestTheCapabilitiesAreRecordedInOrder(t *testing.T) {
	kind := func(group, name string) *collectorv1alpha2.GroupKind {
		return &collectorv1alpha2.GroupKind{Group: group, Kind: name}
	}
	answer := &collectorv1alpha2.GetCapabilitiesResponse{
		Roles: []collectorv1alpha2.Role{collectorv1alpha2.Role_ROLE_SPOKE, collectorv1alpha2.Role_ROLE_HUB},
		Kinds: []*collectorv1alpha2.IntroducedKind{
			{Kind: kind("", "Zone"), Key: itsName, Scope: collectorv1alpha2.KindScope_KIND_SCOPE_CLUSTER},
			{Kind: kind("", "Image"), Key: "its digest", Scope: collectorv1alpha2.KindScope_KIND_SCOPE_FLEET},
		},
		// An operation asked on request needs the maximum age of what it produces.
		Produces: []*collectorv1alpha2.EvidenceType{
			{Type: helloType, Subjects: []*collectorv1alpha2.GroupKind{kind("", "Zone"), kind("", "Image")}, MaxAgeSeconds: 600,
				Resources: []*collectorv1alpha2.GroupKind{kind("apps", "StatefulSet"), kind("apps", "Deployment")}},
			{Type: greetingType, Subjects: []*collectorv1alpha2.GroupKind{kind("", "Image")}, MaxAgeSeconds: 600},
		},
		Operations: []*collectorv1alpha2.Operation{
			{Name: "wave", Subject: kind("", "Image"), Produces: []string{helloType, greetingType},
				When: collectorv1alpha2.When_WHEN_ON_REQUEST},
			{Name: greet, Subject: kind("", "Image"), When: collectorv1alpha2.When_WHEN_EVERY_SUBJECT,
				Consumes: []*collectorv1alpha2.ConsumedType{{Type: helloType},
					{Type: greetingType, OnChange: collectorv1alpha2.OnChange_ON_CHANGE_IGNORE}}},
		},
	}

	recorded, err := configcontroller.CapabilitiesOf(answer)

	require.NoError(t, err)
	image, zone := configv1alpha1.GroupKind{Kind: "Image"}, configv1alpha1.GroupKind{Kind: "Zone"}
	require.Equal(t, &configv1alpha1.CollectorCapabilities{
		Roles: []configv1alpha1.CollectorRole{configv1alpha1.CollectorRoleHub, configv1alpha1.CollectorRoleSpoke},
		Kinds: []configv1alpha1.IntroducedKind{
			{Kind: "Image", Key: "its digest", Scope: configv1alpha1.KindScopeFleet},
			{Kind: "Zone", Key: itsName, Scope: configv1alpha1.KindScopeCluster},
		},
		Produces: []configv1alpha1.ProducedType{
			{Type: greetingType, Subjects: []configv1alpha1.GroupKind{image}, MaxAgeSeconds: ptr.To[int64](600)},
			{Type: helloType, Subjects: []configv1alpha1.GroupKind{image, zone}, MaxAgeSeconds: ptr.To[int64](600),
				Resources: []configv1alpha1.GroupKind{{Group: ptr.To(groupApps), Kind: kindDeployment}, {Group: ptr.To("apps"), Kind: "StatefulSet"}}},
		},
		Watch: configv1alpha1.CollectorWatchNotSupported,
		Operations: []configv1alpha1.CollectorOperation{
			{Name: greet, Subject: image, When: configv1alpha1.OperationWhenEverySubject, TimeoutSeconds: 600,
				Consumes: []configv1alpha1.ConsumedType{
					{Type: greetingType, OnChange: configv1alpha1.OnChangeIgnore},
					{Type: helloType, OnChange: configv1alpha1.OnChangeAsk},
				}},
			{Name: "wave", Subject: image, When: configv1alpha1.OperationWhenOnRequest, TimeoutSeconds: 600,
				Produces: []string{greetingType, helloType}},
		},
	}, recorded)
}

// The status records a type's declared maxAge, and an operation's timeout.
func TestTheStatusRecordsTheMaxAgeAndTheTimeoutOfAnOperation(t *testing.T) {
	answer := helloCapabilities()
	answer.Produces[0].MaxAgeSeconds = 3600
	answer.Operations[0].TimeoutSeconds = 90

	recorded, err := configcontroller.CapabilitiesOf(answer)

	require.NoError(t, err)
	require.Equal(t, []configv1alpha1.ProducedType{
		{Type: helloType, Subjects: []configv1alpha1.GroupKind{{Kind: helloKind}}, MaxAgeSeconds: ptr.To[int64](3600), Schema: ptr.To(`{"type": "object"}`)},
	}, recorded.Produces)
	require.Equal(t, int64(90), recorded.Operations[0].TimeoutSeconds)
}

// An override of the maxAge of a type that the collector doesn't produce is a typo, and the Collector says so.
func TestAnOverrideOfATypeTheCollectorDoesntProduceIsProducesInvalid(t *testing.T) {
	e := newGraceEnv(t)
	obj := e.collectorObject()
	obj.Spec.Produces = []configv1alpha1.ProducedTypeOverride{
		{Type: helloType, MaxAgeSeconds: 600},
		{Type: "com.example.other.v1alpha1", MaxAgeSeconds: 600},
	}
	require.NoError(t, e.client.Update(t.Context(), obj))
	r := e.start()
	e.reconcile(r)
	e.makeAvailable()
	e.serve()

	ready := e.reconcile(r)

	require.Equal(t, metav1.ConditionFalse, ready.Status)
	require.Equal(t, configv1alpha1.ReasonProducesInvalid, ready.Reason, ready.Message)
	require.Contains(t, ready.Message, `"com.example.other.v1alpha1"`)
	require.NotContains(t, ready.Message, helloType)
	require.NotNil(t, e.collectorObject().Status.Capabilities, "what the package declares is recorded")
}

// A maxAge applies to the evidence that operations return. A stream writes a record only when it changes, so a maxAge
// would expire records of a type that only a stream delivers while they are current: an override of one is refused.
func TestAnOverrideOfATypeThatNoOperationReturnsIsProducesInvalid(t *testing.T) {
	const streamed = "com.example.streamed.v1alpha1"
	e := newGraceEnv(t)
	e.collector.answer(func(_ *collectorv1alpha2.GetInfoResponse, caps *collectorv1alpha2.GetCapabilitiesResponse) {
		caps.Produces = append(caps.Produces, &collectorv1alpha2.EvidenceType{
			Type: streamed, Subjects: []*collectorv1alpha2.GroupKind{{Kind: helloKind}}, Schema: []byte(`{"type": "object"}`),
		})
	})
	obj := e.collectorObject()
	obj.Spec.Produces = []configv1alpha1.ProducedTypeOverride{
		{Type: helloType, MaxAgeSeconds: 600},
		{Type: streamed, MaxAgeSeconds: 600},
	}
	require.NoError(t, e.client.Update(t.Context(), obj))
	r := e.start()
	e.reconcile(r)
	e.makeAvailable()
	e.serve()

	ready := e.reconcile(r)

	require.Equal(t, metav1.ConditionFalse, ready.Status)
	require.Equal(t, configv1alpha1.ReasonProducesInvalid, ready.Reason, ready.Message)
	require.Contains(t, ready.Message, `"`+streamed+`"`)
	require.NotContains(t, ready.Message, helloType)
}

// The type that an operation returns takes an override of its maxAge.
func TestAnOverrideOfATypeThatAnOperationReturnsIsAccepted(t *testing.T) {
	e := newGraceEnv(t)
	obj := e.collectorObject()
	obj.Spec.Produces = []configv1alpha1.ProducedTypeOverride{{Type: helloType, MaxAgeSeconds: 600}}
	require.NoError(t, e.client.Update(t.Context(), obj))
	r := e.start()
	e.reconcile(r)
	e.makeAvailable()
	e.serve()

	ready := e.reconcile(r)

	require.Equal(t, configv1alpha1.ReasonHealthy, ready.Reason, ready.Message)
}

func TestTheSchedulesAreRecordedInOrder(t *testing.T) {
	answer := helloCapabilities()
	answer.Schedules = []*collectorv1alpha2.Schedule{
		{Name: scheduleRefresh, Cron: cronEverySixHours}, {Name: scheduleCompact, Cron: cronWeekly},
	}

	recorded, err := configcontroller.CapabilitiesOf(answer)

	require.NoError(t, err)
	require.Equal(t, []configv1alpha1.CollectorSchedule{
		{Name: scheduleCompact, Cron: cronWeekly}, {Name: scheduleRefresh, Cron: cronEverySixHours},
	}, recorded.Schedules)
}

func TestMalformedSchedulesAreRefused(t *testing.T) {
	many := make([]*collectorv1alpha2.Schedule, 9)
	for i := range many {
		many[i] = &collectorv1alpha2.Schedule{Name: fmt.Sprintf("schedule-%d", i), Cron: cronHourly}
	}
	tests := map[string]struct {
		schedules []*collectorv1alpha2.Schedule
		says      string
	}{
		"a schedule without a name": {[]*collectorv1alpha2.Schedule{{Cron: cronHourly}}, aboutAMissingName},
		"a schedule without a cron": {[]*collectorv1alpha2.Schedule{{Name: scheduleRefresh}}, `"refresh"`},
		"a name that isn't printable": {
			[]*collectorv1alpha2.Schedule{{Name: "re\x07fresh", Cron: cronHourly}}, "printable"},
		"a name that is too long": {
			[]*collectorv1alpha2.Schedule{{Name: strings.Repeat("a", 64), Cron: cronHourly}}, "63"},
		"a cron that is too long": {
			[]*collectorv1alpha2.Schedule{{Name: scheduleRefresh, Cron: strings.Repeat("*", 129)}}, "128"},
		"a name twice": {
			[]*collectorv1alpha2.Schedule{{Name: scheduleRefresh, Cron: cronHourly}, {Name: scheduleRefresh, Cron: "1 * * * *"}}, "two schedules"},
		"more schedules than the status holds": {many, moreThan8},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			answer := helloCapabilities()
			answer.Schedules = tc.schedules

			recorded, err := configcontroller.CapabilitiesOf(answer)

			require.ErrorContains(t, err, tc.says)
			require.Nil(t, recorded)
		})
	}
}

func TestTheFeedsAreRecordedInOrderInWholeSeconds(t *testing.T) {
	built := time.Date(2026, 11, 8, 3, 0, 0, 500, time.UTC)
	info := newFakeCollector().info
	info.Feeds = []*collectorv1alpha2.Feed{
		{Name: databaseFeed, Version: "v7", BuiltTime: timestamppb.New(built)},
		{Name: advisoriesName, Version: "2026-11-01"},
	}

	feeds, reason, message := configcontroller.FeedsOf(info)

	require.Empty(t, reason, message)
	require.Equal(t, []configv1alpha1.CollectorFeed{
		{Name: advisoriesName, Version: "2026-11-01"},
		{Name: databaseFeed, Version: "v7", BuiltTime: ptr.To(metav1.NewTime(built.Truncate(time.Second)))},
	}, feeds)
}

func TestMalformedFeedsArePackageInvalid(t *testing.T) {
	many := make([]*collectorv1alpha2.Feed, 9)
	for i := range many {
		many[i] = &collectorv1alpha2.Feed{Name: fmt.Sprintf("feed-%d", i), Version: "v1"}
	}
	tests := map[string]struct {
		feeds []*collectorv1alpha2.Feed
		says  string
	}{
		"a feed without a name":    {[]*collectorv1alpha2.Feed{{Version: "v1"}}, aboutAMissingName},
		"a feed without a version": {[]*collectorv1alpha2.Feed{{Name: databaseFeed}}, "\"" + databaseFeed + "\""},
		"a version that is too long": {
			[]*collectorv1alpha2.Feed{{Name: databaseFeed, Version: strings.Repeat("v", 129)}}, "128"},
		"a name twice": {
			[]*collectorv1alpha2.Feed{{Name: "a", Version: "1"}, {Name: "a", Version: "2"}}, "twice"},
		"more feeds than the status holds": {many, moreThan8},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			info := newFakeCollector().info
			info.Feeds = tc.feeds

			feeds, reason, message := configcontroller.FeedsOf(info)

			require.Equal(t, configv1alpha1.ReasonPackageInvalid, reason)
			require.Contains(t, message, tc.says)
			require.Nil(t, feeds)
		})
	}
}

// --- the grace of the health check ---

// graceCollector is the name of the Collector of the tests of the grace.
const graceCollector = "hello"

// The verbs of the fake client's calls that a test of the grace can refuse.
const (
	verbGetObject = "get"
	verbUpdate    = "update"
	verbCreate    = "create"
)

// graceEnv is a deployer that a test reconciles itself, over a fake client, on a clock of its own, with a collector
// that the test serves.
type graceEnv struct {
	t        *testing.T
	client   client.Client
	routes   *collectorRoutes
	recorder *events.FakeRecorder
	now      time.Time
	request  ctrl.Request
	// collector is what the test serves as the collector.
	collector *fakeCollector
	// refuse, when a test sets it, answers each get, create and update of the fake client first: an error that it
	// returns is the API server's answer.
	refuse func(verb string, obj client.Object) error
	// secretReads counts the reads of the collector's TLS Secret.
	secretReads int
	// scheduleClock is the clock of the deployer's scheduler, which a test moves, and whose rounds it runs itself.
	scheduleClock *clocktesting.FakeClock
}

// newGraceEnv returns the environment of a test, whose Collector is named graceCollector.
func newGraceEnv(t *testing.T) *graceEnv {
	t.Helper()
	scheme := runtime.NewScheme()
	require.NoError(t, setup.AddToScheme(scheme))
	e := &graceEnv{
		t:             t,
		routes:        newCollectorRoutes(),
		recorder:      events.NewFakeRecorder(16),
		now:           time.Date(2026, time.November, 1, 12, 0, 0, 0, time.UTC),
		request:       ctrl.Request{NamespacedName: client.ObjectKey{Name: graceCollector}},
		collector:     newFakeCollector(),
		scheduleClock: clocktesting.NewFakeClock(time.Date(2026, time.November, 1, 12, 0, 0, 0, time.UTC)),
	}
	answer := func(verb string, obj client.Object) error {
		if _, ok := obj.(*corev1.Secret); ok && verb == verbGetObject {
			e.secretReads++
		}
		if e.refuse == nil {
			return nil
		}
		return e.refuse(verb, obj)
	}
	e.client = fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(&configv1alpha1.Collector{
			ObjectMeta: metav1.ObjectMeta{Name: graceCollector, Generation: 1},
			Spec:       configv1alpha1.CollectorSpec{Package: examplePackage},
		}).
		WithStatusSubresource(&configv1alpha1.Collector{}).
		WithInterceptorFuncs(interceptor.Funcs{
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				if err := answer(verbGetObject, obj); err != nil {
					return err
				}
				return c.Get(ctx, key, obj, opts...)
			},
			Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
				if err := answer(verbCreate, obj); err != nil {
					return err
				}
				// The fake client would keep a review as an object, and answer nothing: here each review allows what it
				// asks, as RBAC does once the operator has granted it.
				if review, ok := obj.(*authorizationv1.SubjectAccessReview); ok {
					review.Status.Allowed = true
					return nil
				}
				return c.Create(ctx, obj, opts...)
			},
			Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
				if err := answer(verbUpdate, obj); err != nil {
					return err
				}
				return c.Update(ctx, obj, opts...)
			},
		}).
		Build()
	return e
}

// start returns the deployer of a new process of the operator: with an authority and a pool of its own.
func (e *graceEnv) start() *configcontroller.CollectorReconciler {
	authority := certs.NewAuthority(e.client, e.client, operatorNamespace, certs.CASecretName, time.Now)
	pool := collectorclient.NewPool(authority.ClientTLS, operatorNamespace)
	pool.Dialer = e.routes.dial
	return &configcontroller.CollectorReconciler{
		Client:            e.client,
		Scheme:            e.client.Scheme(),
		APIReader:         e.client,
		Recorder:          e.recorder,
		Authority:         authority,
		Pool:              pool,
		OperatorNamespace: operatorNamespace,
		Resync:            30 * time.Second,
		Now:               func() time.Time { return e.now },
		Scheduler: configcontroller.NewScheduler(pool, collectorclient.ClusterContext(e.client, operatorNamespace),
			30*time.Second, e.scheduleClock),
	}
}

// reconcile runs one reconcile of the Collector, and returns its Ready condition after it.
func (e *graceEnv) reconcile(r *configcontroller.CollectorReconciler) *metav1.Condition {
	e.t.Helper()
	result, err := r.Reconcile(e.t.Context(), e.request)
	require.NoError(e.t, err)
	require.Equal(e.t, 30*time.Second, result.RequeueAfter)
	return e.collectorReady()
}

// reconcileFailing runs one reconcile of the Collector, which must fail, and returns the Ready condition after it,
// and the error.
func (e *graceEnv) reconcileFailing(r *configcontroller.CollectorReconciler) (*metav1.Condition, error) {
	e.t.Helper()
	_, err := r.Reconcile(e.t.Context(), e.request)
	require.Error(e.t, err)
	return e.collectorReady(), err
}

// collectorReady returns the Collector's Ready condition.
func (e *graceEnv) collectorReady() *metav1.Condition {
	e.t.Helper()
	ready := meta.FindStatusCondition(e.collectorObject().Status.Conditions, configv1alpha1.ConditionReady)
	require.NotNil(e.t, ready)
	return ready
}

// collectorObject reads the Collector, past the test's refusals.
func (e *graceEnv) collectorObject() *configv1alpha1.Collector {
	e.t.Helper()
	refuse := e.refuse
	e.refuse = nil
	defer func() { e.refuse = refuse }()
	var obj configv1alpha1.Collector
	require.NoError(e.t, e.client.Get(e.t.Context(), e.request.NamespacedName, &obj))
	return &obj
}

// makeAvailable writes the status of an available Deployment, and the pod that runs the collector, whose container
// reports that it runs the package of the Collector at runningDigest.
func (e *graceEnv) makeAvailable() {
	e.t.Helper()
	e.makeAvailableReporting("artifacts.example/vexplain/hello@" + runningDigest)
}

// rolledOut are the conditions of a Deployment whose rollout completed, as the Deployment controller sets them: its
// Progressing condition keeps that reason until the next rollout.
var rolledOut = []appsv1.DeploymentCondition{{
	Type: appsv1.DeploymentProgressing, Status: corev1.ConditionTrue, Reason: "NewReplicaSetAvailable",
	Message: `ReplicaSet "vexplain-collector-hello-5d8f9" has successfully progressed.`,
}}

// makeAvailableReporting is makeAvailable, with the pod's container reporting imageID.
func (e *graceEnv) makeAvailableReporting(imageID string) {
	e.t.Helper()
	e.setDeploymentStatus(func(d *appsv1.Deployment) appsv1.DeploymentStatus {
		return appsv1.DeploymentStatus{ObservedGeneration: d.Generation, Replicas: 1, UpdatedReplicas: 1, AvailableReplicas: 1,
			Conditions: rolledOut}
	})
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: operatorNamespace, Name: "vexplain-collector-hello-x2k4p",
		Labels: map[string]string{collectorLabel: graceCollector}}}
	require.NoError(e.t, e.client.Create(e.t.Context(), pod))
	pod.Status = corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{{Name: collectorContainer, ImageID: imageID}}}
	require.NoError(e.t, e.client.Status().Update(e.t.Context(), pod))
}

// setDeploymentStatus writes the status that status returns for the collector's Deployment, as the Deployment
// controller would.
func (e *graceEnv) setDeploymentStatus(status func(*appsv1.Deployment) appsv1.DeploymentStatus) {
	e.t.Helper()
	var d appsv1.Deployment
	require.NoError(e.t, e.client.Get(e.t.Context(), client.ObjectKey{Namespace: operatorNamespace, Name: "vexplain-collector-hello"}, &d))
	d.Status = status(&d)
	require.NoError(e.t, e.client.Status().Update(e.t.Context(), &d))
}

// healthy brings the Collector to Ready True: it reconciles once to deploy it, makes its Deployment available, serves
// the collector, and reconciles again.
func (e *graceEnv) healthy(r *configcontroller.CollectorReconciler) {
	e.t.Helper()
	e.reconcile(r)
	e.makeAvailable()
	e.serve()
	require.Equal(e.t, configv1alpha1.ReasonHealthy, e.reconcile(r).Reason)
}

// setRole sets spec.role of the Collector.
func (e *graceEnv) setRole(role configv1alpha1.CollectorRole) {
	e.t.Helper()
	obj := e.collectorObject()
	obj.Spec.Role = role
	require.NoError(e.t, e.client.Update(e.t.Context(), obj))
}

// changePackage changes the Collector's package, as an upgrade does, so that the deployer writes its Deployment again.
func (e *graceEnv) changePackage(pkg string) {
	e.t.Helper()
	obj := e.collectorObject()
	obj.Spec.Package = pkg
	require.NoError(e.t, e.client.Update(e.t.Context(), obj))
}

// serve serves the test's collector with the certificate that its Secret holds now, as a collector does once it
// has loaded its mounted Secret.
func (e *graceEnv) serve() {
	e.t.Helper()
	var secret corev1.Secret
	require.NoError(e.t, e.client.Get(e.t.Context(), client.ObjectKey{Namespace: operatorNamespace, Name: certs.SecretName(graceCollector)}, &secret))
	e.routes.route(graceCollector, e.collector.start(e.t, writeTLSFiles(e.t, &secret)))
}

// events returns the events recorded since the last call.
func (e *graceEnv) events() []string {
	var got []string
	for {
		select {
		case recorded := <-e.recorder.Events:
			// The specs' types declare no table, which the NoSchema event says; these specs count the others.
			if !strings.Contains(recorded, configcontroller.EventReasonNoSchema) {
				got = append(got, recorded)
			}
		default:
			return got
		}
	}
}

// A collector refuses the operator until it has loaded the certificate that the operator's authority issued for it,
// after a start of the operator that made a new authority, which issues every certificate again, or after its own
// certificate was issued again. A health check that fails within 2 minutes of a start or of a new certificate says
// nothing yet: Ready stays Unknown, with NoData, and no event is recorded. Only a check that fails after the grace
// makes it CollectorFailing. A start that loads the authority issues no certificate again.
func TestAFailingHealthCheckWithinTheGraceIsNoDataAndAfterItCollectorFailing(t *testing.T) {
	e := newGraceEnv(t)
	first := e.start()
	start := e.now
	require.Equal(t, configv1alpha1.ReasonProgressing, e.reconcile(first).Reason)
	e.makeAvailable()
	e.serve()
	e.collector.serve(false)

	// The checks fail within the grace after the start.
	e.now = start.Add(configcontroller.HealthGrace - time.Second)
	require.Equal(t, configv1alpha1.ReasonNoData, e.reconcile(first).Reason)
	require.Empty(t, e.events())

	// They fail after the grace.
	e.now = start.Add(configcontroller.HealthGrace)
	ready := e.reconcile(first)
	require.Equal(t, metav1.ConditionFalse, ready.Status)
	require.Equal(t, configv1alpha1.ReasonCollectorFailing, ready.Reason)
	require.Equal(t, []string{"Warning " + unhealthyReason + " " + ready.Message}, e.events())
	require.Equal(t, configv1alpha1.ReasonCollectorFailing, e.reconcile(first).Reason)
	require.Empty(t, e.events(), "the event comes with the change only")

	// The collector's certificate is issued again, which starts a grace of its own.
	require.NoError(t, e.client.Delete(t.Context(), &corev1.Secret{ObjectMeta: metav1.ObjectMeta{
		Namespace: operatorNamespace, Name: certs.SecretName(graceCollector)}}))
	reissued := e.now
	require.Equal(t, configv1alpha1.ReasonNoData, e.reconcile(first).Reason)
	e.now = reissued.Add(configcontroller.HealthGrace - time.Second)
	require.Equal(t, configv1alpha1.ReasonNoData, e.reconcile(first).Reason)
	require.Empty(t, e.events(), "leaving False is no failure")
	e.now = reissued.Add(configcontroller.HealthGrace)
	require.Equal(t, configv1alpha1.ReasonCollectorFailing, e.reconcile(first).Reason)
	require.Len(t, e.events(), 1)

	// The collector serves.
	e.collector.serve(true)
	require.Equal(t, configv1alpha1.ReasonHealthy, e.reconcile(first).Reason)

	// The operator starts again, and loads the authority: the collector's certificate stays, and the collector
	// takes the new process's client at once.
	second := e.start()
	require.Equal(t, configv1alpha1.ReasonHealthy, e.reconcile(second).Reason)
	require.Empty(t, e.events())

	// Without the authority's Secret, the operator that starts makes a new authority, which issues the
	// collector's certificate again, and the collector refuses the new process's client until it has loaded it.
	require.NoError(t, e.client.Delete(t.Context(), &corev1.Secret{ObjectMeta: metav1.ObjectMeta{
		Namespace: operatorNamespace, Name: certs.CASecretName}}))
	third := e.start()
	restarted := e.now
	ready = e.reconcile(third)
	require.Equal(t, configv1alpha1.ReasonNoData, ready.Reason, ready.Message)
	require.Empty(t, e.events())
	e.now = restarted.Add(configcontroller.HealthGrace)
	require.Equal(t, configv1alpha1.ReasonCollectorFailing, e.reconcile(third).Reason)
	require.Len(t, e.events(), 1)

	// The collector loads the certificate that the new authority issued. The pool's connection waits a moment
	// before it connects again, as after any failure.
	e.serve()
	require.Eventually(t, func() bool { return e.reconcile(third).Reason == configv1alpha1.ReasonHealthy }, 20*time.Second,
		100*time.Millisecond)
}

// The finalizer deletes what the collector delivered, and its TLS Secret, whose key nothing else then deletes when the
// Secret never got its owner. It closes the pool's connection to the collector, and lets the Collector go.
func TestADeletedCollectorsSecretGoesAndItsConnectionIsClosed(t *testing.T) {
	e := newGraceEnv(t)
	r := e.start()
	e.healthy(r)
	dialed := e.routes.dials(graceCollector)
	// The Secret lost its owner, as when the write of its owner failed and the Collector was deleted before a retry.
	var secret corev1.Secret
	require.NoError(t, e.client.Get(t.Context(), client.ObjectKey{Namespace: operatorNamespace, Name: certs.SecretName(graceCollector)}, &secret))
	secret.OwnerReferences = nil
	require.NoError(t, e.client.Update(t.Context(), &secret))

	require.NoError(t, e.client.Delete(t.Context(), &configv1alpha1.Collector{ObjectMeta: metav1.ObjectMeta{Name: graceCollector}}))
	result, err := r.Reconcile(t.Context(), e.request)

	require.NoError(t, err)
	require.Zero(t, result.RequeueAfter)
	require.True(t, apierrors.IsNotFound(e.client.Get(t.Context(), e.request.NamespacedName, &configv1alpha1.Collector{})),
		"the finalizer let it go")
	require.True(t, apierrors.IsNotFound(e.client.Get(t.Context(),
		client.ObjectKey{Namespace: operatorNamespace, Name: certs.SecretName(graceCollector)}, &corev1.Secret{})),
		"the finalizer deleted the TLS Secret")
	require.NoError(t, r.Pool.Health(t.Context(), graceCollector))
	require.Equal(t, dialed+1, e.routes.dials(graceCollector), "a later call dials again: the connection was closed")
}

// A collector whose Deployment has rolled out, and whose pod is no longer available, as when it crash-loops or is
// killed for its memory, can't be reached: the grace, then CollectorFailing and the event. So is one whose rollout has
// exceeded its progress deadline.
func TestACollectorWhoseDeploymentIsNoLongerAvailableIsFailingAfterTheGrace(t *testing.T) {
	for name, status := range map[string]func(*appsv1.Deployment) appsv1.DeploymentStatus{
		"no replica available after the rollout completed": func(d *appsv1.Deployment) appsv1.DeploymentStatus {
			return appsv1.DeploymentStatus{ObservedGeneration: d.Generation, Replicas: 1, UpdatedReplicas: 1, Conditions: rolledOut}
		},
		"a progress deadline exceeded": func(d *appsv1.Deployment) appsv1.DeploymentStatus {
			return appsv1.DeploymentStatus{ObservedGeneration: d.Generation, Replicas: 2, UpdatedReplicas: 1, AvailableReplicas: 1,
				Conditions: []appsv1.DeploymentCondition{{Type: appsv1.DeploymentProgressing, Status: corev1.ConditionFalse,
					Reason: "ProgressDeadlineExceeded", Message: `ReplicaSet "vexplain-collector-hello-5d8f9" has timed out progressing.`}}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newGraceEnv(t)
			r := e.start()
			start := e.now
			e.healthy(r)

			e.setDeploymentStatus(status)
			ready := e.reconcile(r)
			require.Equal(t, configv1alpha1.ReasonNoData, ready.Reason, "within the grace")
			require.Contains(t, ready.Message, configcontroller.HealthGrace.String(), "the message gives the grace")
			require.Contains(t, ready.Message, "Deployment", "and what the check found")
			require.NotContains(t, ready.Message, "may not have loaded", "a Deployment's failure is none of the certificate's")
			require.Empty(t, e.events())
			e.now = start.Add(configcontroller.HealthGrace)
			ready = e.reconcile(r)

			require.Equal(t, metav1.ConditionFalse, ready.Status)
			require.Equal(t, configv1alpha1.ReasonCollectorFailing, ready.Reason, ready.Message)
			require.Contains(t, ready.Message, "Deployment")
			require.Equal(t, []string{"Warning " + unhealthyReason + " " + ready.Message}, e.events())
		})
	}
}

// A pod that is still starting is no failure, as kubectl's rollout status waits for it, however long it takes past
// the grace: a start that never finishes shows as the rollout's progress deadline, which is one.
func TestAPodThatIsStillStartingIsProgressingPastTheGrace(t *testing.T) {
	e := newGraceEnv(t)
	r := e.start()
	start := e.now
	require.Equal(t, configv1alpha1.ReasonProgressing, e.reconcile(r).Reason)
	e.setDeploymentStatus(func(d *appsv1.Deployment) appsv1.DeploymentStatus {
		return appsv1.DeploymentStatus{ObservedGeneration: d.Generation, Replicas: 1, UpdatedReplicas: 1,
			Conditions: []appsv1.DeploymentCondition{{Type: appsv1.DeploymentProgressing, Status: corev1.ConditionTrue, Reason: "ReplicaSetUpdated"}}}
	})

	e.now = start.Add(configcontroller.HealthGrace + time.Minute)
	ready := e.reconcile(r)

	require.Equal(t, metav1.ConditionUnknown, ready.Status)
	require.Equal(t, configv1alpha1.ReasonProgressing, ready.Reason)
	require.Empty(t, e.events())
}

// An error that may pass when the deployer tries again leaves Ready as it was, but not for ever: once such errors have
// gone on for longer than the grace, as from a webhook that can't be called, the deployer can't say that the
// collector works, and it is failing. A reconcile that succeeds ends the run of errors.
func TestATransientErrorThatLastsPastTheGraceIsAFailure(t *testing.T) {
	e := newGraceEnv(t)
	r := e.start()
	e.healthy(r)
	e.now = e.now.Add(configcontroller.HealthGrace)
	unavailable := apierrors.NewInternalError(errors.New(`failed calling webhook "policy.example": context deadline exceeded`))
	refuseUpdates := func(verb string, obj client.Object) error {
		if _, ok := obj.(*appsv1.Deployment); ok && verb == verbUpdate {
			return unavailable
		}
		return nil
	}
	e.changePackage("artifacts.example/vexplain/hello:0.2.0")
	e.refuse = refuseUpdates
	failingSince := e.now

	ready, err := e.reconcileFailing(r)
	require.True(t, apierrors.IsInternalError(err), err)
	require.Equal(t, configv1alpha1.ReasonHealthy, ready.Reason, "an error that may pass leaves Ready as it was")
	e.now = failingSince.Add(configcontroller.HealthGrace - time.Second)
	ready, _ = e.reconcileFailing(r)
	require.Equal(t, configv1alpha1.ReasonHealthy, ready.Reason, "within the grace")
	require.Empty(t, e.events())

	e.now = failingSince.Add(configcontroller.HealthGrace)
	ready, err = e.reconcileFailing(r)
	require.True(t, apierrors.IsInternalError(err), "the error is still returned, for the retry")
	require.Equal(t, metav1.ConditionFalse, ready.Status)
	require.Equal(t, configv1alpha1.ReasonCollectorFailing, ready.Reason)
	require.Contains(t, ready.Message, "failed calling webhook")
	require.Len(t, e.events(), 1)
	e.now = e.now.Add(time.Minute)
	ready, _ = e.reconcileFailing(r)
	require.Equal(t, configv1alpha1.ReasonCollectorFailing, ready.Reason)
	require.Empty(t, e.events(), "the event comes with the change only")

	// The webhook answers again: the reconcile succeeds, and a later run of errors starts a grace of its own.
	e.refuse = nil
	e.reconcile(r)
	e.setDeploymentStatus(func(d *appsv1.Deployment) appsv1.DeploymentStatus {
		return appsv1.DeploymentStatus{ObservedGeneration: d.Generation, Replicas: 1, UpdatedReplicas: 1, AvailableReplicas: 1,
			Conditions: rolledOut}
	})
	require.Equal(t, configv1alpha1.ReasonHealthy, e.reconcile(r).Reason)
	e.changePackage("artifacts.example/vexplain/hello:0.3.0")
	e.refuse = refuseUpdates
	ready, _ = e.reconcileFailing(r)
	require.Equal(t, configv1alpha1.ReasonHealthy, ready.Reason)
}

// A write of what the runtime config shapes that the API server refuses, as invalid, as a bad request, or as
// forbidden by admission or a quota, is RuntimeConfigInvalid with the API server's message: no retry changes it.
func TestAWriteThatTheAPIServerRefusesIsRuntimeConfigInvalid(t *testing.T) {
	deployments := appsv1.SchemeGroupVersion.WithResource("deployments").GroupResource()
	for name, refusal := range map[string]error{
		"forbidden by a quota": apierrors.NewForbidden(deployments, "vexplain-collector-hello",
			errors.New("exceeded quota: collectors, requested: count/deployments.apps=1, used: count/deployments.apps=1, limited: count/deployments.apps=1")),
		"refused by an admission webhook": apierrors.NewBadRequest(
			`admission webhook "policy.example" denied the request: images must come from artifacts.example`),
	} {
		t.Run(name, func(t *testing.T) {
			e := newGraceEnv(t)
			r := e.start()
			e.healthy(r)
			e.changePackage("artifacts.example/vexplain/hello:0.2.0")
			e.refuse = func(verb string, obj client.Object) error {
				if _, ok := obj.(*appsv1.Deployment); ok && verb == verbUpdate {
					return refusal
				}
				return nil
			}

			ready := e.reconcile(r)

			require.Equal(t, metav1.ConditionFalse, ready.Status)
			require.Equal(t, configv1alpha1.ReasonRuntimeConfigInvalid, ready.Reason)
			require.Contains(t, ready.Message, refusal.Error())
			require.Len(t, e.events(), 1)
		})
	}
}

// An error that keeps the deployer from checking the collector, and that trying again won't fix, leaves Ready no
// longer True: the deployer can't say that the collector works. One that trying again may fix, such as a conflict with
// another write, leaves Ready as it was.
func TestAnErrorBeforeTheChecksLeavesReadyNotTrueUnlessItMayPass(t *testing.T) {
	configs := configv1alpha1.GroupVersion.WithResource("collectorruntimeconfigs").GroupResource()
	e := newGraceEnv(t)
	r := e.start()
	e.healthy(r)
	e.now = e.now.Add(configcontroller.HealthGrace)

	e.changePackage("artifacts.example/vexplain/hello:0.2.0")
	e.refuse = func(verb string, obj client.Object) error {
		if _, ok := obj.(*appsv1.Deployment); ok && verb == verbUpdate {
			return apierrors.NewConflict(appsv1.SchemeGroupVersion.WithResource("deployments").GroupResource(),
				"vexplain-collector-hello", errors.New("the object has been modified"))
		}
		return nil
	}
	ready, err := e.reconcileFailing(r)
	require.True(t, apierrors.IsConflict(err), err)
	require.Equal(t, configv1alpha1.ReasonHealthy, ready.Reason, "a conflict may pass when the deployer tries again")
	require.Empty(t, e.events())

	e.refuse = func(verb string, obj client.Object) error {
		if _, ok := obj.(*configv1alpha1.CollectorRuntimeConfig); ok && verb == verbGetObject {
			return apierrors.NewForbidden(configs, "default", errors.New(`User "system:serviceaccount:vexplain-system:controller-manager" cannot get resource "collectorruntimeconfigs"`))
		}
		return nil
	}
	ready, err = e.reconcileFailing(r)
	require.True(t, apierrors.IsForbidden(err), err)
	require.NotEqual(t, metav1.ConditionTrue, ready.Status, "the deployer can't say that the collector works")
	require.Equal(t, configv1alpha1.ReasonCollectorFailing, ready.Reason)
	require.Len(t, e.events(), 1)
}

// The status of a healthy collector isn't written at every resync: its last success time is written when it turns
// healthy, and when the time that the status holds is more than 5 minutes old.
func TestTheLastSuccessTimeIsWrittenOnAChangeAndWhenItIsFiveMinutesOld(t *testing.T) {
	e := newGraceEnv(t)
	r := e.start()
	healthyAt := e.now
	e.healthy(r)
	lastSuccess := func() time.Time {
		t.Helper()
		obj := e.collectorObject()
		require.NotNil(t, obj.Status.LastSuccessTime)
		return obj.Status.LastSuccessTime.Time
	}
	require.True(t, lastSuccess().Equal(healthyAt))
	written := e.collectorObject().ResourceVersion

	e.now = healthyAt.Add(time.Minute)
	e.reconcile(r)
	require.Equal(t, written, e.collectorObject().ResourceVersion, "nothing changed but the time of the success")
	require.True(t, lastSuccess().Equal(healthyAt))

	e.now = healthyAt.Add(5*time.Minute + time.Second)
	e.reconcile(r)
	require.True(t, lastSuccess().Equal(e.now), "the time is more than 5 minutes old")

	// After a failure, the next success is written at once.
	refreshed := e.now
	e.now = refreshed.Add(configcontroller.HealthGrace)
	e.collector.serve(false)
	require.Equal(t, configv1alpha1.ReasonCollectorFailing, e.reconcile(r).Reason)
	e.now = e.now.Add(10 * time.Second)
	e.collector.serve(true)
	require.Equal(t, configv1alpha1.ReasonHealthy, e.reconcile(r).Reason)
	require.True(t, lastSuccess().Equal(e.now))
}

// The deployer reads the TLS Secret for its labels and owner until it has them, and not at every resync after.
func TestTheTLSSecretIsReadForItsOwnerOnlyUntilItHasIt(t *testing.T) {
	e := newGraceEnv(t)
	r := e.start()
	e.healthy(r)
	e.secretReads = 0

	for range 3 {
		e.reconcile(r)
	}

	require.Equal(t, 3, e.secretReads, "the authority reads it at each check, and nothing else does")
}

// A bare image ID is the digest of the image's configuration, which no registry serves, and not the package's
// digest, so the status records none.
func TestAPodThatReportsABareImageIDGivesNoPackageDigest(t *testing.T) {
	e := newGraceEnv(t)
	r := e.start()
	e.reconcile(r)
	e.makeAvailableReporting(runningDigest)
	e.serve()

	require.Equal(t, configv1alpha1.ReasonHealthy, e.reconcile(r).Reason)
	require.Nil(t, e.collectorObject().Status.PackageDigest)
}

// How far the rollout of a collector's Deployment has got: still in progress, failed, or done. A rollout that is still
// in progress says nothing about the collector, and a failed one is a collector that can't be reached.
func TestTheRolloutOfADeployment(t *testing.T) {
	deployment := func(status appsv1.DeploymentStatus) *appsv1.Deployment {
		return &appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{Generation: 2},
			Spec:       appsv1.DeploymentSpec{Replicas: ptr.To[int32](1)},
			Status:     status,
		}
	}
	deadline := []appsv1.DeploymentCondition{{
		Type: appsv1.DeploymentProgressing, Status: corev1.ConditionFalse, Reason: "ProgressDeadlineExceeded",
		Message: `ReplicaSet "vexplain-collector-hello-5d8f9" has timed out progressing.`,
	}}
	starting := []appsv1.DeploymentCondition{{Type: appsv1.DeploymentProgressing, Status: corev1.ConditionTrue, Reason: "ReplicaSetUpdated"}}
	for name, tc := range map[string]struct {
		status     appsv1.DeploymentStatus
		inProgress bool
		failure    string
	}{
		"available": {status: appsv1.DeploymentStatus{ObservedGeneration: 2, Replicas: 1, UpdatedReplicas: 1, AvailableReplicas: 1}},
		"a spec that the Deployment controller hasn't seen": {inProgress: true,
			status: appsv1.DeploymentStatus{ObservedGeneration: 1, Replicas: 1, UpdatedReplicas: 1, AvailableReplicas: 1, Conditions: deadline}},
		"no updated replica yet": {inProgress: true, status: appsv1.DeploymentStatus{ObservedGeneration: 2, Replicas: 1, AvailableReplicas: 1}},
		"an older replica left": {inProgress: true,
			status: appsv1.DeploymentStatus{ObservedGeneration: 2, Replicas: 2, UpdatedReplicas: 1, AvailableReplicas: 1}},
		"the progress deadline exceeded": {failure: "timed out progressing",
			status: appsv1.DeploymentStatus{ObservedGeneration: 2, Replicas: 2, UpdatedReplicas: 1, AvailableReplicas: 1, Conditions: deadline}},
		"no replica available after the rollout completed": {failure: "0 of 1",
			status: appsv1.DeploymentStatus{ObservedGeneration: 2, Replicas: 1, UpdatedReplicas: 1, Conditions: rolledOut}},
		"a replica that is still starting": {inProgress: true,
			status: appsv1.DeploymentStatus{ObservedGeneration: 2, Replicas: 1, UpdatedReplicas: 1, Conditions: starting}},
		"a replica that is still starting, and no Progressing condition": {inProgress: true,
			status: appsv1.DeploymentStatus{ObservedGeneration: 2, Replicas: 1, UpdatedReplicas: 1}},
	} {
		t.Run(name, func(t *testing.T) {
			inProgress, failure := configcontroller.RolloutOf(deployment(tc.status))

			require.Equal(t, tc.inProgress, inProgress)
			if tc.failure == "" {
				require.NoError(t, failure)
			} else {
				require.ErrorContains(t, failure, tc.failure)
			}
		})
	}
}

// A Collector whose package doesn't declare the role that spec.role names is WrongRole, and so isn't used.
func TestACollectorWhosePackageLacksItsRoleIsWrongRole(t *testing.T) {
	e := newGraceEnv(t)
	e.setRole(configv1alpha1.CollectorRoleHub)
	r := e.start()
	r.Role = configv1alpha1.CollectorRoleHub
	e.collector.answer(func(_ *collectorv1alpha2.GetInfoResponse, caps *collectorv1alpha2.GetCapabilitiesResponse) {
		caps.Roles, caps.Operations = []collectorv1alpha2.Role{collectorv1alpha2.Role_ROLE_SPOKE}, nil
	})

	e.reconcile(r)
	e.makeAvailable()
	e.serve()
	ready := e.reconcile(r)

	require.Equal(t, metav1.ConditionFalse, ready.Status)
	require.Equal(t, configv1alpha1.ReasonWrongRole, ready.Reason, ready.Message)
	require.Equal(t, "The collector's package doesn't declare the role Hub that the Collector names; it declares [Spoke].",
		ready.Message)

	// A collector that is never used records no success, and its status isn't written at each resync.
	written := e.collectorObject().ResourceVersion
	e.now = e.now.Add(30 * time.Second)
	require.Equal(t, configv1alpha1.ReasonWrongRole, e.reconcile(r).Reason)
	require.Equal(t, written, e.collectorObject().ResourceVersion)
	require.Nil(t, e.collectorObject().Status.LastSuccessTime)
}

// --- the runtimes, the refusals and the conflicts ---

// recordingRuntime is a CollectorRuntime of the tests: it notes what the deployer tells it, and answers Refused,
// Streams and Forget as a test says.
type recordingRuntime struct {
	mu        sync.Mutex
	synced    []*records.Declared
	synces    int
	refused   []configv1alpha1.RefusedType
	streams   []configv1alpha1.CollectorStream
	forgetErr error
	forgot    []string
}

func (r *recordingRuntime) Events() <-chan event.GenericEvent { return nil }

func (r *recordingRuntime) Streams(string) []configv1alpha1.CollectorStream {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.streams)
}

// report sets the streams that the runtime reports.
func (r *recordingRuntime) report(reported ...configv1alpha1.CollectorStream) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.streams = reported
}

func (r *recordingRuntime) Sync(_ *configv1alpha1.Collector, d *records.Declared) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.synced, r.synces = append(r.synced, d), r.synces+1
}

func (r *recordingRuntime) Forget(_ context.Context, name string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.forgetErr != nil {
		return r.forgetErr
	}
	r.forgot = append(r.forgot, name)
	return nil
}

func (r *recordingRuntime) Refused(string) []configv1alpha1.RefusedType {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.refused)
}

// last returns what the last Sync got: nothing for a collector that isn't Ready.
func (r *recordingRuntime) last() *records.Declared {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.synced[len(r.synced)-1]
}

func TestACollectorOfV1alpha1IsUnsupportedAPIVersion(t *testing.T) {
	e := newGraceEnv(t)
	e.collector.answer(func(info *collectorv1alpha2.GetInfoResponse, _ *collectorv1alpha2.GetCapabilitiesResponse) {
		info.ApiVersions = []string{oldAPIVersion}
	})
	r := e.start()
	e.reconcile(r)
	e.makeAvailable()
	e.serve()

	ready := e.reconcile(r)

	require.Equal(t, metav1.ConditionFalse, ready.Status)
	require.Equal(t, configv1alpha1.ReasonUnsupportedAPIVersion, ready.Reason)
	require.Contains(t, ready.Message, "v1alpha1")
	require.Contains(t, ready.Message, "v1alpha2")
	require.True(t, meta.IsStatusConditionTrue(e.collectorObject().Status.Conditions, configv1alpha1.ConditionStalled))
}

func TestRuntimesGetTheDeclarationOfAReadyCollector(t *testing.T) {
	e := newGraceEnv(t)
	first, second := &recordingRuntime{}, &recordingRuntime{}
	r := e.start()
	r.Runtimes = []configcontroller.CollectorRuntime{first, second}
	e.reconcile(r)
	require.Nil(t, first.last(), "the collector isn't Ready while its Deployment rolls out")
	e.makeAvailable()
	e.serve()

	require.Equal(t, configv1alpha1.ReasonHealthy, e.reconcile(r).Reason)

	for _, recorded := range []*recordingRuntime{first, second} {
		d := recorded.last()
		require.NotNil(t, d)
		require.Equal(t, "0.1.0", d.Version)
		require.Len(t, d.Capabilities.Produces, 1)
		require.Equal(t, helloType, d.Capabilities.Produces[0].Type)
		require.JSONEq(t, `{"type": "object"}`, string(d.Capabilities.Produces[0].Schema), "each type's schema")
		require.Equal(t, greet, d.Capabilities.Operations[0].Name)
	}

	// Settings that fail make the collector not Ready, and the runtimes get nothing.
	e.collector.refuseSettings("the greeting must be in English")
	require.Equal(t, configv1alpha1.ReasonSettingsInvalid, e.reconcile(r).Reason)
	require.Nil(t, first.last())
	require.Nil(t, second.last())
}

func TestADeletedCollectorWaitsForItsRuntimes(t *testing.T) {
	e := newGraceEnv(t)
	forgetting := &recordingRuntime{forgetErr: errors.New("the copies can't be deleted")}
	r := e.start()
	r.Runtimes = []configcontroller.CollectorRuntime{forgetting}
	e.healthy(r)
	require.NoError(t, e.client.Delete(t.Context(), &configv1alpha1.Collector{ObjectMeta: metav1.ObjectMeta{Name: graceCollector}}))

	_, err := r.Reconcile(t.Context(), e.request)

	require.ErrorContains(t, err, "the copies can't be deleted")
	require.Contains(t, e.collectorObject().Finalizers, evidenceFinalizer, "the Collector stays until its runtimes forgot it")

	forgetting.mu.Lock()
	forgetting.forgetErr = nil
	forgetting.mu.Unlock()
	_, err = r.Reconcile(t.Context(), e.request)

	require.NoError(t, err)
	require.True(t, apierrors.IsNotFound(e.client.Get(t.Context(), e.request.NamespacedName, &configv1alpha1.Collector{})))
	require.Equal(t, []string{graceCollector}, forgetting.forgot)
}

func TestRefusalsShowInTheStatus(t *testing.T) {
	e := newGraceEnv(t)
	earlier := time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC)
	later := earlier.Add(time.Hour).Add(500 * time.Millisecond)
	first := &recordingRuntime{refused: []configv1alpha1.RefusedType{
		{Type: greetingType, Count: 2, LastReason: "SchemaViolation", LastMessage: "the data breaks the schema", LastTime: metav1.NewTime(later)},
		{Type: helloType, Count: 1, LastReason: "Malformed", LastMessage: "no subject", LastTime: metav1.NewTime(earlier)},
	}}
	second := &recordingRuntime{refused: []configv1alpha1.RefusedType{
		{Type: greetingType, Count: 3, LastReason: "TooLarge", LastMessage: "the record is too large", LastTime: metav1.NewTime(earlier)},
	}}
	r := e.start()
	r.Runtimes = []configcontroller.CollectorRuntime{first, second}
	e.healthy(r)

	got := e.collectorObject().Status.Refusals
	require.Len(t, got, 2, "sorted by type")
	require.Equal(t, greetingType, got[0].Type)
	require.Equal(t, int64(5), got[0].Count, "the counts add up")
	require.Equal(t, "SchemaViolation", got[0].LastReason, "the latest reason stands")
	require.Equal(t, "the data breaks the schema", got[0].LastMessage)
	require.True(t, got[0].LastTime.Equal(&metav1.Time{Time: later.Truncate(time.Second)}), "the latest time, in whole seconds")
	require.Equal(t, helloType, got[1].Type)
	require.Equal(t, int64(1), got[1].Count)

	written := e.collectorObject().ResourceVersion
	e.reconcile(r)
	require.Equal(t, written, e.collectorObject().ResourceVersion, "an unchanged tally writes nothing")

	second.mu.Lock()
	second.refused[0].Count = 4
	second.mu.Unlock()
	e.reconcile(r)
	require.Equal(t, int64(6), e.collectorObject().Status.Refusals[0].Count)
}

func TestAConflictShowsAsConflicted(t *testing.T) {
	e := newGraceEnv(t)
	conflict := "The type com.example.hello.v1alpha1 is also declared by the Collector other."
	r := e.start()
	r.Conflicts = func(string) string { return conflict }
	e.healthy(r)

	conflicted := meta.FindStatusCondition(e.collectorObject().Status.Conditions, configv1alpha1.ConditionConflicted)
	require.NotNil(t, conflicted)
	require.Equal(t, metav1.ConditionTrue, conflicted.Status)
	require.Equal(t, configv1alpha1.ReasonTypeConflict, conflicted.Reason)
	require.Equal(t, conflict, conflicted.Message)
	require.Equal(t, configv1alpha1.ReasonHealthy, e.collectorReady().Reason, "a conflicting Collector is still Ready")

	conflict = ""
	e.reconcile(r)
	conflicted = meta.FindStatusCondition(e.collectorObject().Status.Conditions, configv1alpha1.ConditionConflicted)
	require.NotNil(t, conflicted)
	require.Equal(t, metav1.ConditionFalse, conflicted.Status)
	require.Equal(t, configv1alpha1.ReasonNoConflict, conflicted.Reason)

	// Without a check there is no condition: a deployer that doesn't know the catalog says nothing of it.
	unchecked := e.start()
	e.reconcile(unchecked)
	require.Nil(t, meta.FindStatusCondition(e.collectorObject().Status.Conditions, configv1alpha1.ConditionConflicted))
}

// A transient error within the grace records nothing, and the stored status still reads Ready: the runtimes keep their
// view of the collector, and are told nothing, until a reconcile says more or the errors outlast the grace.
func TestARuntimeKeepsItsViewThroughATransientError(t *testing.T) {
	e := newGraceEnv(t)
	kept := &recordingRuntime{}
	r := e.start()
	r.Runtimes = []configcontroller.CollectorRuntime{kept}
	e.healthy(r)
	declared, synces := kept.last(), kept.synces
	require.NotNil(t, declared)
	e.changePackage("artifacts.example/vexplain/hello:0.2.0")
	e.refuse = func(verb string, obj client.Object) error {
		if _, ok := obj.(*appsv1.Deployment); ok && verb == verbUpdate {
			return apierrors.NewInternalError(errors.New("the API server is busy"))
		}
		return nil
	}

	_, err := e.reconcileFailing(r)

	require.True(t, apierrors.IsInternalError(err), err)
	require.Equal(t, synces, kept.synces, "the runtime isn't told of a reconcile that found nothing")
	require.Same(t, declared, kept.last(), "its last declaration stands")
}

// liveSpoke returns the entry of a stream of the spoke role that is Live since an hour before renewed, its last
// renewal.
func liveSpoke(renewed time.Time) configv1alpha1.CollectorStream {
	return configv1alpha1.CollectorStream{Role: configv1alpha1.CollectorRoleSpoke,
		State: configv1alpha1.CollectorStreamLive, Since: metav1.NewTime(renewed.Add(-time.Hour)),
		RenewTime: metav1.NewTime(renewed)}
}

// requireStreams requires the streams that a status holds to be want, with its times in whole seconds, as the API keeps
// them.
func requireStreams(t *testing.T, want, got []configv1alpha1.CollectorStream) {
	t.Helper()
	require.True(t, equality.Semantic.DeepEqual(want, got), "the streams %+v, not %+v", got, want)
}

// A manager that restarts has workers that haven't renewed yet, whose runtime reports nothing of the collector: its
// status keeps the last entry of each role that the collector's capabilities list, until a worker renews it, so that
// the stream doesn't turn unavailable at each restart. An entry of a role that the capabilities no longer list goes.
func TestDeployerKeepsAnUnreportedRolesEntry(t *testing.T) {
	e := newGraceEnv(t)
	renewed := e.now.Add(-10 * time.Second)
	reporting := &recordingRuntime{}
	reporting.report(liveSpoke(renewed.Add(500 * time.Millisecond)))
	first := e.start()
	first.Runtimes = []configcontroller.CollectorRuntime{reporting}
	e.healthy(first)
	requireStreams(t, []configv1alpha1.CollectorStream{liveSpoke(renewed)},
		e.collectorObject().Status.Streams)
	written := e.collectorObject().ResourceVersion
	e.reconcile(first)
	require.Equal(t, written, e.collectorObject().ResourceVersion, "a report that doesn't change writes nothing")

	restarted := e.start()
	restarted.Runtimes = []configcontroller.CollectorRuntime{&recordingRuntime{}}
	e.now = e.now.Add(time.Minute)
	e.reconcile(restarted)
	require.Equal(t, written, e.collectorObject().ResourceVersion, "the entry stays as it was")

	e.collector.answer(func(_ *collectorv1alpha2.GetInfoResponse, caps *collectorv1alpha2.GetCapabilitiesResponse) {
		caps.Roles = []collectorv1alpha2.Role{collectorv1alpha2.Role_ROLE_HUB}
	})
	e.reconcile(restarted)
	require.Empty(t, e.collectorObject().Status.Streams, "the collector no longer takes the Spoke role")
}

// A transient error within the grace records nothing of the check, but the streams that the runtimes report are written
// all the same, and nothing else of the status moves: a blip of the API server doesn't stop the renewals, which would
// turn a live collector unavailable.
func TestTransientErrorStillWritesStreams(t *testing.T) {
	e := newGraceEnv(t)
	reporting := &recordingRuntime{}
	reporting.report(liveSpoke(e.now))
	r := e.start()
	r.Runtimes = []configcontroller.CollectorRuntime{reporting}
	e.healthy(r)
	before := e.collectorObject().Status
	e.changePackage("artifacts.example/vexplain/hello:0.2.0")
	e.refuse = func(verb string, obj client.Object) error {
		if _, ok := obj.(*appsv1.Deployment); ok && verb == verbUpdate {
			return apierrors.NewInternalError(errors.New("the API server is busy"))
		}
		return nil
	}
	e.now = e.now.Add(time.Minute)
	renewed := liveSpoke(e.now)
	reporting.report(renewed)

	_, err := e.reconcileFailing(r)

	require.True(t, apierrors.IsInternalError(err), err)
	after := e.collectorObject().Status
	requireStreams(t, []configv1alpha1.CollectorStream{renewed}, after.Streams)
	after.Streams = before.Streams
	require.Equal(t, before, after, "nothing else of the status moves")
}

// A check that changes what the operator grants the collector records nothing of what it found, but the streams that the
// runtimes report are written all the same, and nothing else of the status moves.
func TestAGrantLeftToReviewStillWritesStreams(t *testing.T) {
	e := newGraceEnv(t)
	declareUnderACeiling(e)
	reporting := &recordingRuntime{}
	reporting.report(liveSpoke(e.now))
	r := e.start()
	r.Runtimes = []configcontroller.CollectorRuntime{reporting}
	e.reconcile(r)
	e.makeAvailable()
	e.serve()
	grantAndReview(e, r)
	before := e.collectorObject().Status
	e.collector.answer(func(_ *collectorv1alpha2.GetInfoResponse, caps *collectorv1alpha2.GetCapabilitiesResponse) {
		caps.Permissions = []*collectorv1alpha2.PolicyRule{{
			ApiGroups: []string{groupApps}, Resources: []string{resourceDeployments}, Verbs: []string{verbGet},
		}}
	})
	e.now = e.now.Add(time.Minute)
	renewed := liveSpoke(e.now)
	reporting.report(renewed)

	result, err := r.Reconcile(t.Context(), e.request)

	require.NoError(t, err)
	require.Equal(t, configcontroller.GrantReview, result.RequeueAfter, "the grant changed")
	after := e.collectorObject().Status
	requireStreams(t, []configv1alpha1.CollectorStream{renewed}, after.Streams)
	after.Streams = before.Streams
	require.Equal(t, before, after, "nothing else of the status moves")
}

// Each renewal asks the deployer to reconcile the Collector, which writes it into the status at once, without waiting
// for the resync: a renewal that waited for it would leave a collector's grace little headroom. The test reconciles
// only when the stream runtime asks, as the deployer's watch of its requests does.
func TestARenewalReachesTheStatusWithoutWaitingForTheResync(t *testing.T) {
	e := newGraceEnv(t)
	e.collector.answer(func(_ *collectorv1alpha2.GetInfoResponse, caps *collectorv1alpha2.GetCapabilitiesResponse) {
		caps.Watches = false
	})
	streamClock := clocktesting.NewFakeClock(e.now)
	// The runtime runs the spoke role alone, the one role that it has a store for.
	rt := streams.New(streams.Options{
		Stores: map[configv1alpha1.CollectorRole]streams.Store{
			configv1alpha1.CollectorRoleSpoke: streams.SpokeStore(e.client, e.client),
		},
		Clock: streamClock,
	})
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan error, 1)
	go func() { stopped <- rt.Start(ctx) }()
	t.Cleanup(func() {
		cancel()
		require.NoError(t, <-stopped)
	})
	r := e.start()
	r.Runtimes = []configcontroller.CollectorRuntime{rt}
	e.healthy(r)
	renewal := func(at time.Time) []configv1alpha1.CollectorStream {
		return []configv1alpha1.CollectorStream{{Role: configv1alpha1.CollectorRoleSpoke,
			State: configv1alpha1.CollectorStreamNone, Since: metav1.NewTime(e.now), RenewTime: metav1.NewTime(at)}}
	}

	for minute := range 3 {
		if minute > 0 {
			streamClock.Step(time.Minute)
		}
		select {
		case asked := <-rt.Events():
			require.Equal(t, graceCollector, asked.Object.GetName())
		case <-time.After(time.Minute):
			t.Fatal("the renewal asks for no reconcile")
		}
		e.reconcile(r)
		requireStreams(t, renewal(e.now.Add(time.Duration(minute)*time.Minute)), e.collectorObject().Status.Streams)
	}
}

// A Collector lists the stream of the role that spec.role names alone, though its package declares more and a runtime
// reports more: an entry of another role isn't renewed by this manager and would age into an unavailable stream.
func TestDeployerListsOnlyTheStreamOfTheCollectorsRole(t *testing.T) {
	e := newGraceEnv(t)
	e.setRole(configv1alpha1.CollectorRoleHub)
	spoke := liveSpoke(e.now)
	hub := liveSpoke(e.now)
	hub.Role = configv1alpha1.CollectorRoleHub
	reporting := &recordingRuntime{}
	reporting.report(hub, spoke)
	both := e.start()
	both.Runtimes = []configcontroller.CollectorRuntime{reporting}
	e.collector.answer(func(_ *collectorv1alpha2.GetInfoResponse, caps *collectorv1alpha2.GetCapabilitiesResponse) {
		caps.Roles = []collectorv1alpha2.Role{collectorv1alpha2.Role_ROLE_SPOKE, collectorv1alpha2.Role_ROLE_HUB}
	})

	e.healthy(both)

	requireStreams(t, []configv1alpha1.CollectorStream{hub}, e.collectorObject().Status.Streams)
}

// A manager that doesn't run the role of a Collector touches nothing of it: no finalizer, no status, no Deployment.
func TestTheDeployerLeavesACollectorOfAnotherRoleAlone(t *testing.T) {
	e := newGraceEnv(t)
	r := e.start()
	r.Role = configv1alpha1.CollectorRoleHub
	rt := &recordingRuntime{}
	r.Runtimes = []configcontroller.CollectorRuntime{rt}

	result, err := r.Reconcile(t.Context(), e.request)

	require.NoError(t, err)
	require.Zero(t, result)
	obj := e.collectorObject()
	require.Empty(t, obj.Finalizers)
	require.Empty(t, obj.Status.Conditions)
	var deployments appsv1.DeploymentList
	require.NoError(t, e.client.List(t.Context(), &deployments))
	require.Empty(t, deployments.Items)
	require.Zero(t, rt.synces)
}

// The finalizer is the manager of the Collector's role to remove: another manager finalizing it would forget the
// Collector in the wrong process and let it go before the right one's runtimes did.
func TestTheDeployerDoesNotFinalizeACollectorOfAnotherRole(t *testing.T) {
	e := newGraceEnv(t)
	obj := e.collectorObject()
	obj.Finalizers = []string{evidenceFinalizer}
	require.NoError(t, e.client.Update(t.Context(), obj))
	require.NoError(t, e.client.Delete(t.Context(), obj))
	r := e.start()
	r.Role = configv1alpha1.CollectorRoleHub
	rt := &recordingRuntime{}
	r.Runtimes = []configcontroller.CollectorRuntime{rt}
	before := e.collectorObject()
	require.False(t, before.DeletionTimestamp.IsZero())

	result, err := r.Reconcile(t.Context(), e.request)

	require.NoError(t, err)
	require.Zero(t, result)
	require.Equal(t, before, e.collectorObject(), "no write, the finalizer stays")
	require.Empty(t, rt.forgot)
}

func TestTheDeployerTakesOnlyTheCollectorsOfTheRolesItRuns(t *testing.T) {
	hubOnly := &configcontroller.CollectorReconciler{
		Role: configv1alpha1.CollectorRoleHub}
	of := func(role configv1alpha1.CollectorRole) *configv1alpha1.Collector {
		return &configv1alpha1.Collector{Spec: configv1alpha1.CollectorSpec{Role: role}}
	}
	taken := configcontroller.OfRoleRun(hubOnly)

	require.True(t, taken.Create(event.CreateEvent{Object: of(configv1alpha1.CollectorRoleHub)}))
	require.False(t, taken.Create(event.CreateEvent{Object: of(configv1alpha1.CollectorRoleSpoke)}))
	require.False(t, taken.Create(event.CreateEvent{Object: of("")}), "no role is the spoke role")
	require.False(t, taken.Update(event.UpdateEvent{ObjectOld: of(""), ObjectNew: of(configv1alpha1.CollectorRoleSpoke)}))
}

func TestTheNoSchemaNoteNamesWhyAndStaysWithinWhatKubernetesTakes(t *testing.T) {
	const tableSchema = `{"type": "object", "properties": {"text": {"type": "string"}}}`
	produced := func(typ string, schema *string) configv1alpha1.ProducedType {
		return configv1alpha1.ProducedType{Type: typ, Schema: schema}
	}
	require.Equal(t, "The hub can't show the data of these types as tables. com.example.backups.v1alpha1: it declares no "+
		"schema. com.example.tapes.v1alpha1: its schema isn't valid JSON.", configcontroller.NoTableNote(&configv1alpha1.CollectorCapabilities{
		Produces: []configv1alpha1.ProducedType{
			produced("com.example.backups.v1alpha1", nil), produced("com.example.tapes.v1alpha1", ptr.To("{")),
			produced(helloType, ptr.To(tableSchema)),
		}}))
	require.Empty(t, configcontroller.NoTableNote(&configv1alpha1.CollectorCapabilities{
		Produces: []configv1alpha1.ProducedType{produced(helloType, ptr.To(tableSchema))}}))

	many := make([]configv1alpha1.ProducedType, 0, 20)
	for i := range 20 {
		many = append(many, produced(fmt.Sprintf("com.example.%s%02d.v1alpha1", strings.Repeat("a", 40), i), nil))
	}
	note := configcontroller.NoTableNote(&configv1alpha1.CollectorCapabilities{Produces: many})
	require.LessOrEqual(t, len(note), 1024)
	require.Regexp(t, ` And \d+ more\.$`, note)
}
