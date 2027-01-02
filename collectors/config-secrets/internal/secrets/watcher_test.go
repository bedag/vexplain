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

package secrets

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	utilrand "k8s.io/apimachinery/pkg/util/rand"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/bedag/vexplain/sdk/collector"
	"github.com/bedag/vexplain/sdk/evidence"
)

// The collector takes the spoke role, where the ConfigMaps are, and streams one record of its type about each
// ConfigMap, whose resources are the ConfigMap and the workloads that read it. It has no settings.
func TestTheCapabilities(t *testing.T) {
	caps := newWatcher(t).Capabilities()

	require.NoError(t, collector.CheckCapabilities(caps))
	require.Equal(t, []collector.Role{collector.RoleSpoke}, caps.Roles)
	require.True(t, caps.Watches)
	require.Empty(t, caps.Operations)
	require.Empty(t, caps.Kinds)
	require.Len(t, caps.Produces, 1)
	produced := caps.Produces[0]
	require.Equal(t, Type, produced.Type)
	configMaps := schema.GroupKind{Kind: "ConfigMap"}
	require.Equal(t, []schema.GroupKind{configMaps}, produced.Subjects)
	require.Equal(t, append([]schema.GroupKind{configMaps}, evidence.WorkloadKinds...), produced.Resources)
	require.Zero(t, produced.MaxAge, "a record stays until its ConfigMap goes")
	typeSchema, err := os.ReadFile(filepath.Join("schema", Type+".json"))
	require.NoError(t, err)
	require.JSONEq(t, string(typeSchema), string(produced.Schema))
}

// client-go can transform an object twice, as when a watch-list hands the objects that it streamed to the informer's
// Replace: the transform gives back what it returned. A ConfigMap that it scanned holds, in place of each value, the
// IDs of the rules that matched it, and the API server refuses its mark, so that no ConfigMap passes for scanned. A
// value reaches the cache neither from a ConfigMap nor from a pod that sets it in its env.
func TestTheTransformGivesBackWhatItReturned(t *testing.T) {
	value := credential(t)
	cm := configMap("team-a", appConfig, map[string]string{awsKey: value, logLevel: info})
	cm.BinaryData = map[string][]byte{"keystore": {0x2a}}
	p := pod("team-a", "app-0", selected(web),
		podSpec(readsAll(), readsKey(dbPassword), mountsProjected()))
	p.Spec.Containers[0].Env = append(p.Spec.Containers[0].Env, corev1.EnvVar{Name: awsKey, Value: value})

	for _, obj := range []any{cm, p} {
		once, err := transform(obj)
		require.NoError(t, err)
		kept, err := json.Marshal(once)
		require.NoError(t, err)
		require.False(t, leaks(string(kept), value), "the cache would hold a part of the value")
		twice, err := transform(once)
		require.NoError(t, err)
		require.Equal(t, once, twice)
	}
	scannedOnce, err := transform(cm)
	require.NoError(t, err)
	require.Equal(t, map[string]string{awsKey: awsRule, logLevel: ""}, scannedOnce.(*corev1.ConfigMap).Data)
	require.Equal(t, map[string][]byte{"keystore": nil}, scannedOnce.(*corev1.ConfigMap).BinaryData)

	c, _ := startAPI(t)
	forged := configMap(newNamespace(t, nil), "forged", nil)
	forged.Annotations = map[string]string{scannedMark: ""}
	require.True(t, apierrors.IsInvalid(c.Create(t.Context(), forged)), "the API server refuses the mark")
}

// leaks says whether text holds the value, a part of it of 8 characters or more, its SHA-256 in hex, or its base64.
// It never prints the value, so that a test that fails doesn't either. An empty value has nothing to leak.
func leaks(text, value string) bool {
	if value == "" {
		return false
	}
	sum := sha256.Sum256([]byte(value))
	parts := []string{hex.EncodeToString(sum[:]), base64.StdEncoding.EncodeToString([]byte(value))}
	for i := 0; i+8 <= len(value); i++ {
		parts = append(parts, value[i:i+8])
	}
	return slices.ContainsFunc(parts, func(part string) bool { return strings.Contains(text, part) })
}

// A value in a known credential format makes its key suspicious, with the ID of the rule that matched, and the
// record holds nothing of the value: neither the value nor its hash.
func TestAKnownCredentialFormatIsReportedByItsDetectorNeverItsValue(t *testing.T) {
	ns := newNamespace(t, nil)
	value := credential(t)
	create(t, configMap(ns, appConfig, map[string]string{awsKey: value, logLevel: info}))

	r := watchAll(t).snapshotOf(t, about(ns, appConfig))

	whole, err := json.Marshal(r)
	require.NoError(t, err)
	require.False(t, leaks(string(whole), value), "the record holds a part of the value or its hash")
	require.Equal(t, ConfigSecrets{Keys: []SuspiciousKey{{Key: awsKey, Detectors: []string{awsRule}, ReadBy: []Reader{}}}},
		secretsOf(t, r))
}

// A key whose name alone looks like a credential's is suspicious, though no detector matches its value. So is a key of
// binaryData, whose value the collector doesn't read. Every list is [] when it holds nothing, never null.
func TestASuspiciousNameAloneIsReported(t *testing.T) {
	ns := newNamespace(t, nil)
	cm := configMap(ns, appConfig, map[string]string{dbPassword: notSet, logLevel: info})
	cm.BinaryData = map[string][]byte{"keystore.password": {0x2a}}
	create(t, cm)

	r := watchAll(t).snapshotOf(t, about(ns, appConfig))

	require.JSONEq(t, `{"keys": [
		{"key": "DB_PASSWORD", "detectors": [], "suspiciousName": true, "readBy": []},
		{"key": "keystore.password", "detectors": [], "suspiciousName": true, "readBy": []}
	]}`, string(r.Data))
}

// gitleaks reads a value with its key, as it reads a line of a file: a random value that ENCRYPTION_KEY is assigned
// matches its generic rule, which the value alone matches not, and DB_PASS is named like a credential, whatever its
// value.
func TestAKeysNameGoesWithItsValue(t *testing.T) {
	ns := newNamespace(t, nil)
	key, pass := randomValue(t), randomValue(t)
	create(t, configMap(ns, appConfig, map[string]string{"ENCRYPTION_KEY": key, dbPass: pass, logLevel: info}))

	r := watchAll(t).snapshotOf(t, about(ns, appConfig))

	require.False(t, leaks(string(r.Data), key) || leaks(string(r.Data), pass), "the record holds a part of a value")
	require.Equal(t, []SuspiciousKey{
		{Key: dbPass, Detectors: []string{}, SuspiciousName: true, ReadBy: []Reader{}},
		{Key: "ENCRYPTION_KEY", Detectors: []string{genericRule}, ReadBy: []Reader{}},
	}, secretsOf(t, r).Keys)
	require.Empty(t, Detect(key), "the value alone matches no rule")
}

// The readers of a ConfigMap are the workloads whose pods read it, through env, envFrom or a volume, a projected one
// included, each named as ResolveOwner names it, and a pod whose controller is of a kind that the built-in collectors
// don't name is named itself. A suspicious key lists the readers of that key, each with how it reads it; the record's
// resources are the ConfigMap and every reader of any of its keys.
func TestReadersAreTheWorkloadsThatReadTheConfigMap(t *testing.T) {
	ns := newNamespace(t, nil)
	create(t, configMap(ns, appConfig, map[string]string{dbPassword: notSet, logLevel: info}))
	deploymentPod(t, ns, web, podSpec(readsAll(), mountsKey(dbPassword)))
	statefulSetPod(t, ns, "db", podSpec(mountsProjected()))
	cronJobPod(t, ns, "report", podSpec(readsKey(dbPassword)))
	// This one reads another key alone: it reads the ConfigMap, and not the suspicious key.
	deploymentPod(t, ns, "logs", podSpec(mountsKey(logLevel)))
	rollout := metav1.OwnerReference{APIVersion: "example.com/v1", Kind: "Rollout", Name: "canary", UID: "canary-uid",
		Controller: ptr.To(true)}
	create(t, pod(ns, "canary-0", nil, podSpec(readsAll()), rollout))

	r := watchAll(t).snapshotOf(t, about(ns, appConfig))

	require.Equal(t, []SuspiciousKey{{Key: dbPassword, Detectors: []string{}, SuspiciousName: true, ReadBy: []Reader{
		{Kind: podKind.Kind, Namespace: ns, Name: "canary-0", Via: []string{ViaEnvFrom}},
		{Group: apps, Kind: deployment, Namespace: ns, Name: web, Via: []string{ViaEnvFrom, ViaVolume}},
		{Group: apps, Kind: statefulSet, Namespace: ns, Name: "db", Via: []string{ViaVolume}},
		{Group: batch, Kind: cronJob, Namespace: ns, Name: "report", Via: []string{ViaEnv}},
	}}}, secretsOf(t, r).Keys)
	require.Equal(t, []collector.Ref{
		{Kind: configMapKind.Kind, Namespace: ns, Name: appConfig},
		{Kind: podKind.Kind, Namespace: ns, Name: "canary-0"},
		{Group: apps, Kind: deployment, Namespace: ns, Name: "logs"},
		{Group: apps, Kind: deployment, Namespace: ns, Name: web},
		{Group: apps, Kind: statefulSet, Namespace: ns, Name: "db"},
		{Group: batch, Kind: cronJob, Namespace: ns, Name: "report"},
	}, r.Resources)
}

// Coverage is the share of a ConfigMap's keys whose value the collector read: those of binaryData count as unread, and
// an empty ConfigMap is covered whole.
func TestCoverageIsTheShareOfKeysItCouldRead(t *testing.T) {
	ns := newNamespace(t, nil)
	partly := configMap(ns, "partly", map[string]string{"a": info, "b": info, "c": info})
	partly.BinaryData = map[string][]byte{"d": {0x2a}}
	create(t, partly, configMap(ns, "empty", nil))

	sink := watchAll(t)

	require.Equal(t, ptr.To[int32](75), sink.snapshotOf(t, about(ns, "partly")).CoveragePercent)
	require.Equal(t, ptr.To[int32](100), sink.snapshotOf(t, about(ns, "empty")).CoveragePercent)
}

// After its initial records, a Watch sends what changes: a value that now holds a credential, a new reader, and a
// ConfigMap that is deleted, which reaches the sink as a deletion.
func TestTheWatchFollowsConfigMapsAndPods(t *testing.T) {
	ns := newNamespace(t, nil)
	cm := configMap(ns, appConfig, map[string]string{"upstream": info})
	create(t, cm)
	sink := watchAll(t)
	require.Empty(t, secretsOf(t, sink.snapshotOf(t, about(ns, appConfig))).Keys)

	cm.Data["upstream"] = credential(t)
	update(t, cm)
	changed := changedRecord(t, sink.nextChange(t, about(ns, appConfig), 0))
	require.False(t, leaks(string(changed.Data), cm.Data["upstream"]), "the record holds a part of the value")
	require.Equal(t, []SuspiciousKey{{Key: "upstream", Detectors: []string{awsRule}, ReadBy: []Reader{}}},
		secretsOf(t, changed).Keys)

	create(t, pod(ns, "tool-0", nil, podSpec(readsKey("upstream"))))
	read := changedRecord(t, sink.nextChange(t, about(ns, appConfig), 1))
	require.Equal(t, []Reader{{Kind: podKind.Kind, Namespace: ns, Name: "tool-0", Via: []string{ViaEnv}}},
		secretsOf(t, read).Keys[0].ReadBy)
	require.Equal(t, []collector.Ref{{Kind: configMapKind.Kind, Namespace: ns, Name: appConfig},
		{Kind: podKind.Kind, Namespace: ns, Name: "tool-0"}}, read.Resources)

	remove(t, cm)
	require.Equal(t, change{deleted: ptr.To(about(ns, appConfig))}, sink.nextChange(t, about(ns, appConfig), 2))
}

// A ConfigMap is in scope when the namespace selectors of the scope select its namespace, and a reader when the scope
// selects its pod too, unless the pod is one of vexplain's own.
func TestOnlyWhatIsInScopeCounts(t *testing.T) {
	run := utilrand.String(6)
	in := newNamespace(t, map[string]string{"run": run})
	out := newNamespace(t, map[string]string{"run": run, "skip": "yes"})
	data := map[string]string{dbPassword: notSet}
	create(t, configMap(in, appConfig, data), configMap(out, appConfig, data),
		pod(in, "app-0", nil, podSpec(readsAll())),
		pod(in, "skipped-0", map[string]string{"skip": "yes"}, podSpec(readsAll())),
		pod(in, "task-0", map[string]string{taskLabel: "scan"}, podSpec(readsAll())))
	c := contextWith(json.RawMessage(`{"includeNamespaces": {"matchLabels": {"run": "` + run + `"}},
		"excludeNamespaces": {"matchLabels": {"skip": "yes"}}, "excludePods": {"matchLabels": {"skip": "yes"}}}`))
	// vexplain's own pods are its own only in its namespace.
	c.OperatorNamespace = in
	sink := newRecordingSink()

	watch(t, newWatcher(t), c, sink)

	r := sink.snapshotOf(t, about(in, appConfig))
	require.Equal(t, []Reader{{Kind: podKind.Kind, Namespace: in, Name: "app-0", Via: []string{ViaEnvFrom}}},
		secretsOf(t, r).Keys[0].ReadBy)
	_, found := sink.inSnapshot(about(out, appConfig))
	require.False(t, found, "a ConfigMap of a namespace that the scope leaves out has no record")
}

// A context whose scope the collector can't read fully is refused before the initial records: a scope applied in part
// could report what it leaves out.
func TestAWatchRefusesAContextThatItCantRead(t *testing.T) {
	for name, scope := range map[string]string{
		"a scope that isn't JSON":                 `{"includePods":`,
		"a scope with a field that a scope lacks": `{"excludeNodes": {"matchLabels": {"pool": "gpu"}}}`,
		"an empty exclude":                        `{"excludeNamespaces": {}}`,
	} {
		t.Run(name, func(t *testing.T) {
			sink := newRecordingSink()
			err := newWatcher(t).Watch(t.Context(),
				collector.WatchRequest{Role: collector.RoleSpoke, Context: contextWith(json.RawMessage(scope))}, sink)

			require.Equal(t, codes.InvalidArgument, status.Code(err), "%v", err)
			require.Empty(t, sink.snapshot)
			select {
			case <-sink.ended:
				require.Fail(t, "the initial records don't end")
			default:
			}
		})
	}
}

// installedRole returns the ClusterRole that the install binds to the collector's account, from the collector's file.
func installedRole(t *testing.T) *rbacv1.ClusterRole {
	t.Helper()
	file, err := os.Open("../../../../config/rbac/spoke-collectors/config-secrets.yaml")
	require.NoError(t, err)
	defer func() { _ = file.Close() }()
	documents := utilyaml.NewYAMLOrJSONDecoder(file, 4096)
	for {
		var role rbacv1.ClusterRole
		require.NoError(t, documents.Decode(&role), "the file holds no ClusterRole")
		if role.Kind == "ClusterRole" {
			return &role
		}
	}
}

// limitedWatcher returns a watcher that reads the API server of the tests through a cache of a user of its own, which
// holds the ClusterRole of the install, but the resource withheld, and nothing else. Its Watches wait a second for
// their informers. Where nothing is withheld, all of them sync, so they wait as long as a test does.
func limitedWatcher(t *testing.T, withheld string) *Watcher {
	t.Helper()
	c, _ := startAPI(t)
	name := "config-secrets-" + utilrand.String(6)
	user, err := api.env.AddUser(envtest.User{Name: name}, nil)
	require.NoError(t, err)
	role := &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: name}, Rules: installedRole(t).Rules}
	for i := range role.Rules {
		role.Rules[i].Resources = slices.DeleteFunc(role.Rules[i].Resources, func(r string) bool { return r == withheld })
	}
	role.Rules = slices.DeleteFunc(role.Rules, func(rule rbacv1.PolicyRule) bool { return len(rule.Resources) == 0 })
	binding := &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: role.Name},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: role.Name},
		Subjects:   []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: name}},
	}
	for _, obj := range []client.Object{role, binding} {
		require.NoError(t, c.Create(t.Context(), obj))
		t.Cleanup(func() { assert.NoError(t, client.IgnoreNotFound(c.Delete(context.Background(), obj))) })
	}
	limited, err := cache.New(user.Config(), CacheOptions())
	require.NoError(t, err)
	ctx, stop := context.WithCancel(context.Background())
	t.Cleanup(stop)
	go func() { _ = limited.Start(ctx) }()
	syncTimeout := time.Second
	if withheld == "" {
		syncTimeout = wait
	}
	return NewWatcher(limited, Options{Version: "0.1.0", Settle: settle, SyncTimeout: syncTimeout})
}

// A collector whose service account has the ClusterRole of the install, and nothing else, sends its initial records,
// workloads resolved through their ReplicaSets and Jobs included: the role lacks nothing that the collector reads.
func TestAWatchNeedsNoMoreThanTheInstallsRole(t *testing.T) {
	ns := newNamespace(t, nil)
	create(t, configMap(ns, appConfig, map[string]string{dbPassword: notSet}))
	deploymentPod(t, ns, web, podSpec(readsAll()))
	sink := newRecordingSink()

	watch(t, limitedWatcher(t, ""), contextWith(everything), sink)

	require.Equal(t, []Reader{{Group: apps, Kind: deployment, Namespace: ns, Name: web, Via: []string{ViaEnvFrom}}},
		secretsOf(t, sink.snapshotOf(t, about(ns, appConfig))).Keys[0].ReadBy)
}

// A collector whose service account lacks a rule of the install's role can't list a kind, and the informer of that kind
// never syncs. The Watch waits for the informers for Options.SyncTimeout, and then fails with Unavailable, naming the
// kind, rather than never sending its initial records while the collector's health check says SERVING.
func TestAWatchWhoseInformerNeverSyncsFailsWithUnavailable(t *testing.T) {
	w := limitedWatcher(t, "namespaces")

	err := w.Watch(t.Context(), collector.WatchRequest{Role: collector.RoleSpoke, Context: contextWith(everything)},
		newRecordingSink())

	require.Equal(t, codes.Unavailable, status.Code(err), "%v", err)
	require.ErrorContains(t, err, "Namespace")
}

// syncBuffer is a buffer that the collector's logger and a test may use at once.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// captureLogs sends what the collector logs through slog, at every level, as JSON lines into the buffer that it
// returns, until the test ends.
func captureLogs(t *testing.T) *syncBuffer {
	t.Helper()
	logged := &syncBuffer{}
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(logged, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return logged
}

// linesNaming returns the lines of the log, each decoded, that name the ConfigMap. slog's JSON handler writes one
// object per line.
func linesNaming(logged *syncBuffer, cm types.NamespacedName) []map[string]any {
	var found []map[string]any
	scanner := bufio.NewScanner(strings.NewReader(logged.String()))
	for scanner.Scan() {
		var line map[string]any
		if json.Unmarshal(scanner.Bytes(), &line) == nil && line["namespace"] == cm.Namespace && line["name"] == cm.Name {
			found = append(found, line)
		}
	}
	return found
}

// What the collector logs about a ConfigMap whose values hold credentials, here that its records are too large, names
// the ConfigMap and holds no part of a value, nor its hash. The second value is of another format, so that the record
// changes and is put, and logged, again.
func TestNothingItLogsHoldsAValue(t *testing.T) {
	logged := captureLogs(t)
	ns := newNamespace(t, nil)
	first, second := credential(t), githubToken(t)
	cm := configMap(ns, appConfig, map[string]string{dbPassword: first})
	create(t, cm)
	deploymentPod(t, ns, web, podSpec(readsAll()))
	sink := newRecordingSink()
	sink.refuse = func(r collector.Record) bool { return r.Subject.Namespace == ns }

	watch(t, newWatcher(t), contextWith(everything), sink)
	cm.Data[dbPassword] = second
	update(t, cm)

	require.Eventually(t, func() bool { return len(linesNaming(logged, about(ns, appConfig))) >= 2 }, wait, tick,
		"the collector logs each record that is too large")
	for _, value := range []string{first, second} {
		require.False(t, leaks(logged.String(), value), "the log holds a part of a value or its hash")
	}
}

// A record that is larger than vexplain takes is left out, and the ConfigMap's earlier record goes with it, so that
// the ConfigMap reads as missing rather than as what it held before.
func TestARecordTooLargeIsLeftOutAndItsEarlierRecordGoes(t *testing.T) {
	ns := newNamespace(t, nil)
	cm := configMap(ns, appConfig, map[string]string{logLevel: info})
	create(t, cm)
	sink := newRecordingSink()
	var refusing atomic.Bool
	sink.refuse = func(r collector.Record) bool { return refusing.Load() && r.Subject.Namespace == ns }
	watch(t, newWatcher(t), contextWith(everything), sink)
	sink.snapshotOf(t, about(ns, appConfig))

	refusing.Store(true)
	cm.Data[dbPassword] = notSet
	update(t, cm)

	require.Equal(t, change{deleted: ptr.To(about(ns, appConfig))}, sink.nextChange(t, about(ns, appConfig), 0))
}

// A record names at most 4096 resources: the ConfigMap, and the first of its readers by group, kind and name. Each put
// of a record that leaves readers out logs the ConfigMap, how many workloads read it and how many the record names, and
// nothing else.
func TestACutOfTheReadersIsLoggedAtEachPut(t *testing.T) {
	logged := captureLogs(t)
	readers := map[reader]access{}
	for i := range 5000 {
		readers[reader{group: apps, kind: deployment, name: fmt.Sprintf("web-%04d", i)}] =
			access{everyKey: {ViaEnvFrom: true}}
	}
	b, err := recordOf(configMap("team-a", appConfig, map[string]string{logLevel: ""}), readers)
	require.NoError(t, err)
	require.Len(t, b.resources, 4096)
	require.Equal(t, collector.Ref{Kind: configMapKind.Kind, Namespace: "team-a", Name: appConfig}, b.resources[0])
	require.Equal(t, collector.Ref{Group: apps, Kind: deployment, Namespace: "team-a", Name: "web-4094"},
		b.resources[4095])
	sink := newRecordingSink()

	for range 2 {
		require.NoError(t, put(sink, about("team-a", appConfig), b))
	}

	lines := linesNaming(logged, about("team-a", appConfig))
	require.Len(t, lines, 2)
	for _, line := range lines {
		require.Equal(t, []string{"level", "msg", "name", "named", "namespace", "readers", "time"},
			slices.Sorted(maps.Keys(line)))
		require.InDelta(t, 5000, line["readers"], 0)
		require.InDelta(t, 4095, line["named"], 0)
	}
}
