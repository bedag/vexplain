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

// Command seed fills a hub API server with Results shaped like a real fleet's. It reads a dump of the Results of the
// sample playbook container-cves from disk, invents every name in it, and creates the Results as the hub's engine
// writes them, so that measurements and dashboards can run on data of a realistic size and spread. The vulnerability
// IDs are public and stay; nothing else of the dump reaches the cluster.
//
//	go run ./hack/seed -results results.tsv [-messages messages.tsv] -salt <secret> [-limit N] [-dry-run]
package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
)

// salt, from -salt, is mixed into every invented digest and package ID. It must stay secret and out of the repository:
// image digests are public, so anybody who knew the salt could hash them and learn which real images a dump's platform
// runs. The same salt gives the same names, so a rerun meets AlreadyExists.
var salt string

const (
	playbookName = "container-cves"

	propKnownExploited = "known-exploited"
)

// row is one line of the results file, joined with its line of the messages file, with the real names still in it.
type row struct {
	name                       string // the real Result's name, the key of the join
	digest, cluster, kind      string
	namespace, workload        string
	outcome, rule, message     string
	vulnerabilityID, packageID string
	hasFinding                 bool
	time                       time.Time
}

func main() {
	results := flag.String("results", "", "the dump of the results, 12 tab-separated columns (required)")
	messages := flag.String("messages", "", "a second dump that gives each result its outcome, rule and message")
	kubeconfig := flag.String("kubeconfig", os.Getenv("KUBECONFIG"), "the kubeconfig of the cluster to fill")
	workers := flag.Int("workers", 4, "how many Results are created at once; the hub lets 4 writes in at once")
	limit := flag.Int("limit", 0, "seed the first N results only; 0 seeds all")
	dryRun := flag.Bool("dry-run", false, "print the first three Results as JSON and write nothing")
	saltFlag := flag.String("salt", "",
		"secret that invents digests and IDs, kept with the dump; not needed with -dry-run")
	flag.Parse()
	if *results == "" {
		fmt.Fprintln(os.Stderr, "seed: -results is required")
		os.Exit(2)
	}
	if err := run(*results, *messages, *kubeconfig, *workers, *limit, *dryRun, *saltFlag); err != nil {
		fmt.Fprintln(os.Stderr, "seed:", err)
		os.Exit(1)
	}
}

func run(resultsPath, messagesPath, kubeconfig string, workers, limit int, dryRun bool, saltValue string) error {
	if saltValue == "" && !dryRun {
		return errors.New("-salt is required: a secret of your own, kept with the dump and out of the repository")
	}
	salt = saltValue
	rows, skipped, err := load(resultsPath, messagesPath)
	if err != nil {
		return err
	}
	n := newNames(rows) // numbered over the whole dump, so that -limit changes no name
	if limit > 0 && limit < len(rows) {
		rows = rows[:limit]
	}
	owner := metav1.OwnerReference{APIVersion: configv1alpha1.GroupVersion.String(), Kind: "Playbook", Name: playbookName,
		UID: "00000000-0000-4000-8000-000000000000"}
	if dryRun {
		for _, r := range rows[:min(3, len(rows))] {
			b, _ := json.MarshalIndent(n.result(r, owner), "", "  ") // plain strings and times cannot fail to marshal
			fmt.Println(string(b))
		}
		return nil
	}

	cfg, err := clientcmd.BuildConfigFromFlags("", kubeconfig)
	if err != nil {
		return err
	}
	cfg.QPS, cfg.Burst = 1000, 2000 // the hub API server bounds itself, and answers 429 where it must
	scheme := runtime.NewScheme()
	if err := fleetv1alpha1.AddToScheme(scheme); err != nil {
		return err
	}
	if err := configv1alpha1.AddToScheme(scheme); err != nil {
		return err
	}
	c, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	var pb configv1alpha1.Playbook
	if err := c.Get(ctx, client.ObjectKey{Name: playbookName}, &pb); err != nil {
		return fmt.Errorf("the Playbook %s must exist, since it owns every Result: %w", playbookName, err)
	}
	owner.UID = pb.UID

	start := time.Now()
	var created, existing atomic.Int64
	var failure error
	var once sync.Once
	work := make(chan row)
	var wg sync.WaitGroup
	for range max(workers, 1) {
		wg.Go(func() {
			for r := range work {
				err := c.Create(ctx, ptr.To(n.result(r, owner)))
				for apierrors.IsTooManyRequests(err) && ctx.Err() == nil { // the server lets few writes in at once
					time.Sleep(time.Second)
					err = c.Create(ctx, ptr.To(n.result(r, owner)))
				}
				switch {
				case err == nil:
					created.Add(1)
				case apierrors.IsAlreadyExists(err):
					existing.Add(1)
				default:
					once.Do(func() { failure = err })
					continue
				}
				if done := created.Load() + existing.Load(); done%10000 == 0 {
					fmt.Printf("%d of %d results done\n", done, len(rows))
				}
			}
		})
	}
	for _, r := range rows {
		if ctx.Err() != nil {
			break
		}
		work <- r
	}
	close(work)
	wg.Wait()
	fmt.Printf("created %d, already there %d, skipped lines %d, in %s\n",
		created.Load(), existing.Load(), skipped, time.Since(start).Round(time.Second))
	if failure != nil {
		return fmt.Errorf("create: %w", failure)
	}
	return ctx.Err()
}

// load reads the results file and joins each line with its line of the messages file, if one is given: the outcome,
// rule and message of the messages file win, and a result that it lacks keeps its outcome and has no rule or message.
// It returns the rows in the file's order and the number of lines it skipped, which have no 12 columns or don't parse.
func load(resultsPath, messagesPath string) ([]row, int, error) {
	type said struct{ outcome, rule, message string }
	joined := map[string]said{}
	if messagesPath != "" {
		err := eachLine(messagesPath, func(f []string) {
			if len(f) != 6 {
				return
			}
			s := said{outcome: f[1], message: f[5]}
			if f[4] != "-" {
				s.rule = f[4]
			}
			joined[f[0]] = s
		})
		if err != nil {
			return nil, 0, err
		}
	}
	var rows []row
	skipped := 0
	err := eachLine(resultsPath, func(f []string) {
		var finding map[string]string
		if len(f) != 12 || f[3] != playbookName || !strings.HasPrefix(f[4], "Image/sha256:") ||
			json.Unmarshal([]byte(f[11]), &finding) != nil {
			skipped++
			return
		}
		t, err := time.Parse(time.RFC3339, f[10])
		if err != nil || !slices.Contains([]string{"fail", "warn", "skip", "pass", "error"}, f[9]) {
			skipped++
			return
		}
		r := row{name: f[0], digest: strings.TrimPrefix(f[4], "Image/"), cluster: f[5], kind: f[6], namespace: f[7],
			workload: f[8], outcome: f[9], time: t, vulnerabilityID: finding["vulnerabilityID"],
			packageID: finding["packageID"], hasFinding: len(finding) > 0}
		if s, ok := joined[r.name]; ok {
			r.outcome, r.rule, r.message = s.outcome, s.rule, s.message
		}
		rows = append(rows, r)
	})
	return rows, skipped, err
}

// eachLine calls f with the tab-separated fields of each line of the file at path.
func eachLine(path string, f func([]string)) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }() // a read-only file
	s := bufio.NewScanner(file)
	s.Buffer(nil, 1<<20)
	for s.Scan() {
		f(strings.Split(s.Text(), "\t"))
	}
	return s.Err()
}

// names holds the invented names of a dump's clusters, namespaces and workloads, each numbered in sorted order.
type names struct {
	clusters, namespaces map[string]string
	workloads            map[string]string // by workloadKey
}

// workloadKey joins a workload's namespace, kind and name.
func workloadKey(namespace, kind, name string) string { return namespace + "/" + kind + "/" + name }

func newNames(rows []row) names {
	n := names{map[string]string{}, map[string]string{}, map[string]string{}}
	clusters := make([]string, 0, len(rows))
	namespaces := make([]string, 0, len(rows))
	workloads := make([]string, 0, len(rows))
	for _, r := range rows {
		clusters, namespaces = append(clusters, r.cluster), append(namespaces, r.namespace)
		workloads = append(workloads, workloadKey(r.namespace, r.kind, r.workload))
	}
	for i, c := range sortedUnique(clusters) {
		n.clusters[c] = "cluster-" + string(rune('a'+i))
		if i >= 26 {
			n.clusters[c] = fmt.Sprintf("cluster-%d", i)
		}
	}
	for i, ns := range sortedUnique(namespaces) {
		n.namespaces[ns] = fmt.Sprintf("team-%03d", i+1)
	}
	for i, w := range sortedUnique(workloads) {
		n.workloads[w] = fmt.Sprintf("app-%04d", i+1)
	}
	return n
}

func sortedUnique(s []string) []string {
	slices.Sort(s)
	return slices.Compact(s)
}

// hash returns the hex SHA-256 of the salt and s.
func hash(s string) string {
	sum := sha256.Sum256([]byte(salt + s))
	return hex.EncodeToString(sum[:])
}

// pkgName invents a package name, so that the same real name gets the same invented one.
func pkgName(real string) string { return "pkg-" + hash(real)[:6] }

var (
	fixMessage = regexp.MustCompile(`^a fix exists: update (\S+)(?: to (\S+))?$`)
	lowMessage = regexp.MustCompile(`^(Low|Negligible), no fix \((\S+)\)`)
)

// inventMessage swaps the package in a fix-available message for an invented one, and keeps the version. The other
// messages that the rules give name no package, and stay as they are.
func inventMessage(m string) string {
	f := fixMessage.FindStringSubmatch(m)
	if f == nil {
		return m
	}
	m = "a fix exists: update " + pkgName(f[1])
	if f[2] != "" {
		m += " to " + f[2]
	}
	return m
}

// result builds the Result of r as the hub's engine writes it, with every name invented.
func (n names) result(r row, owner metav1.OwnerReference) fleetv1alpha1.Result {
	subject := fleetv1alpha1.ObjectRef{Group: ptr.To("vexplain.bedag.ch"), Kind: "Image", Name: "sha256:" + hash(r.digest)}
	resource := fleetv1alpha1.ObjectRef{Cluster: ptr.To(n.clusters[r.cluster]), Group: ptr.To("apps"), Kind: r.kind,
		Namespace: ptr.To(n.namespaces[r.namespace]), Name: n.workloads[workloadKey(r.namespace, r.kind, r.workload)]}
	var finding map[string]string
	if r.hasFinding {
		finding = map[string]string{"packageID": hash(r.packageID)[:16], "vulnerabilityID": r.vulnerabilityID}
	}
	res := fleetv1alpha1.Result{
		ObjectMeta: metav1.ObjectMeta{
			Name:            fleetv1alpha1.ResultName(playbookName, subject, finding, resource),
			OwnerReferences: []metav1.OwnerReference{owner},
		},
		Playbook: playbookName, Subject: subject, Finding: finding, Resource: resource,
		Outcome: fleetv1alpha1.Outcome(r.outcome), Time: metav1.NewTime(r.time),
	}
	if r.rule != "" {
		res.Rule = ptr.To(r.rule)
	}
	if r.message != "" {
		res.Message = ptr.To(inventMessage(r.message))
	}
	res.Properties = properties(r, ptr.Deref(res.Message, ""))
	res.Labels = res.DerivedLabels()
	return res
}

// properties invents what the sample rules give a result: facts on every one, and per rule what it adds, then the
// urgency the engine adds where something is left to act on. The facts follow from a hash of the vulnerability ID, so
// that one vulnerability has the same facts on every result.
func properties(r row, message string) map[string]string {
	h, _ := hex.DecodeString(hash(r.vulnerabilityID))
	severity := "Negligible"
	switch p := h[0] % 100; { // 4 % critical, 20 % high, 41 % medium, 20 % low
	case p < 4:
		severity = "Critical"
	case p < 24:
		severity = "High"
	case p < 65:
		severity = "Medium"
	case p < 85:
		severity = "Low"
	}
	epss := int(binary.BigEndian.Uint16(h[1:3]) % 1000)
	props := map[string]string{
		"severity": severity, "epss-permille": strconv.Itoa(epss * epss * epss * epss / 1_000_000_000), // most are low
		"fix-state": "not-fixed", propKnownExploited: "false",
	}
	switch r.rule {
	case "fix-available":
		props["fix-state"] = "fixed"
		props["vex.status"] = "affected"
		props["vex.action"] = strings.TrimPrefix(message, "a fix exists: ")
	case "known-exploited":
		props[propKnownExploited] = "true"
	case "low-severity-no-fix":
		props["policy"] = "low-severity-no-fix"
		props["severity"] = "Low"
		if m := lowMessage.FindStringSubmatch(message); m != nil {
			props["severity"], props["fix-state"] = m[1], m[2]
		}
	}
	if r.outcome == "pass" || r.outcome == "skip" {
		return props
	}
	step := configv1alpha1.RuleUrgencyScheduled
	switch {
	case r.rule == "known-exploited":
		step = configv1alpha1.RuleUrgencyImmediate
	case props["severity"] == "Critical" && r.outcome == "fail":
		step = configv1alpha1.RuleUrgencyOutOfCycle
	}
	props[fleetv1alpha1.PropertyUrgency] = string(step)
	if fleetv1alpha1.NeedsAction(fleetv1alpha1.Outcome(r.outcome), string(step)) {
		props[fleetv1alpha1.PropertyUrgencyRule] = "urgency" // only a result that needs action names its rule
	}
	return props
}
