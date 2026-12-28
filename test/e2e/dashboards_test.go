//go:build e2e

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

package e2e

import (
	"context"
	"encoding/json"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/sdk/evidence"
	"github.com/bedag/vexplain/test/utils"
)

const (
	// teamD holds the dashboards' workload, in the collectors' scope, with an owner's label on it.
	teamD = "team-d"
	// The subjects of the dashboards' specs: Grafana's prefixed group, which the dashboard role is bound to, the
	// admins' fallback account, and two groups that the role isn't bound to, one of them with the rows of presence
	// but none of their withheld fields.
	dashboardsGroup    = "grafana:soc"
	dashboardsFallback = "e2e-dashboards"
	unboundGroup       = "grafana:other"
	rowsAloneGroup     = "grafana:rows-alone"
)

// The SOC's dashboards send their requests as Grafana does, with the requirements that their dropdowns make.
var _ = Describe("The SOC's dashboards", Ordered, func() {
	ctx := context.Background()

	BeforeAll(func() {
		By("binding the dashboard role to Grafana's group and to the fallback's account, and the rows of presence " +
			"without their withheld fields to a group of their own")
		out, err := kubectl(`apiVersion: v1
kind: Namespace
metadata:
  name: `+teamD+`
  labels: {`+collectLabel+`: "true", `+ownerLabel+`: `+teamD+`}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: `+dashboardsFallback+`, namespace: `+teamD+`}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: e2e-dashboards}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: vexplain-hub-dashboard-reader}
subjects:
- {kind: Group, name: "`+dashboardsGroup+`", apiGroup: rbac.authorization.k8s.io}
- {kind: ServiceAccount, name: `+dashboardsFallback+`, namespace: `+teamD+`}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: e2e-rows-alone}
rules:
- {apiGroups: [fleet.vexplain.bedag.ch], resources: [evidencerows], verbs: [list]}
- apiGroups: [fleet.vexplain.bedag.ch]
  resources: [evidencerows]
  resourceNames: [`+evidence.TypePresence+`]
  verbs: [get]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: e2e-rows-alone}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: e2e-rows-alone}
subjects:
- {kind: Group, name: "`+rowsAloneGroup+`", apiGroup: rbac.authorization.k8s.io}
`, "apply", "-f", "-")
		Expect(err).NotTo(HaveOccurred(), out)
		owned := linkedDeployment("owned")
		owned.Namespace = teamD
		Expect(k8s.Create(ctx, owned)).To(Succeed())
	})

	AfterAll(func() {
		_, _ = kubectl("", "delete", "clusterrolebinding", "e2e-dashboards", "e2e-rows-alone", "--ignore-not-found")
		_, _ = kubectl("", "delete", "clusterrole", "e2e-rows-alone", "--ignore-not-found")
		Expect(k8s.Delete(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: teamD}})).To(Succeed())
	})

	It("answers every request of every dashboard for the dashboard role alone, and refuses it to other groups", func() {
		for _, values := range []map[string]string{dashboardsOnAll(), dashboardsOnTeamD()} {
			requests := dashboardRequests(values)
			Expect(requests).To(ContainElements(ContainSubstring("/results?"), ContainSubstring("/evidencerows?")))
			for _, request := range requests {
				// Right after the install, the hub may not know a type yet, since its collector declares it, and the
				// kube-apiserver's authorizer may not have seen the binding yet.
				Eventually(func(g Gomega) {
					out, err := getRaw(request, "--as=grafana:someone", "--as-group="+dashboardsGroup)
					g.Expect(err).NotTo(HaveOccurred(), "%s: %s", request, out)
				}).WithTimeout(collectTimeout).Should(Succeed())
				// The account needs no wait: the same binding names it, and the types are declared by now.
				out, err := getRaw(request, "--as=system:serviceaccount:"+teamD+":"+dashboardsFallback)
				Expect(err).NotTo(HaveOccurred(), "%s: %s", request, out)
				out, err = getRaw(request, "--as=grafana:someone", "--as-group="+unboundGroup)
				Expect(err).To(HaveOccurred(), request)
				Expect(out).To(ContainSubstring("Forbidden"), request)
			}
		}
	})

	It("refuses a list whose dropdown has no choice, so that its panels show their red mark", func() {
		values := dashboardsOnAll()
		values["playbookLabel"] = ",fleet.vexplain.bedag.ch/playbook=?"
		unjudged := slices.IndexFunc(dashboardRequests(values), func(r string) bool {
			return strings.Contains(r, url.QueryEscape("fleet.vexplain.bedag.ch/playbook=?"))
		})
		Expect(unjudged).To(BeNumerically(">=", 0), "a list of the images that can't be judged")
		out, err := getRaw(dashboardRequests(values)[unjudged], "--as=grafana:someone", "--as-group="+dashboardsGroup)
		Expect(err).To(HaveOccurred())
		Expect(out).To(ContainSubstring("BadRequest"))
	})

	It("gives the dashboard role the owners of the presence rows, and a role without withheld fields none", func() {
		rows := "/apis/fleet.vexplain.bedag.ch/v1alpha1/evidencerows?fieldSelector=" + url.QueryEscape(
			"type="+evidence.TypePresence+",each=workloads,resource.namespace="+teamD)
		owners := func(g Gomega, as ...string) []evidence.KeyValue {
			out, err := getRaw(rows, as...)
			g.Expect(err).NotTo(HaveOccurred(), out)
			var list fleetv1alpha1.EvidenceRowList
			g.Expect(json.Unmarshal([]byte(out), &list)).To(Succeed())
			g.Expect(list.Items).NotTo(BeEmpty(), "the presence rows of %s", teamD)
			var data struct {
				Workloads evidence.PresenceWorkload `json:"workloads"`
			}
			g.Expect(json.Unmarshal(list.Items[0].Data.Raw, &data)).To(Succeed())
			return data.Workloads.NamespaceLabels
		}
		Eventually(func(g Gomega) {
			g.Expect(owners(g, "--as=grafana:someone", "--as-group="+dashboardsGroup)).To(ContainElement(
				evidence.KeyValue{Key: ownerLabel, Value: teamD}))
		}).WithTimeout(collectTimeout).Should(Succeed())
		Expect(owners(Default, "--as=grafana:someone", "--as-group="+rowsAloneGroup)).To(BeEmpty())
	})

	It("finds a package by a part of its name, and tells no such name from more names and from no choice", func() {
		// ask lists the packages' entries with selector and limit, 0 for none, as Grafana's group. It reads stdout
		// alone, since kubectl warns on stderr of the images without an SBOM.
		ask := func(selector string, limit int) (list fleetv1alpha1.EvidenceRowList, err error) {
			query := url.Values{"limit": {strconv.Itoa(limit)},
				"fieldSelector": {"type=" + evidence.TypeSBOM + ",each=packages," + selector}}
			out, err := utils.RunStdout(exec.Command("kubectl", "get", "--raw",
				"/apis/fleet.vexplain.bedag.ch/v1alpha1/evidencerows?"+query.Encode(),
				"--as=grafana:someone", "--as-group="+dashboardsGroup))
			if err != nil {
				return list, err
			}
			err = json.Unmarshal([]byte(out), &list)
			return list, err
		}

		By("waiting for the search, and the numbers above it, to count the packages of the suite's image")
		Eventually(func(g Gomega) {
			found, err := ask("by=packages.name,by=packages.type,contains.packages.name=LIBXML,resource.cluster!=",
				1000)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(found.Items).To(ContainElement(And(
				HaveField("Data.Raw", MatchJSON(`{"packages": {"name": "libxml2", "type": "apk"}}`)),
				HaveField("SubjectCount", HaveValue(BeNumerically(">=", 1))),
				HaveField("ValueCounts", HaveKeyWithValue("packages.version", BeNumerically(">=", 1))))))
			g.Expect(found.Items).To(HaveEach(HaveField("Data.Raw", ContainSubstring("libxml"))))
			types, err := ask("by=packages.type,contains.packages.name=,resource.cluster!=", 0)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(types.Items).To(ContainElement(And(
				HaveField("Data.Raw", MatchJSON(`{"packages": {"type": "apk"}}`)),
				HaveField("ValueCounts", HaveKeyWithValue("packages.name", BeNumerically(">", 1))))))
		}).WithTimeout(collectTimeout).Should(Succeed())

		names := func(typed string) string {
			return "by=packages.name,contains.packages.name=" + typed + ",resource.cluster!="
		}
		By("offering the names that hold what was typed")
		offered, err := ask(names("libxml"), 1000)
		Expect(err).NotTo(HaveOccurred())
		Expect(offered.Items).To(ContainElement(HaveField("Data.Raw", MatchJSON(`{"packages": {"name": "libxml2"}}`))))

		By("offering no name before anybody types, when Grafana sends its placeholder, nor for a name that there isn't")
		for _, typed := range []string{"${__searchFilter}", "zzz-no-such-name"} {
			none, err := ask(names(typed), 1000)
			Expect(err).NotTo(HaveOccurred(), typed)
			Expect(none.Items).To(BeEmpty(), typed)
			Expect(none.Continue).To(BeEmpty(), typed)
		}

		By("saying that more names hold what was typed than one answer gives")
		more, err := ask(names(""), 1)
		Expect(err).NotTo(HaveOccurred())
		Expect(more.Items).To(HaveLen(1))
		Expect(more.Continue).NotTo(BeEmpty())

		By("listing no image for the entries that are no names, but what the search can speak for")
		nothing, err := ask("data.packages.name=*,resource.cluster!=", 0)
		Expect(err).NotTo(HaveOccurred())
		Expect(nothing.Items).To(BeEmpty())
		// The suite's image counts in one of the two: its SBOM may cover it only in part.
		Expect(ptr.Deref(nothing.Summary.Current, 0)+ptr.Deref(nothing.Summary.Partial, 0)).To(
			BeNumerically(">=", 1), "%+v", nothing.Summary)

		By("refusing an empty choice, which the entry for more names makes too, and a hidden variable without a value")
		for _, packageIs := range []string{"=?=", ""} {
			_, err := ask("data.packages.name"+packageIs+",resource.cluster!=", 0)
			Expect(err).To(MatchError(ContainSubstring("BadRequest")), packageIs)
		}
	})
})

// getRaw gets the address request of the hub's cluster, as the subject that as names.
func getRaw(request string, as ...string) (string, error) {
	return kubectl("", slices.Insert(as, 0, "get", "--raw", request)...)
}

// dashboardsOnAll are the values of the dashboards' variables with every dropdown on All, whose requirement is
// nothing, and the playbook of the collectors' specs.
func dashboardsOnAll() map[string]string {
	return map[string]string{"clusterLabel": "", "namespaceLabel": "", "clusterField": "", "namespaceField": "",
		"imageField": "", "typeField": "", "playbookLabel": ",fleet.vexplain.bedag.ch/playbook=" + collectedCVEs,
		"vulnerability": "CVE-2099-0001", "image": linkedDigest,
		"__searchFilter": "libxml", "packageIs": "=libxml2", "partIs": "=libxml"}
}

// dashboardsOnTeamD are the same values with the page narrowed to the hub's cluster, teamD, one image and one type of
// package, and with an empty box for the part of a package's name, as the page opens.
func dashboardsOnTeamD() map[string]string {
	values := dashboardsOnAll()
	values["clusterLabel"] = ",fleet.vexplain.bedag.ch/cluster=" + hubCluster
	values["namespaceLabel"] = ",fleet.vexplain.bedag.ch/namespace=" + teamD
	values["clusterField"] = ",resource.cluster=" + hubCluster
	values["namespaceField"] = ",resource.namespace=" + teamD
	values["imageField"] = ",subject.name=" + linkedDigest
	values["typeField"] = ",data.packages.type=deb"
	values["partIs"] = "="
	return values
}

// dashboardRequests returns the address of every request that the dashboards of config/grafana send to the hub, the
// variables' among them, with values in place of their variables.
func dashboardRequests(values map[string]string) []string {
	dir, err := utils.GetProjectDir()
	Expect(err).NotTo(HaveOccurred())
	files, err := filepath.Glob(filepath.Join(dir, "config", "grafana", "*.json"))
	Expect(err).NotTo(HaveOccurred())
	Expect(files).To(HaveLen(6))
	fill := func(s string) string {
		for name, value := range values {
			s = strings.ReplaceAll(s, "${"+name+"}", value)
		}
		Expect(s).NotTo(ContainSubstring("${"), "a variable without a value")
		return s
	}
	var requests []string
	var visit func(v any)
	visit = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			if path, ok := v["url"].(string); ok && strings.HasPrefix(path, "/apis/fleet.vexplain.bedag.ch/") {
				query := url.Values{}
				if opts, ok := v["url_options"].(map[string]any); ok {
					for _, p := range opts["params"].([]any) {
						query.Set(p.(map[string]any)["key"].(string), fill(p.(map[string]any)["value"].(string)))
					}
				}
				requests = append(requests, fill(path)+"?"+query.Encode())
			}
			for _, child := range v {
				visit(child)
			}
		case []any:
			for _, child := range v {
				visit(child)
			}
		}
	}
	for _, file := range files {
		raw, err := os.ReadFile(file)
		Expect(err).NotTo(HaveOccurred())
		var dashboard map[string]any
		Expect(json.Unmarshal(raw, &dashboard)).To(Succeed())
		before := len(requests)
		visit(dashboard)
		if filepath.Base(file) != "health.json" { // it reads Prometheus alone
			Expect(len(requests)).To(BeNumerically(">", before), "%s asks the hub nothing", file)
		}
	}
	slices.Sort(requests)
	return slices.Compact(requests)
}
