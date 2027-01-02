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
	"crypto/rand"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/version"
	"k8s.io/client-go/discovery"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"

	clusterv1beta1 "github.com/bedag/vexplain/api/cluster/v1beta1"
	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	fleetv1beta1 "github.com/bedag/vexplain/api/fleet/v1beta1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	configcontroller "github.com/bedag/vexplain/internal/controller/config"
	"github.com/bedag/vexplain/test/internal/localcluster"
	"github.com/bedag/vexplain/test/utils"
)

const (
	managerImage   = "example.com/vexplain-manager:e2e"
	apiServerImage = "example.com/vexplain-apiserver:e2e"
	// hubNamespace holds the hub's part of the install, triageNamespace the triage plane's servers, beside the hub, and
	// spokeNamespace the spoke's part, on each cluster.
	hubNamespace    = "vexplain-hub"
	triageNamespace = "vexplain-triage"
	spokeNamespace  = "vexplain-system"
	// hubCluster is the hub's own cluster, as the suite's install names it in its OperatorConfig and its Spoke, and
	// remoteCluster the cluster that the specs of remote spokes join to the hub.
	hubCluster    = "cluster-a"
	remoteCluster = "cluster-b"
	// registry is the suite's local registry, which make setup-test-e2e starts. The nodes pull from it, and
	// test/e2e/offline tells the scanner where a scan pod reaches it.
	registry = "localhost:5001"
	// scannerImage is pushed to the registry, where kind loads every other image: the scanner's scan Jobs run the image
	// of its pod by the repository digest that the pod's status reports, which a node knows only for an image that it
	// pulled from a registry.
	scannerImage = registry + "/vexplain-scanner:e2e"
)

// loadedImages are the images that make docker-build builds and kind loads, by the variable of make that names each:
// the manager's, the API servers', vexplain-mcp's, vexplain-agent's, the advisories server's, and those of the built-in
// collectors but the scanner, which the install's Collectors name as their packages. test/e2e/config names them all.
var loadedImages = map[string]string{
	"IMG":                 managerImage,
	"APISERVER_IMG":       apiServerImage,
	"MCP_IMG":             "example.com/vexplain-mcp:e2e",
	"AGENT_IMG":           "example.com/vexplain-agent:e2e",
	"ADVISORIES_IMG":      "example.com/vexplain-advisories:e2e",
	"WORKLOADS_IMG":       "example.com/vexplain-workloads:e2e",
	"VULNERABILITIES_IMG": "example.com/vexplain-vulnerabilities:e2e",
	"NETWORK_REACH_IMG":   "example.com/vexplain-network-reach:e2e",
	"CONFIG_SECRETS_IMG":  "example.com/vexplain-config-secrets:e2e",
	"TRIAGE_IMG":          "example.com/vexplain-triage:e2e",
}

var (
	// k8s talks to the hub's kind cluster, which localcluster.Connect has checked.
	k8s client.WithWatch
	// linkedDigest is the digest of the planted image linked, which BeforeSuite pushes to the registry: Alpine 3.12 with
	// libxml2 and a command that links it, and packages enough besides for an SBOM above 64 KiB.
	linkedDigest string
)

// TestE2E runs the end-to-end suite on the kind clusters that the Makefile creates, each with its own kubeconfig.
func TestE2E(t *testing.T) {
	RegisterFailHandler(Fail)
	SetDefaultEventuallyTimeout(2 * time.Minute)
	SetDefaultEventuallyPollingInterval(time.Second)
	_, _ = fmt.Fprintf(GinkgoWriter, "Starting vexplain end-to-end suite\n")
	RunSpecs(t, "e2e suite")
}

var _ = BeforeSuite(func() {
	scheme := runtime.NewScheme()
	Expect(clientgoscheme.AddToScheme(scheme)).To(Succeed())
	Expect(configv1alpha1.AddToScheme(scheme)).To(Succeed())
	Expect(configv1beta1.AddToScheme(scheme)).To(Succeed())
	Expect(clusterv1beta1.AddToScheme(scheme)).To(Succeed())
	Expect(fleetv1alpha1.AddToScheme(scheme)).To(Succeed())
	Expect(fleetv1beta1.AddToScheme(scheme)).To(Succeed())
	Expect(triagev1alpha1.AddToScheme(scheme)).To(Succeed())
	var err error
	var config *rest.Config
	k8s, err = localcluster.Connect(scheme, func(c *rest.Config) { config = rest.CopyConfig(c) })
	Expect(err).NotTo(HaveOccurred(), "the suite runs only on a local kind cluster with its own kubeconfig")
	requireTheHubsKubernetes(config)

	By("building the images of the manager, the API servers, vexplain-mcp, vexplain-agent, the advisories server and " +
		"the built-in collectors, the vulnerabilities collector's with its database")
	build := make([]string, 0, 4+len(loadedImages))
	build = append(build, "-j4", "docker-build", "VULNERABILITIES_DB=true", "SCANNER_IMG="+scannerImage)
	for variable, image := range loadedImages {
		build = append(build, variable+"="+image)
	}
	_, err = utils.Run(exec.Command("make", build...))
	Expect(err).NotTo(HaveOccurred())
	By("building the image of the triage specs' stand-ins")
	_, err = utils.Run(exec.Command("docker", "build", "-f", "test/e2e/triage/Dockerfile", "-t", triageImage, "."))
	Expect(err).NotTo(HaveOccurred())
	for _, image := range append(slices.Collect(maps.Values(loadedImages)), triageImage) {
		By("loading " + image)
		Expect(utils.LoadImageToKindClusterWithName(image)).To(Succeed())
	}
	By("pushing the scanner's image to the registry")
	pushImage(scannerImage)
	// Without provenance or an SBOM, the push makes one manifest and no index, so that the digest that the pods run is
	// the digest of the manifest that is scanned.
	By("building the planted image linked, and pushing it to the registry")
	linked := registry + "/linked:e2e"
	_, err = utils.Run(exec.Command("docker", "build", "--provenance=false", "--sbom=false", "-t", linked,
		"test/e2e/images/linked"))
	Expect(err).NotTo(HaveOccurred())
	linkedDigest = pushImage(linked)

	// The install holds Collectors and an OperatorConfig, which kubectl can apply only once their CRDs are there.
	By("installing the CRDs, and then the manager, the API servers, vexplain-mcp, vexplain-agent, the advisories " +
		"server and the built-in collectors")
	apply("config/crd")
	_, err = utils.Run(exec.Command("kubectl", "wait", "--for=condition=Established", "crd", "--all", "--timeout=60s"))
	Expect(err).NotTo(HaveOccurred())
	applyTheInstall()
	createTheRegistryLogin()

	By("waiting until the aggregator finds both API servers available")
	for _, s := range apiServers {
		waitForTheAPIServices(s.apiServices, s.evidences)
	}
	startStandIns()
})

// hubsKubernetes is the oldest Kubernetes that the hub runs on: the install's admission policy, which records who wrote
// an Investigation or a Verdict, and vexplain-mcp's limited right to act for people come with it.
var hubsKubernetes = version.MustParseGeneric("1.36.0")

// requireTheHubsKubernetes fails before anything is built when the hub's cluster runs an older Kubernetes, whose
// API server serves neither, and the install would fail on the policy.
func requireTheHubsKubernetes(config *rest.Config) {
	info, err := discovery.NewDiscoveryClientForConfigOrDie(config).ServerVersion()
	Expect(err).NotTo(HaveOccurred())
	running, err := version.ParseGeneric(info.GitVersion)
	Expect(err).NotTo(HaveOccurred())
	Expect(running.AtLeast(hubsKubernetes)).To(BeTrue(), "the hub's kind cluster runs Kubernetes %s, and the hub needs "+
		"%s or later: delete the cluster, and let a kind of v0.32 or later create it again", info.GitVersion,
		hubsKubernetes)
}

// createTheRegistryLogin creates the login of the suite's registry in the hub's namespace, the scanner's, as an admin
// provides one, which test/e2e/offline names in the scanner's adminPullSecrets. The registry asks for none, so a scan
// never sends it, but every scan Job gets it in its Secret, as one of a registry that asks for a login does. Its
// password is drawn at run time, so that the repository holds no credential.
func createTheRegistryLogin() {
	auths, err := json.Marshal(map[string]any{"auths": map[string]any{
		"vexplain-e2e-registry:5000": map[string]string{"username": "e2e-puller", "password": rand.Text()},
	}})
	Expect(err).NotTo(HaveOccurred())
	login := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "e2e-registry-login", Namespace: hubNamespace},
		Type:       corev1.SecretTypeDockerConfigJson,
		Data:       map[string][]byte{corev1.DockerConfigJsonKey: auths},
	}
	Expect(client.IgnoreAlreadyExists(k8s.Create(context.Background(), login))).To(Succeed())
}

// applyTheInstall renders the suite's install with kustomize and applies it with kubectl: before the specs, and again
// where a spec has taken part of it away.
func applyTheInstall() { apply("test/e2e/config") }

// apply renders the kustomization in dir with kustomize, and applies it with kubectl, given args first, such as the
// kubeconfig of another cluster.
func apply(dir string, args ...string) {
	kustomize := os.Getenv("KUSTOMIZE")
	if kustomize == "" {
		kustomize = "bin/kustomize"
	}
	rendered, err := utils.RunStdout(exec.Command(kustomize, "build", dir))
	Expect(err).NotTo(HaveOccurred())
	cmd := exec.Command("kubectl", append(args, "apply", "-f", "-")...)
	cmd.Stdin = strings.NewReader(rendered)
	_, err = utils.Run(cmd)
	Expect(err).NotTo(HaveOccurred())
}

// pushedDigest finds the digest of a pushed manifest in the output of docker push.
var pushedDigest = regexp.MustCompile(`digest: (sha256:[0-9a-f]{64})`)

// pushImage pushes the image of reference to the registry, and returns the digest that the registry holds for it.
func pushImage(reference string) string {
	out, err := utils.Run(exec.Command("docker", "push", reference))
	Expect(err).NotTo(HaveOccurred(), "make setup-test-e2e starts the registry")
	found := pushedDigest.FindStringSubmatch(out)
	Expect(found).NotTo(BeNil(), "the output of docker push names no digest:\n%s", out)
	return found[1]
}

// AfterSuite checks the pods of the manager, the API servers, vexplain-mcp, vexplain-agent, the advisories server and
// the built-in collectors once every spec has run, in whatever order Ginkgo ran the containers.
var _ = AfterSuite(func() {
	if k8s == nil {
		return // BeforeSuite refused the cluster, which is never touched
	}
	stopStandIns()
	pods := []client.MatchingLabels{hubManagerPods, spokeManagerPods, spokeServer.pods, hubServer.pods, mcpPods, agentPods,
		advisoriesPods}
	for _, c := range builtInCollectors {
		if c != triageCollector {
			pods = append(pods, client.MatchingLabels{configcontroller.CollectorLabel: c})
		}
	}
	requireNoRestarts(pods...)
	// The triage collector stops whenever the subject kinds of the playbooks with a triage section change, and its
	// container starts again to declare the new ones: only a stop with an error counts.
	requireNoFailedRestarts(client.MatchingLabels{configcontroller.CollectorLabel: triageCollector})
})
