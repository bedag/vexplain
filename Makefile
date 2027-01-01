# Image URL to use all building/pushing image targets
IMG ?= controller:latest
# The API servers are one image in two modes: --mode=spoke serves cluster.vexplain.bedag.ch, and --mode=hub
# fleet.vexplain.bedag.ch. It is the root Dockerfile's target apiserver.
APISERVER_IMG ?= apiserver:latest
# vexplain-mcp, the MCP server of the triage plane, is the root Dockerfile's target mcp.
MCP_IMG ?= mcp:latest
# vexplain-agent, vexplain's runner of the triage plane, is the root Dockerfile's target agent.
AGENT_IMG ?= agent:latest
# The advisories server, an MCP server of the triage plane, is a module and an image of its own, as a collector is.
ADVISORIES_IMG ?= advisories:latest
# Each built-in collector is an image of its own, which its Collector installs as its package, as it installs any
# other collector: the built-ins take the path that other collectors depend on. The scanner's image also runs its scan
# Jobs.
CONFIG_SECRETS_IMG ?= config-secrets:latest
NETWORK_REACH_IMG ?= network-reach:latest
SCANNER_IMG ?= scanner:latest
TRIAGE_IMG ?= triage:latest
VULNERABILITIES_IMG ?= vulnerabilities:latest
WORKLOADS_IMG ?= workloads:latest
# VULNERABILITIES_DB=true bakes the vulnerability database into the vulnerabilities image, as the build argument
# WITH_DB. A cluster whose pods have no internet, such as the kind cluster of the e2e tests, needs it. The image then
# weighs about 3.5 GB.
VULNERABILITIES_DB ?= false
# VERSION is the version that each built-in collector reports in GetInfo: docker-build gives it to their builds.
# vexplain stores a collector's evidence at its version, so a rebuilt collector replaces what the build before it
# delivered only under a new version. It is the commit that the images are built from, as git describe names it, and
# a working tree with changes builds as that commit with -dirty, whatever the changes. Where git names no commit, as
# without git or outside a checkout that git reads, it is empty, and docker-build stops until it is set.
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null)

# Get the currently used golang install path (in GOPATH/bin, unless GOBIN is set)
ifeq (,$(shell go env GOBIN))
GOBIN=$(shell go env GOPATH)/bin
else
GOBIN=$(shell go env GOBIN)
endif

# CONTAINER_TOOL defines the container tool to be used for building images.
# Be aware that the target commands are only tested with Docker which is
# scaffolded by default. However, you might want to replace it to use other
# tools. (i.e. podman)
CONTAINER_TOOL ?= docker

# Setting SHELL to bash allows bash commands to be executed by recipes.
# Options are set to exit when a recipe line exits non-zero or a piped command fails.
SHELL = /usr/bin/env bash -o pipefail
.SHELLFLAGS = -ec

.PHONY: all
all: build

##@ General

# The help target prints out all targets with their descriptions organized
# beneath their categories. The categories are represented by '##@' and the
# target descriptions by '##'. The awk command is responsible for reading the
# entire set of makefiles included in this invocation, looking for lines of the
# file as xyz: ## something, and then pretty-format the target and help. Then,
# if there's a line with ##@ something, that gets pretty-printed as a category.
# More info on the usage of ANSI control characters for terminal formatting:
# https://en.wikipedia.org/wiki/ANSI_escape_code#SGR_parameters
# More info on the awk command:
# http://linuxcommand.org/lc3_adv_awk.php

.PHONY: help
help: ## Display this help.
	@awk 'BEGIN {FS = ":.*##"; printf "\nUsage:\n  make \033[36m<target>\033[0m\n"} /^[a-zA-Z_0-9-]+:.*?##/ { printf "  \033[36m%-15s\033[0m %s\n", $$1, $$2 } /^##@/ { printf "\n\033[1m%s\033[0m\n", substr($$0, 5) } ' $(MAKEFILE_LIST)

##@ Development

# The operator is the module of the root. The SDK and, with them, the collectors are modules of their
# own, and so is the advisories server, which go.work lists next to it. SUBMODULES holds the
# directories of all of them but the operator, and the targets below run their commands in each. The
# operator's own commands stay as they were: they need more, such as envtest.
ROOT_MODULE = $(shell sed -n 's/^module //p' go.mod)
SUBMODULES = $(shell go list -m -f '{{if ne .Path "$(ROOT_MODULE)"}}{{.Dir}}{{end}}')

# controller-gen takes a list of packages separated by semicolons.
# The hub's access on a spoke has a role of its own too, which the manager doesn't hold: the hub reads a spoke with a
# ServiceAccount of its own there, and a spoke's manager needs none of that access.
HUB_ACCESS_PACKAGES = ./internal/remote/hubaccess
# So has the hub's access to its own cluster: the token of vexplain-hub there, which only the install that declares the
# hub's own Spoke grants the hub's manager, in config/rbac/own-token.
OWN_TOKEN_PACKAGES = ./internal/remote/owntoken
# And so has what one part of the hub's install needs in another's namespace, in config/rbac/triage-access: the hub's
# manager among the triage plane's servers, manager-triage, and vexplain-mcp in the hub's namespace, mcp-instructions.
TRIAGE_ACCESS_PACKAGES = ./internal/remote/triageaccess
# The API servers run with a ServiceAccount of their own, so their markers make their own role too, apiserver in
# config/apiserver/base, which the manager doesn't hold.
APISERVER_PACKAGES = ./internal/apiserver/...
# The controllers that only the hub runs make a role of their own, manager-hub in config/rbac/hub, which the installs
# that run the hub bind besides manager-role: a spoke's manager holds no right of the hub's controllers. The AgentProfile
# controller is one of them.
HUB_PACKAGES = ./internal/controller/hub/... ./internal/agent/profile
# vexplain-mcp runs with a ServiceAccount of its own too, so the markers of its binary and of the packages that only it
# runs make its own role, mcp in config/mcp, which the manager doesn't hold.
MCP_PACKAGES = ./cmd/mcp ./internal/agent/mcpserver ./internal/agent/gateway
# So does vexplain-agent: the markers of its binary, of the ModelConfig controller that it runs and of its runner make
# its own role, agent in config/agent, which the manager doesn't hold, so that no other part reads the model's key.
AGENT_PACKAGES = ./cmd/agent ./internal/agent/models ./internal/agent/runner
MANAGER_PACKAGES = $(shell go list ./... | grep -vxF "$$(go list $(HUB_ACCESS_PACKAGES) $(OWN_TOKEN_PACKAGES) $(TRIAGE_ACCESS_PACKAGES) $(APISERVER_PACKAGES) $(HUB_PACKAGES) $(MCP_PACKAGES) $(AGENT_PACKAGES))" | paste -sd ';' -)

.PHONY: manifests
manifests: controller-gen ## Generate WebhookConfiguration, ClusterRole and CustomResourceDefinition objects.
	"$(CONTROLLER_GEN)" rbac:roleName=manager-role crd webhook paths="$(MANAGER_PACKAGES)" \
		output:crd:artifacts:config=config/crd/bases
	"$(CONTROLLER_GEN)" rbac:roleName=manager-hub paths="$(shell go list $(HUB_PACKAGES) | paste -sd ';' -)" output:rbac:artifacts:config=config/rbac/hub
	"$(CONTROLLER_GEN)" rbac:roleName=hub-reader paths="$(HUB_ACCESS_PACKAGES)" output:rbac:artifacts:config=config/rbac/hub-access
	"$(CONTROLLER_GEN)" rbac:roleName=hub-own-token paths="$(OWN_TOKEN_PACKAGES)" output:rbac:artifacts:config=config/rbac/own-token
	"$(CONTROLLER_GEN)" rbac:roleName=manager-triage paths="$(TRIAGE_ACCESS_PACKAGES)" output:rbac:artifacts:config=config/rbac/triage-access
	"$(CONTROLLER_GEN)" rbac:roleName=apiserver paths="$(APISERVER_PACKAGES)" output:rbac:artifacts:config=config/apiserver/base
	"$(CONTROLLER_GEN)" rbac:roleName=mcp paths="$(shell go list $(MCP_PACKAGES) | paste -sd ';' -)" output:rbac:artifacts:config=config/mcp
	"$(CONTROLLER_GEN)" rbac:roleName=agent paths="$(shell go list $(AGENT_PACKAGES) | paste -sd ';' -)" output:rbac:artifacts:config=config/agent

.PHONY: generate
generate: controller-gen openapi-gen ## Generate the DeepCopy methods and the OpenAPI definitions of the API groups.
	"$(CONTROLLER_GEN)" object:headerFile="hack/boilerplate.go.txt" paths="./..."
	"$(OPENAPI_GEN)" --output-dir internal/apiserver/openapi --output-pkg $(ROOT_MODULE)/internal/apiserver/openapi \
		--output-file zz_generated.openapi.go --output-model-name-file zz_generated.model_name.go \
		--readonly-pkg k8s.io/apimachinery/pkg/apis/meta/v1 --readonly-pkg k8s.io/apimachinery/pkg/runtime --readonly-pkg k8s.io/apimachinery/pkg/version --go-header-file hack/boilerplate.go.txt --report-filename /dev/null \
		k8s.io/apimachinery/pkg/apis/meta/v1 k8s.io/apimachinery/pkg/runtime k8s.io/apimachinery/pkg/version \
		$(ROOT_MODULE)/api/cluster/v1beta1 $(ROOT_MODULE)/api/config/v1beta1 $(ROOT_MODULE)/api/fleet/v1alpha1 $(ROOT_MODULE)/api/fleet/v1beta1

.PHONY: fmt
fmt: ## Run go fmt against the code of every module.
	go fmt ./...
	@for dir in $(SUBMODULES); do (cd "$$dir" && go fmt ./...) || exit 1; done

.PHONY: vet
vet: ## Run go vet against code.
	go vet ./...

.PHONY: test
test: test-unit test-race test-modules ## Run tests.

# CI runs the parts of test side by side, each in a job of its own.
.PHONY: test-unit
test-unit: manifests generate fmt vet setup-envtest kustomize promtool ## Run the operator's tests.
	KUSTOMIZE="$(KUSTOMIZE)" PROMTOOL="$(PROMTOOL)" KUBEBUILDER_ASSETS="$(ENVTEST_ASSETS)" go test $$(go list ./... | grep -v /e2e) -coverprofile cover.out

# test-race runs the suites of the stores, of the engine, of the playbooks, of the catalog, of the hub controller, of the
# collectors' streams, operations and copier, and of the fleet view's rows a second time, under the race detector and
# three times over: their concurrency shows only under the race detector, and seldom in one run. The report builder's
# suite runs under the race detector once more, and only once: its tests start API servers in the process, which takes
# most of a minute, and its concurrency is one worker beside its watch and its drift check. So does the identity
# package's, whose token source is called from several goroutines and whose suite starts an API server. Three runs of
# the hub controller's suite or of the rows' under the race detector come close to go test's default 10 minutes on CI's
# runners or pass it, so that step has 30. It skips the rows' sweeps against a plain walk: each runs in one goroutine,
# where the race detector finds nothing, and test-unit runs them whole.
.PHONY: test-race
test-race: setup-envtest ## Run the suites whose concurrency matters again, under the race detector.
	go test -race -count=3 -timeout 30m -skip 'PlainWalk(Finds|Counts)$$' ./internal/apiserver/store/... ./internal/apiserver/sqlstore/ \
		./internal/apiserver/storage/ ./internal/engine/ ./internal/playbook/ ./internal/catalog/ ./internal/controller/hub/ \
		./internal/collector/streams/ ./internal/controller/hub/operations/ ./internal/controller/hub/copier/ \
		./internal/apiserver/fleet/rows/
	go test -race -count=1 ./internal/controller/hub/reports/ ./internal/agent/identity/

.PHONY: test-modules
test-modules: setup-envtest ## Run the tests of the SDK, the collectors and the advisories server.
	@for dir in $(SUBMODULES); do (cd "$$dir" && KUBEBUILDER_ASSETS="$(ENVTEST_ASSETS)" go test ./...) || exit 1; done

# test-postgres runs the SQL store's tests, and the API server's that run on both databases, against PostgreSQL: a
# throwaway server in a container, which it removes afterwards, failure included. A test server needs no durability,
# so it neither syncs nor waits for its log. Its default collation ignores punctuation, as libc's once did, so that a
# key column which doesn't compare bytes fails TestKeysSortAsBytes: the image's own, musl's, compares bytes anyway. The
# server is ready once it answers over TCP, which the image's first, temporary server doesn't serve.
POSTGRES_IMAGE ?= postgres:18-alpine
POSTGRES_TESTS = TestPostgres|TestKeysSortAsBytes|TestAWriteWhoseCommitFailsIsSettled|TestASelectorReadsOnlyTheRowsItSelects|TestTheLabelsTableHoldsTheLabelsOfEveryObject|TestA5MiBEvidenceRoundTrips|TestListsAndWatchesSelectByLabelAndName|TestTheServerRefusesWhatItsStrategyRefuses|TestAFindingsLabelFindsItsResults|TestRowsHoldWhatWasWrittenBefore
.PHONY: test-postgres
test-postgres: ## Run the SQL store's suite and the API server's tests against a throwaway PostgreSQL in docker
	@name=vexplain-test-postgres-$$$$; trap '$(CONTAINER_TOOL) rm -f "$$name" >/dev/null 2>&1' EXIT; \
	$(CONTAINER_TOOL) run -d --rm --name "$$name" -e POSTGRES_PASSWORD=test \
		-e POSTGRES_INITDB_ARGS='--locale-provider=icu --icu-locale=und-u-ka-shifted' -p 127.0.0.1::5432 \
		$(POSTGRES_IMAGE) -c fsync=off -c synchronous_commit=off >/dev/null; \
	port=$$($(CONTAINER_TOOL) port "$$name" 5432/tcp | sed 's/.*://'); \
	until $(CONTAINER_TOOL) exec "$$name" pg_isready -q -h 127.0.0.1 -U postgres; do \
		[ $$((tries += 1)) -lt 60 ] || { echo "PostgreSQL is not ready after 60 seconds" >&2; exit 1; }; sleep 1; \
	done; \
	VEXPLAIN_TEST_POSTGRES_DSN="postgres://postgres:test@127.0.0.1:$$port/postgres?sslmode=disable" \
		go test -race -count=3 -run '$(POSTGRES_TESTS)' ./internal/apiserver/sqlstore/ ./internal/apiserver/server/

# The e2e suite runs on two kind clusters, KIND_CLUSTER, the hub's, and KIND_REMOTE_CLUSTER, a remote cluster, beside
# a local registry, E2E_REGISTRY, which setup-test-e2e starts and cleanup-test-e2e removes, each cluster with its own
# kubeconfig. It builds the images of the manager, the API servers, vexplain-mcp, vexplain-agent, the advisories server
# and the built-in collectors, the vulnerabilities collector's with its database, since nothing in the clusters reaches
# the internet, and loads them into kind, but the scanner's, which it pushes to the registry with the images that its
# specs run. It installs the default install from test/e2e/config on the hub's cluster; the specs of remote spokes
# install config/spoke from test/e2e/config-b on the remote cluster, and join it to the hub with a Spoke. It runs the
# scenarios of the current phase.
# kubectl kuberc is disabled by default for test isolation; enable with:
# - KUBECTL_KUBERC=true
KIND_CLUSTER ?= vexplain-test-e2e
# The hub's pods reach the remote cluster's API server by the name of its node, kind putting both clusters on its
# Docker network, kind.
KIND_REMOTE_CLUSTER ?= $(KIND_CLUSTER)-b
# The e2e targets work on kubeconfigs of their own, so that a developer's ~/.kube/config is neither used nor
# changed (AGENTS.md). The other targets keep using the one of the shell. KUBECONFIG is the hub's cluster's, and the
# specs reach the remote cluster with E2E_REMOTE_KUBECONFIG.
E2E_KUBECONFIG ?= $(LOCALBIN)/kind-e2e.kubeconfig
# The remote cluster's kubeconfig follows E2E_KUBECONFIG, as kind-e2e-b.kubeconfig beside kind-e2e.kubeconfig, so that
# a second run that names its own E2E_KUBECONFIG never shares it.
E2E_REMOTE_KUBECONFIG ?= $(basename $(E2E_KUBECONFIG))-b$(suffix $(E2E_KUBECONFIG))
setup-test-e2e test-e2e cleanup-test-e2e: export KUBECONFIG = $(E2E_KUBECONFIG)
# The local registry of the e2e clusters follows https://kind.sigs.k8s.io/docs/user/local-registry/. It listens on
# localhost:5001, which test/e2e/e2e_suite_test.go, test/e2e/config and test/e2e/offline use as well. Its name is not
# kind's default, so that cleanup can only remove the registry that this setup made.
E2E_REGISTRY ?= vexplain-e2e-registry
E2E_REGISTRY_PORT ?= 5001
E2E_REGISTRY_IMAGE ?= registry:3.1.2@sha256:d4032d4cc323c1731c707931ecada07a53076eac38e3b61ae57533f170f2c6c3
# E2E_KIND_CONFIG is the kind config of the clusters that e2e-cluster creates.
E2E_KIND_CONFIG ?= test/e2e/kind-config.yaml

# e2e-cluster creates the kind cluster of the name $(1) with the kubeconfig $(2), or writes its kubeconfig when it
# exists, and has its nodes pull localhost:$(E2E_REGISTRY_PORT) from the registry container, which they reach by its
# name on the kind network. kind copies the proxy variables of the shell that creates the cluster into its nodes, where
# a proxy on localhost would be the node itself. Nothing in the e2e clusters needs the internet, so they get none.
define e2e-cluster
@if $(KIND) get clusters | grep -qx "$(1)"; then \
	echo "Kind cluster '$(1)' already exists. Skipping creation."; \
	$(KIND) export kubeconfig --name $(1) --kubeconfig $(2); \
else \
	echo "Creating Kind cluster '$(1)'..."; \
	env -u HTTP_PROXY -u HTTPS_PROXY -u NO_PROXY -u http_proxy -u https_proxy -u no_proxy \
		$(KIND) create cluster --name $(1) --config $(E2E_KIND_CONFIG) --kubeconfig $(2) --wait 120s; \
fi
@for node in $$($(KIND) get nodes --name $(1)); do \
	$(CONTAINER_TOOL) exec $$node mkdir -p /etc/containerd/certs.d/localhost:$(E2E_REGISTRY_PORT); \
	printf '[host."http://%s:5000"]\n' $(E2E_REGISTRY) | \
		$(CONTAINER_TOOL) exec -i $$node tee /etc/containerd/certs.d/localhost:$(E2E_REGISTRY_PORT)/hosts.toml >/dev/null; \
done
endef

.PHONY: e2e-hub-cluster e2e-remote-cluster
e2e-hub-cluster:
	$(call e2e-cluster,$(KIND_CLUSTER),$(E2E_KUBECONFIG))
e2e-remote-cluster:
	$(call e2e-cluster,$(KIND_REMOTE_CLUSTER),$(E2E_REMOTE_KUBECONFIG))

# setup-test-e2e starts the local registry, and creates the kind clusters KIND_CLUSTER and KIND_REMOTE_CLUSTER with
# their kubeconfigs, E2E_KUBECONFIG and E2E_REMOTE_KUBECONFIG.
.PHONY: setup-test-e2e
setup-test-e2e: ## Set up the Kind clusters and the local registry for e2e tests if they do not exist
	@command -v $(KIND) >/dev/null 2>&1 || { \
		echo "Kind is not installed. Please install Kind manually."; \
		exit 1; \
	}
	@if ! $(CONTAINER_TOOL) container inspect $(E2E_REGISTRY) >/dev/null 2>&1; then \
		echo "Starting the local registry '$(E2E_REGISTRY)' on localhost:$(E2E_REGISTRY_PORT)..."; \
		$(CONTAINER_TOOL) run -d -p 127.0.0.1:$(E2E_REGISTRY_PORT):5000 --network bridge \
			--name $(E2E_REGISTRY) $(E2E_REGISTRY_IMAGE) >/dev/null; \
	elif [ "$$($(CONTAINER_TOOL) container inspect -f '{{.State.Running}}' $(E2E_REGISTRY))" != true ]; then \
		$(CONTAINER_TOOL) start $(E2E_REGISTRY) >/dev/null; \
	fi
	@$(MAKE) -j2 e2e-hub-cluster e2e-remote-cluster
	@if [ "$$($(CONTAINER_TOOL) container inspect -f '{{json .NetworkSettings.Networks.kind}}' $(E2E_REGISTRY))" = null ]; then \
		$(CONTAINER_TOOL) network connect kind $(E2E_REGISTRY); \
	fi

# E2E_LABELS picks the specs to run by their Ginkgo labels, as CI does to run parts of the suite side by side; without
# it every spec runs. A filter that matches no spec fails.
E2E_LABELS ?=
# E2E_SPOKE_CHECKOUT is a checkout of an earlier version, whose spoke's part the specs of remote spokes install on the
# remote cluster, and upgrade to this checkout's while the hub reads it. Empty is this checkout, without an upgrade.
E2E_SPOKE_CHECKOUT ?=
.PHONY: test-e2e
test-e2e: setup-test-e2e manifests generate kustomize ## Run the e2e tests. Expected an isolated environment using Kind.
	KIND=$(KIND) KIND_CLUSTER=$(KIND_CLUSTER) KIND_REMOTE_CLUSTER=$(KIND_REMOTE_CLUSTER) \
		E2E_REMOTE_KUBECONFIG=$(E2E_REMOTE_KUBECONFIG) E2E_SPOKE_CHECKOUT="$(E2E_SPOKE_CHECKOUT)" \
		KUSTOMIZE="$(KUSTOMIZE)" \
		go test -tags=e2e ./test/e2e/ -v -ginkgo.v -ginkgo.label-filter='$(E2E_LABELS)' -ginkgo.fail-on-empty \
		-ginkgo.timeout 110m -timeout 120m
	$(MAKE) cleanup-test-e2e

# cleanup-test-e2e removes the registry once both clusters are gone.
.PHONY: cleanup-test-e2e
cleanup-test-e2e: ## Tear down the Kind clusters of the e2e tests, their kubeconfigs, and the local registry
	@$(KIND) delete cluster --name $(KIND_CLUSTER) --kubeconfig $(E2E_KUBECONFIG)
	@$(KIND) delete cluster --name $(KIND_REMOTE_CLUSTER) --kubeconfig $(E2E_REMOTE_KUBECONFIG)
	@if $(CONTAINER_TOOL) container inspect $(E2E_REGISTRY) >/dev/null 2>&1; then \
		$(CONTAINER_TOOL) rm -f -v $(E2E_REGISTRY) >/dev/null; \
	fi
	@rm -f $(E2E_KUBECONFIG) $(E2E_REMOTE_KUBECONFIG)

.PHONY: lint
lint: check-comments golangci-lint ## Run golangci-lint linter and the comment check
	"$(GOLANGCI_LINT)" run
	@for dir in $(SUBMODULES); do (cd "$$dir" && "$(GOLANGCI_LINT)" run) || exit 1; done

# A comment states its reason itself. This fails on one that cites a decision by its number, since the
# records are rewritten until V1; the link belongs in the commit or the pull request. See the script.
.PHONY: check-comments
check-comments: ## Check that no Go comment cites a decision by its number
	hack/check-comments.sh

.PHONY: lint-fix
lint-fix: golangci-lint ## Run golangci-lint linter and perform fixes
	"$(GOLANGCI_LINT)" run --fix
	@for dir in $(SUBMODULES); do (cd "$$dir" && "$(GOLANGCI_LINT)" run --fix) || exit 1; done

.PHONY: lint-config
lint-config: golangci-lint ## Verify golangci-lint linter configuration
	"$(GOLANGCI_LINT)" config verify

##@ Collector API

# The collector API's Go code is generated from sdk/proto, committed under sdk/api, and checked in CI.
# buf finds the two plugins through PATH, and the Makefile pins them like the other tools.
.PHONY: proto
proto: buf protoc-gen-go protoc-gen-go-grpc ## Generate the Go code of the collector API (sdk/api) from sdk/proto.
	cd sdk && PATH="$(LOCALBIN):$$PATH" "$(BUF)" generate

# The check generates into a temporary directory and compares, so that it also fails for code that
# `make proto` made and that isn't committed yet, and for generated files that no proto makes any more.
# The tests that sit next to the generated code are not compared.
.PHONY: proto-check
proto-check: buf protoc-gen-go protoc-gen-go-grpc ## Fail when sdk/api is not what sdk/proto generates.
	@set -e; tmp="$$(mktemp -d)"; trap 'rm -rf "$$tmp"' EXIT; \
	(cd sdk && PATH="$(LOCALBIN):$$PATH" "$(BUF)" generate --output "$$tmp"); \
	diff -ru -x '*_test.go' sdk/api "$$tmp/api" || { \
		echo "sdk/api is not what sdk/proto generates. Run 'make proto', and commit the result." >&2; \
		exit 1; \
	}

##@ Build

.PHONY: build
build: manifests generate fmt vet ## Build the manager, the API server, vexplain-mcp and vexplain-agent.
	go build -o bin/manager cmd/main.go
	go build -o bin/apiserver ./cmd/apiserver
	go build -o bin/mcp ./cmd/mcp
	go build -o bin/agent ./cmd/agent

.PHONY: run
run: manifests generate fmt vet ## Run a controller from your host.
	go run ./cmd/main.go

# If you wish to build the manager image targeting other platforms you can use the --platform flag.
# (i.e. docker build --platform linux/arm64). However, you must enable docker buildKit for it.
# More info: https://docs.docker.com/develop/develop-images/build_enhancements/
# A collector's image builds from the root of the repository, since the collector's module replaces the SDK with
# the directory sdk. Each collector reports VERSION as its version, and so does the advisories server, whose image
# builds as a collector's does. The images of the manager, the API server, vexplain-mcp and vexplain-agent are targets
# of the root Dockerfile.
#
# Each image has a target of its own, so that make -j builds them side by side.
IMAGES = manager apiserver mcp agent advisories vulnerabilities scanner triage workloads network-reach config-secrets
.PHONY: docker-build
docker-build: $(addprefix docker-build-,$(IMAGES)) ## Build docker images with the manager, the API server, vexplain-mcp, vexplain-agent, the advisories server and every built-in collector.

.PHONY: $(addprefix docker-build-,$(IMAGES))
$(addprefix docker-build-,$(IMAGES)): check-version
docker-build-manager:
	$(CONTAINER_TOOL) build --target manager -t ${IMG} .
docker-build-apiserver:
	$(CONTAINER_TOOL) build --target apiserver -t ${APISERVER_IMG} .
docker-build-mcp:
	$(CONTAINER_TOOL) build --target mcp -t ${MCP_IMG} .
docker-build-agent:
	$(CONTAINER_TOOL) build --target agent -t ${AGENT_IMG} .
docker-build-advisories:
	$(CONTAINER_TOOL) build -f mcpservers/advisories/Dockerfile --build-arg VERSION=${VERSION} -t ${ADVISORIES_IMG} .
docker-build-vulnerabilities:
	$(CONTAINER_TOOL) build -f collectors/vulnerabilities/Dockerfile --build-arg VERSION=${VERSION} \
		--build-arg WITH_DB=${VULNERABILITIES_DB} -t ${VULNERABILITIES_IMG} .
docker-build-scanner:
	$(CONTAINER_TOOL) build -f collectors/scanner/Dockerfile --build-arg VERSION=${VERSION} -t ${SCANNER_IMG} .
docker-build-triage:
	$(CONTAINER_TOOL) build -f collectors/triage/Dockerfile --build-arg VERSION=${VERSION} -t ${TRIAGE_IMG} .
docker-build-workloads:
	$(CONTAINER_TOOL) build -f collectors/workloads/Dockerfile --build-arg VERSION=${VERSION} -t ${WORKLOADS_IMG} .
docker-build-network-reach:
	$(CONTAINER_TOOL) build -f collectors/network-reach/Dockerfile --build-arg VERSION=${VERSION} -t ${NETWORK_REACH_IMG} .
docker-build-config-secrets:
	$(CONTAINER_TOOL) build -f collectors/config-secrets/Dockerfile --build-arg VERSION=${VERSION} -t ${CONFIG_SECRETS_IMG} .

# check-version stops a build of the collectors' images before it starts when VERSION is empty. An empty build argument
# overrides the Dockerfiles' default, and the operator refuses a collector whose GetInfo gives no version, but only once
# it is deployed. No fixed version stands in for it: the operator tells from a collector's version whether its evidence
# is current, and would take every rebuild for the build before it.
.PHONY: check-version
check-version:
	@if [ -z "${VERSION}" ]; then \
		echo "VERSION is empty. The collectors report it as their version, and git describe gives it only in a" \
			"git checkout: set it, as in: make docker-build VERSION=1.2.3" >&2; \
		exit 1; \
	fi

.PHONY: docker-push
docker-push: ## Push docker images with the manager, the API server, vexplain-mcp, vexplain-agent, the advisories server and every built-in collector.
	$(CONTAINER_TOOL) push ${IMG}
	$(CONTAINER_TOOL) push ${APISERVER_IMG}
	$(CONTAINER_TOOL) push ${MCP_IMG}
	$(CONTAINER_TOOL) push ${AGENT_IMG}
	$(CONTAINER_TOOL) push ${ADVISORIES_IMG}
	$(CONTAINER_TOOL) push ${VULNERABILITIES_IMG}
	$(CONTAINER_TOOL) push ${SCANNER_IMG}
	$(CONTAINER_TOOL) push ${TRIAGE_IMG}
	$(CONTAINER_TOOL) push ${WORKLOADS_IMG}
	$(CONTAINER_TOOL) push ${NETWORK_REACH_IMG}
	$(CONTAINER_TOOL) push ${CONFIG_SECRETS_IMG}

# PLATFORMS defines the target platforms for the manager image be built to provide support to multiple
# architectures. (i.e. make docker-buildx IMG=myregistry/mypoperator:0.0.1). To use this option you need to:
# - be able to use docker buildx. More info: https://docs.docker.com/build/buildx/
# - have enabled BuildKit. More info: https://docs.docker.com/develop/develop-images/build_enhancements/
# - be able to push the image to your registry (i.e. if you do not set a valid value via IMG=<myregistry/image:<tag>> then the export will fail)
# To adequately provide solutions that are compatible with multiple platforms, you should consider using this option.
PLATFORMS ?= linux/arm64,linux/amd64,linux/s390x,linux/ppc64le
.PHONY: docker-buildx
docker-buildx: ## Build and push docker image for the manager for cross-platform support
	# copy existing Dockerfile and insert --platform=${BUILDPLATFORM} into Dockerfile.cross, and preserve the original Dockerfile
	sed -e '1 s/\(^FROM\)/FROM --platform=\$$\{BUILDPLATFORM\}/; t' -e ' 1,// s//FROM --platform=\$$\{BUILDPLATFORM\}/' Dockerfile > Dockerfile.cross
	- $(CONTAINER_TOOL) buildx create --name vexplain-builder
	$(CONTAINER_TOOL) buildx use vexplain-builder
	- $(CONTAINER_TOOL) buildx build --push --platform=$(PLATFORMS) --target manager --tag ${IMG} -f Dockerfile.cross .
	- $(CONTAINER_TOOL) buildx rm vexplain-builder
	rm Dockerfile.cross

# set-images points the manifests at the images: the manager's, the API server's, vexplain-mcp's, vexplain-agent's, the
# advisories server's, and the package of each built-in collector, which its Collector names. It edits the
# kustomization.yaml of config/manager, config/apiserver/base, config/mcp, config/agent, config/advisories and
# config/collectors in place, as kubebuilder's deploy always has. Don't commit the edit.
define set-images
cd config/manager && "$(KUSTOMIZE)" edit set image controller=${IMG}
cd config/apiserver/base && "$(KUSTOMIZE)" edit set image apiserver=${APISERVER_IMG}
cd config/mcp && "$(KUSTOMIZE)" edit set image mcp=${MCP_IMG}
cd config/agent && "$(KUSTOMIZE)" edit set image agent=${AGENT_IMG}
cd config/advisories && "$(KUSTOMIZE)" edit set image advisories=${ADVISORIES_IMG}
cd config/collectors && "$(KUSTOMIZE)" edit set image workloads=${WORKLOADS_IMG} scanner=${SCANNER_IMG} \
	vulnerabilities=${VULNERABILITIES_IMG} network-reach=${NETWORK_REACH_IMG} config-secrets=${CONFIG_SECRETS_IMG} \
	triage=${TRIAGE_IMG}
endef

.PHONY: build-installer
build-installer: manifests generate kustomize ## Generate install.yaml (CRDs and deployment), monitoring.yaml (for a Prometheus Operator) and the dashboards for Grafana.
	mkdir -p dist
	$(set-images)
	"$(KUSTOMIZE)" build config/default > dist/install.yaml
	"$(KUSTOMIZE)" build config/monitoring > dist/monitoring.yaml
	mkdir -p dist/grafana && cp config/grafana/*.json dist/grafana/

##@ Deployment

ifndef ignore-not-found
  ignore-not-found = false
endif

.PHONY: install
install: manifests kustomize ## Install CRDs into the K8s cluster specified in ~/.kube/config.
	@out="$$( "$(KUSTOMIZE)" build config/crd 2>/dev/null || true )"; \
	if [ -n "$$out" ]; then echo "$$out" | "$(KUBECTL)" apply -f -; else echo "No CRDs to install; skipping."; fi

.PHONY: uninstall
uninstall: manifests kustomize ## Uninstall CRDs from the K8s cluster specified in ~/.kube/config. Call with ignore-not-found=true to ignore resource not found errors during deletion.
	@out="$$( "$(KUSTOMIZE)" build config/crd 2>/dev/null || true )"; \
	if [ -n "$$out" ]; then echo "$$out" | "$(KUBECTL)" delete --ignore-not-found=$(ignore-not-found) -f -; else echo "No CRDs to delete; skipping."; fi

# DEPLOY_CONFIG is the kustomization that deploy and undeploy build.
DEPLOY_CONFIG ?= config/default

.PHONY: deploy
deploy: manifests kustomize ## Deploy the controller to the K8s cluster specified in ~/.kube/config.
	$(set-images)
	"$(KUSTOMIZE)" build $(DEPLOY_CONFIG) | "$(KUBECTL)" apply -f -

# undeploy deletes the Investigations and then the Assessments first, while the hub's manager and API server run: each
# keeps the manager's finalizer until the manager has withdrawn its queued cases or deleted its entries in the ledger.
# One left behind would hold the deletion of its CRD, and the next install would lose that CRD. An Investigation can
# make Assessments, so it goes before them. A cluster without the hub has none of either.
#
# The Spokes go next, while the hub's manager and both API servers run: a Spoke keeps the hub's finalizer until the hub
# has cleaned up after it, which needs them.
#
# The Collectors go next, while the managers and the API servers run: each keeps its manager's finalizer until the
# manager has deleted its TLS Secret and its records, which it deletes through its API server, and deleting the rest
# deletes the managers' namespaces, and with them the managers, first. A Collector left behind would hold the deletion
# of its CRD for ever. When a delete fails, as without the CRD, or takes longer than the timeout, as when a manager
# doesn't run, the delete of the rest goes ahead, and waits for what is left.
#
# The APIServices go after the Collectors, and before the rest: while one names a server that is gone, discovery fails,
# and the deletion of every namespace waits, the install's own included.
.PHONY: undeploy
undeploy: kustomize ## Undeploy the controller from the K8s cluster specified in ~/.kube/config. Call with ignore-not-found=true to ignore resource not found errors during deletion.
	-"$(KUBECTL)" delete investigations.triage.vexplain.bedag.ch --all --all-namespaces --ignore-not-found --timeout=2m
	-"$(KUBECTL)" delete assessments.triage.vexplain.bedag.ch --all --ignore-not-found --timeout=2m
	-"$(KUBECTL)" delete spokes.config.vexplain.bedag.ch --all --ignore-not-found --timeout=2m
	-"$(KUBECTL)" delete collectors.config.vexplain.bedag.ch --all --ignore-not-found --timeout=2m
	-"$(KUBECTL)" delete apiservices.apiregistration.k8s.io v1beta1.cluster.vexplain.bedag.ch v1alpha1.fleet.vexplain.bedag.ch v1beta1.fleet.vexplain.bedag.ch --ignore-not-found
	"$(KUSTOMIZE)" build $(DEPLOY_CONFIG) | "$(KUBECTL)" delete --ignore-not-found=$(ignore-not-found) -f -

##@ Dependencies

## Location to install dependencies to
LOCALBIN ?= $(shell pwd)/bin
$(LOCALBIN):
	mkdir -p "$(LOCALBIN)"

## Tool Binaries
KUBECTL ?= kubectl
KIND ?= kind
KUSTOMIZE ?= $(LOCALBIN)/kustomize
PROMTOOL ?= $(LOCALBIN)/promtool
CONTROLLER_GEN ?= $(LOCALBIN)/controller-gen
OPENAPI_GEN ?= $(LOCALBIN)/openapi-gen
ENVTEST ?= $(LOCALBIN)/setup-envtest
GOLANGCI_LINT = $(LOCALBIN)/golangci-lint
BUF ?= $(LOCALBIN)/buf
PROTOC_GEN_GO ?= $(LOCALBIN)/protoc-gen-go
PROTOC_GEN_GO_GRPC ?= $(LOCALBIN)/protoc-gen-go-grpc

## Tool Versions
KUSTOMIZE_VERSION ?= v5.8.1
# v0.317.0 and later need a newer Go than go.mod's, and go install refuses v0.310.0 to v0.315.1, whose go.mod has
# replace directives.
PROMTOOL_VERSION ?= v0.316.0
CONTROLLER_TOOLS_VERSION ?= v0.21.0
# CI builds the tools with the Go version of go.mod and GOTOOLCHAIN=local, so each must build with that version:
# buf v1.73.0 and later need Go 1.26.7.
BUF_VERSION ?= v1.72.0
# The generated code needs at least this version of google.golang.org/protobuf, which sdk/go.mod requires.
PROTOC_GEN_GO_VERSION ?= v1.36.12
PROTOC_GEN_GO_GRPC_VERSION ?= v1.6.2

#ENVTEST_VERSION is the controller-runtime version to use for setup-envtest, derived from go.mod
ENVTEST_VERSION ?= $(shell v='$(call gomodver,sigs.k8s.io/controller-runtime)'; \
  [ -n "$$v" ] || { echo "Set ENVTEST_VERSION manually (controller-runtime replace has no tag)" >&2; exit 1; }; \
  printf '%s\n' "$$v")

# ENVTEST_ASSETS is the directory of the ENVTEST binaries, which the tests of every module get as
# KUBEBUILDER_ASSETS: the operator's, and those of the SDK, whose conformance suite starts an API server for its
# presence check. Expanding it needs setup-envtest, which `make test` runs first.
ENVTEST_ASSETS = $(shell "$(ENVTEST)" use $(ENVTEST_K8S_VERSION) --bin-dir "$(LOCALBIN)" -p path)

#ENVTEST_K8S_VERSION is the version of Kubernetes to use for setting up ENVTEST binaries (i.e. 1.31)
ENVTEST_K8S_VERSION ?= $(shell v='$(call gomodver,k8s.io/api)'; \
  [ -n "$$v" ] || { echo "Set ENVTEST_K8S_VERSION manually (k8s.io/api replace has no tag)" >&2; exit 1; }; \
  printf '%s\n' "$$v" | sed -E 's/^v?[0-9]+\.([0-9]+).*/1.\1/')

GOLANGCI_LINT_VERSION ?= v2.12.2
.PHONY: kustomize
kustomize: $(KUSTOMIZE) ## Download kustomize locally if necessary.
$(KUSTOMIZE): $(LOCALBIN)
	$(call go-install-tool,$(KUSTOMIZE),sigs.k8s.io/kustomize/kustomize/v5,$(KUSTOMIZE_VERSION))

.PHONY: promtool
promtool: $(PROMTOOL) ## Download promtool locally if necessary.
$(PROMTOOL): $(LOCALBIN)
	$(call go-install-tool,$(PROMTOOL),github.com/prometheus/prometheus/cmd/promtool,$(PROMTOOL_VERSION))

# The generator matches the library that its code calls.
OPENAPI_GEN_VERSION ?= $(call gomodver,k8s.io/kube-openapi)
.PHONY: openapi-gen
openapi-gen: $(OPENAPI_GEN) ## Download openapi-gen locally if necessary.
$(OPENAPI_GEN): $(LOCALBIN)
	$(call go-install-tool,$(OPENAPI_GEN),k8s.io/kube-openapi/cmd/openapi-gen,$(OPENAPI_GEN_VERSION))

.PHONY: controller-gen
controller-gen: $(CONTROLLER_GEN) ## Download controller-gen locally if necessary.
$(CONTROLLER_GEN): $(LOCALBIN)
	$(call go-install-tool,$(CONTROLLER_GEN),sigs.k8s.io/controller-tools/cmd/controller-gen,$(CONTROLLER_TOOLS_VERSION))

.PHONY: buf
buf: $(BUF) ## Download buf locally if necessary.
$(BUF): $(LOCALBIN)
	$(call go-install-tool,$(BUF),github.com/bufbuild/buf/cmd/buf,$(BUF_VERSION))

.PHONY: protoc-gen-go
protoc-gen-go: $(PROTOC_GEN_GO) ## Download protoc-gen-go locally if necessary.
$(PROTOC_GEN_GO): $(LOCALBIN)
	$(call go-install-tool,$(PROTOC_GEN_GO),google.golang.org/protobuf/cmd/protoc-gen-go,$(PROTOC_GEN_GO_VERSION))

.PHONY: protoc-gen-go-grpc
protoc-gen-go-grpc: $(PROTOC_GEN_GO_GRPC) ## Download protoc-gen-go-grpc locally if necessary.
$(PROTOC_GEN_GO_GRPC): $(LOCALBIN)
	$(call go-install-tool,$(PROTOC_GEN_GO_GRPC),google.golang.org/grpc/cmd/protoc-gen-go-grpc,$(PROTOC_GEN_GO_GRPC_VERSION))

.PHONY: setup-envtest
setup-envtest: envtest ## Download the binaries required for ENVTEST in the local bin directory.
	@echo "Setting up envtest binaries for Kubernetes version $(ENVTEST_K8S_VERSION)..."
	@"$(ENVTEST)" use $(ENVTEST_K8S_VERSION) --bin-dir "$(LOCALBIN)" -p path || { \
		echo "Error: Failed to set up envtest binaries for version $(ENVTEST_K8S_VERSION)."; \
		exit 1; \
	}

.PHONY: envtest
envtest: $(ENVTEST) ## Download setup-envtest locally if necessary.
$(ENVTEST): $(LOCALBIN)
	$(call go-install-tool,$(ENVTEST),sigs.k8s.io/controller-runtime/tools/setup-envtest,$(ENVTEST_VERSION))

.PHONY: golangci-lint
golangci-lint: $(GOLANGCI_LINT) ## Download golangci-lint locally if necessary.
$(GOLANGCI_LINT): $(LOCALBIN)
	$(call go-install-tool,$(GOLANGCI_LINT),github.com/golangci/golangci-lint/v2/cmd/golangci-lint,$(GOLANGCI_LINT_VERSION))
	@test -f .custom-gcl.yml && { \
		echo "Building custom golangci-lint with plugins..." && \
		$(GOLANGCI_LINT) custom --destination $(LOCALBIN) --name golangci-lint-custom && \
		mv -f $(LOCALBIN)/golangci-lint-custom $(GOLANGCI_LINT); \
	} || true

# go-install-tool will 'go install' any package with custom target and name of binary, if it doesn't exist
# $1 - target path with name of binary
# $2 - package url which can be installed
# $3 - specific version of package
define go-install-tool
@[ -f "$(1)-$(3)" ] && [ "$$(readlink -- "$(1)" 2>/dev/null)" = "$(1)-$(3)" ] || { \
set -e; \
package=$(2)@$(3) ;\
echo "Downloading $${package}" ;\
rm -f "$(1)" ;\
GOBIN="$(LOCALBIN)" go install $${package} ;\
mv "$(LOCALBIN)/$$(basename "$(1)")" "$(1)-$(3)" ;\
} ;\
ln -sf "$$(realpath "$(1)-$(3)")" "$(1)"
endef

define gomodver
$(shell go list -m -f '{{if .Replace}}{{.Replace.Version}}{{else}}{{.Version}}{{end}}' $(1) 2>/dev/null)
endef
