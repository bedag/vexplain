# The stage builder holds the modules and the source, and builds nothing. Each binary has a build stage of its own,
# and a final stage that holds it alone: make docker-build builds the targets manager, apiserver, mcp and agent, and
# the end-to-end suite the target aggregation-apiserver too. BuildKit builds only the stages that a target needs. The
# builds share the caches of BuildKit for modules and for compiled packages, with those of the other Dockerfiles too, so
# that each package compiles once.
FROM golang:1.26 AS builder

WORKDIR /workspace
# The binaries build in the workspace of go.work, as they build and are tested in development: the workspace holds the
# operator, the SDK, every collector and the advisories server, and picks one version of each module that they share.
# So the manifests of the workspace come first, with those of each module that it uses, and go mod download caches
# what the workspace needs before the source is copied, so that a change to the source doesn't download it again. A
# module that go.work lists and this doesn't copy fails the download.
COPY go.work go.work.sum go.mod go.sum ./
COPY sdk/go.mod sdk/go.sum sdk/
COPY collectors/config-secrets/go.mod collectors/config-secrets/go.sum collectors/config-secrets/
COPY collectors/network-reach/go.mod collectors/network-reach/go.sum collectors/network-reach/
COPY collectors/vulnerabilities/go.mod collectors/vulnerabilities/go.sum collectors/vulnerabilities/
COPY collectors/scanner/go.mod collectors/scanner/go.sum collectors/scanner/
COPY collectors/triage/go.mod collectors/triage/go.sum collectors/triage/
COPY collectors/workloads/go.mod collectors/workloads/go.sum collectors/workloads/
COPY mcpservers/advisories/go.mod mcpservers/advisories/go.sum mcpservers/advisories/
COPY templates/collector/go.mod templates/collector/go.sum templates/collector/
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go mod download

# Copy the Go source (relies on .dockerignore to filter)
COPY . .

# Build
# the GOARCH has no default value to allow the binary to be built according to the host where the command
# was called. For example, if we call make docker-build in a local env which has the Apple Silicon M1 SO
# the docker BUILDPLATFORM arg will be linux/arm64 when for Apple x86 it will be linux/amd64. Therefore,
# by leaving it empty we can ensure that the container and binary shipped on it will have the same platform.
FROM builder AS manager-build
ARG TARGETOS
ARG TARGETARCH
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} go build -o manager cmd/main.go

FROM builder AS aggregation-apiserver-build
ARG TARGETOS
ARG TARGETARCH
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} go build -o aggregation-apiserver \
    ./test/aggregation/apiserver

# The end-to-end suite's aggregated API server, which proves that the aggregation layer passes large objects.
FROM gcr.io/distroless/static:nonroot AS aggregation-apiserver
WORKDIR /
COPY --from=aggregation-apiserver-build /workspace/aggregation-apiserver .
USER 65532:65532

ENTRYPOINT ["/aggregation-apiserver"]

FROM builder AS apiserver-build
ARG TARGETOS
ARG TARGETARCH
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} go build -o apiserver ./cmd/apiserver

# vexplain's API servers, one image in two modes: --mode=spoke and --mode=hub.
FROM gcr.io/distroless/static:nonroot AS apiserver
WORKDIR /
COPY --from=apiserver-build /workspace/apiserver .
USER 65532:65532

ENTRYPOINT ["/apiserver"]

FROM builder AS mcp-build
ARG TARGETOS
ARG TARGETARCH
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} go build -o mcp ./cmd/mcp

# vexplain-mcp, the MCP server of the triage plane.
FROM gcr.io/distroless/static:nonroot AS mcp
WORKDIR /
COPY --from=mcp-build /workspace/mcp .
USER 65532:65532

ENTRYPOINT ["/mcp"]

FROM builder AS agent-build
ARG TARGETOS
ARG TARGETARCH
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} go build -o agent ./cmd/agent

# vexplain-agent, vexplain's runner of the triage plane.
FROM gcr.io/distroless/static:nonroot AS agent
WORKDIR /
COPY --from=agent-build /workspace/agent .
USER 65532:65532

ENTRYPOINT ["/agent"]

# Use distroless as minimal base image to package the binary
# Refer to https://github.com/GoogleContainerTools/distroless for more details
# The manager's stage comes last, so that a build without --target builds the manager, as it always has.
FROM gcr.io/distroless/static:nonroot AS manager
WORKDIR /
COPY --from=manager-build /workspace/manager .
USER 65532:65532

ENTRYPOINT ["/manager"]
