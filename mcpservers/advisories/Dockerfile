# Build the advisories server. The build runs from the root of the repository, the context that `make docker-build`
# gives it, as a collector's does: the server's module replaces the SDK with the repository's directory sdk.
FROM golang:1.26 AS builder
ARG TARGETOS
ARG TARGETARCH
# VERSION is the version that the server names to its callers, and to the hosts that it fetches from.
ARG VERSION=0.1.0

# The workspace lists every module of the repository, and the server needs only its own and the SDK, which the
# replace line of its go.mod names.
ENV GOWORK=off

WORKDIR /workspace
# Copy the Go Modules manifests of the server and of the SDK, and cache the dependencies before the source, so that a
# change to the source doesn't download them again.
COPY sdk/go.mod sdk/go.sum sdk/
COPY mcpservers/advisories/go.mod mcpservers/advisories/go.sum mcpservers/advisories/
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    cd mcpservers/advisories && go mod download

# Copy the Go source (relies on .dockerignore to filter)
COPY sdk/ sdk/
COPY mcpservers/advisories/ mcpservers/advisories/

# The GOARCH has no default value, so that the binary is built for the platform of the build.
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    cd mcpservers/advisories && CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} \
    go build -ldflags "-X main.version=${VERSION}" -o /workspace/advisories .

# Use distroless as the minimal base image to package the server. The static image holds no shell and no package
# manager, and the roots that the server checks the advisory hosts' certificates against. Its nonroot tag runs as user
# 65532. Refer to https://github.com/GoogleContainerTools/distroless.
FROM gcr.io/distroless/static:nonroot
WORKDIR /
COPY --from=builder /workspace/advisories /advisories
# vexplain runs the container as non-root, with a read-only root filesystem and no capabilities: the server writes
# nothing.
USER 65532:65532
# /mcp and /healthz, over HTTPS.
EXPOSE 8443

ENTRYPOINT ["/advisories"]
