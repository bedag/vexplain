# Build the scanner collector, and the scan that its scan Jobs run, which are one binary. The build runs from the root
# of the repository, the context that `make docker-build` gives it: the collector's module replaces the SDK with the
# repository's directory sdk.
FROM golang:1.26 AS builder
ARG TARGETOS
ARG TARGETARCH
# VERSION is the version that the collector reports in GetInfo.
ARG VERSION=0.1.0

# The workspace lists every module of the repository, and the collector needs only its own and the SDK, which the
# replace line of its go.mod names.
ENV GOWORK=off

WORKDIR /workspace
# Copy the Go Modules manifests of the collector and of the SDK, and cache the dependencies before the source, so
# that a change to the source doesn't download them again.
COPY sdk/go.mod sdk/go.sum sdk/
COPY collectors/scanner/go.mod collectors/scanner/go.sum collectors/scanner/
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    cd collectors/scanner && go mod download

# Copy the Go source (relies on .dockerignore to filter)
COPY sdk/ sdk/
COPY collectors/scanner/ collectors/scanner/

# The GOARCH has no default value, so that the binary is built for the platform of the build.
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    cd collectors/scanner && CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} \
    go build -ldflags "-X main.version=${VERSION}" -o /workspace/scanner ./cmd

# A scan Job mounts its scratch volume at /work. The image has the directory too, owned by the user that the scanner
# runs as, so that a scan also runs without the volume.
RUN mkdir -p /out/work

# Syft's own image holds the binary of its release, for each architecture.
FROM ghcr.io/anchore/syft:v1.55.0@sha256:4cc92b64ca74ffca4c94d4c8fcc01f217731375300be14d0b6eeb2e82eaa110a AS syft

# Use distroless as the minimal base image to package the collector and Syft. The static image holds no shell and no
# package manager, and its nonroot tag runs as user 65532, the user that the scan Jobs run as. Refer to
# https://github.com/GoogleContainerTools/distroless.
FROM gcr.io/distroless/static:nonroot
WORKDIR /
COPY --from=builder /workspace/scanner /scanner
COPY --from=syft /syft /usr/local/bin/syft
COPY --from=builder --chown=65532:65532 /out/work /work
# vexplain runs the collector's container as non-root, with a read-only root filesystem and no capabilities, and so
# does the scan Job's container.
USER 65532:65532
# The collector API, with mutual TLS, and /healthz, /readyz and /metrics.
EXPOSE 9443 8081

# The collector's Deployment runs serve, the image's command, and a scan Job runs the subcommand scan, with its
# arguments in place of the command.
ENTRYPOINT ["/scanner"]
CMD ["serve"]
