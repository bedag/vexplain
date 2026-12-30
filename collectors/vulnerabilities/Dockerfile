ARG GRYPE_IMAGE=ghcr.io/anchore/grype:v0.121.0@sha256:621d56d1d68106b787022c81546f7e0a36202a25d1239f0c20195fab8c16f7ea

# Build the vulnerabilities collector. The build runs from the root of the repository, the context that `make docker-build`
# gives it: the collector's module replaces the SDK with the repository's directory sdk.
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
COPY collectors/vulnerabilities/go.mod collectors/vulnerabilities/go.sum collectors/vulnerabilities/
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    cd collectors/vulnerabilities && go mod download

# Copy the Go source (relies on .dockerignore to filter)
COPY sdk/ sdk/
COPY collectors/vulnerabilities/ collectors/vulnerabilities/

# The GOARCH has no default value, so that the binary is built for the platform of the build.
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    cd collectors/vulnerabilities && CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} \
    go build -ldflags "-X main.version=${VERSION}" -o /workspace/vulnerabilities ./cmd

# The Collector's runtime config mounts a volume at /db, which is where the vulnerabilities collector keeps its database. The image has
# the directory too, owned by the user that the vulnerabilities collector runs as, so that a plain `docker run` can seed it from
# /opt/grype-db.
RUN mkdir -p /out/db

# Grype's own image holds the binary of its release, for each architecture.
FROM ${GRYPE_IMAGE} AS grype

FROM --platform=$BUILDPLATFORM ${GRYPE_IMAGE} AS grype-of-the-build

# With --build-arg WITH_DB=true the stage downloads the vulnerability database, into /opt/grype-db,
# for a cluster whose pods have no internet, such as kind. It is not /db, because the volume that the
# Deployment mounts there would hide it: the vulnerabilities collector copies it to /db at start, when the Collector's setting
# seedDatabase names it. Docker caches the layer, so a rebuild of the same inputs keeps the database of the first
# build. Use --no-cache for a newer one.
#
# The database is the same for every architecture, so this stage runs on the build platform, and a
# cross-build needs no emulation.
FROM --platform=$BUILDPLATFORM golang:1.26 AS grype-db
ARG WITH_DB=false
RUN --mount=from=grype-of-the-build,source=/grype,target=/grype \
    mkdir -p /opt/grype-db; \
    if [ "${WITH_DB}" = true ]; then \
      GRYPE_CHECK_FOR_APP_UPDATE=false GRYPE_DB_CACHE_DIR=/opt/grype-db /grype db update; \
    fi

# Use distroless as the minimal base image to package the collector and Grype
# Refer to https://github.com/GoogleContainerTools/distroless for more details
FROM gcr.io/distroless/static:nonroot
WORKDIR /
COPY --from=builder /workspace/vulnerabilities /vulnerabilities
COPY --from=grype /grype /usr/local/bin/grype
COPY --from=builder --chown=65532:65532 /out/db /db
COPY --from=grype-db --chown=65532:65532 /opt/grype-db /opt/grype-db
# vexplain runs the collector's container as non-root, with a read-only root filesystem and no capabilities.
USER 65532:65532
# The collector API, with mutual TLS, and /healthz, /readyz and /metrics.
EXPOSE 9443 8081

ENTRYPOINT ["/vulnerabilities"]
