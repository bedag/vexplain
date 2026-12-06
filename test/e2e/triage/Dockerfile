# The stand-ins of the end-to-end suite's triage specs: the scripted model, the foreign agent and the advisories
# stand-in, one binary. The build runs from the root of the repository, whose .dockerignore lets in the workspace's
# source: docker build -f test/e2e/triage/Dockerfile .
FROM golang:1.26 AS builder
ARG TARGETOS
ARG TARGETARCH
WORKDIR /workspace
COPY . .
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} go build -o /workspace/triage ./test/e2e/triage

FROM gcr.io/distroless/static:nonroot
WORKDIR /
COPY --from=builder /workspace/triage /triage
USER 65532:65532

ENTRYPOINT ["/triage"]
