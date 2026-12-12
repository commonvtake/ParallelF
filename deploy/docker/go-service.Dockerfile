# syntax=docker/dockerfile:1
#
# Builds one Go service. The build context is the repository root:
#
#   docker build -f deploy/docker/go-service.Dockerfile --build-arg SERVICE=core .
#
# SERVICE is "core", "gateway", "cloud" or "vpn" and selects services/<SERVICE>/cmd/<BINARY>;
# BINARY defaults to pf-<SERVICE> (pf-cloudd and pf-vpnd for cloud and vpn).

ARG GO_VERSION=1.27

# Built on the runner's own platform and cross-compiled for the target, so
# multi-architecture releases do not run the Go toolchain under emulation.
FROM --platform=$BUILDPLATFORM golang:${GO_VERSION}-alpine AS build
WORKDIR /src

COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download

COPY pkg ./pkg
COPY gen ./gen
COPY services/core ./services/core
COPY services/gateway ./services/gateway
COPY services/cloud ./services/cloud
COPY services/vpn ./services/vpn
COPY services/netguard ./services/netguard
COPY services/lab ./services/lab

ARG SERVICE
ARG BINARY=
ARG VERSION=dev
ARG COMMIT=unknown
ARG TARGETOS=linux
ARG TARGETARCH
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    test -n "${SERVICE}" && \
    CGO_ENABLED=0 GOOS="${TARGETOS}" GOARCH="${TARGETARCH:-$(go env GOARCH)}" go build -trimpath \
      -ldflags "-s -w \
        -X github.com/commonvtake/parallelf/pkg/version.Version=${VERSION} \
        -X github.com/commonvtake/parallelf/pkg/version.Commit=${COMMIT}" \
      -o /out/service "./services/${SERVICE}/cmd/${BINARY:-pf-${SERVICE}}"

# Distroless: no shell and no package manager. Health checks use the
# binary's own -healthcheck flag.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/service /service
# pf-labd's catalogue of educational targets (small text files; Compose
# mounts the working copy over it, Kubernetes uses this one).
COPY lab/targets /lab/targets
USER nonroot:nonroot
ENTRYPOINT ["/service"]
