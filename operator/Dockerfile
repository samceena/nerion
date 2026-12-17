# Build the manager binary.
# The build context is the repository root, not operator/: the operator imports
# the engine (pkg/) through `replace github.com/samceena/nerion => ../` in go.mod.
# Build with `make docker-build IMG=<image>` from operator/, or from the repo root:
#   docker build -f operator/Dockerfile -t <image> .
ARG BASE_IMAGE=golang:1.27
FROM --platform=$BUILDPLATFORM ${BASE_IMAGE} AS builder
ARG TARGETOS
ARG TARGETARCH

WORKDIR /workspace
# Copy the module files first, so the dependency download is cached
# between builds that only change source code.
COPY go.mod go.sum ./
COPY operator/go.mod operator/go.sum operator/
RUN cd operator && go mod download

COPY pkg/ pkg/
COPY operator/ operator/

# Cross-compile for the target platform on the build machine's own architecture
# (fast multi-arch builds, no emulation).
WORKDIR /workspace/operator
RUN CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o manager cmd/main.go

# Use distroless as minimal base image to package the manager binary
# Refer to https://github.com/GoogleContainerTools/distroless for more details
FROM gcr.io/distroless/static:nonroot
WORKDIR /
COPY --from=builder /workspace/operator/manager .
USER 65532:65532

ENTRYPOINT ["/manager"]
