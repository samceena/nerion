.PHONY: tidy build test cover lint fmt vet check clean demo demo-clean demo-gif

BINARY := kubectl-nerion


PKG     := github.com/samceena/nerion
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -s -w -X $(PKG)/internal/cli.version=$(VERSION) -X $(PKG)/internal/cli.commit=$(COMMIT) -X $(PKG)/internal/cli.date=$(DATE)


tidy:
	go mod tidy

build:
	go build -ldflags "$(LDFLAGS)" -o bin/$(BINARY) ./cmd/kubectl-nerion

test:
	go test ./... -race

cover:
	go test ./... -coverprofile=coverage.out
	go tool cover -html=coverage.out

lint:
	golangci-lint run ./...

fmt:
	gofmt -w .

vet:
	go vet ./...

check: fmt vet lint test

clean:
	rm -rf bin coverage.out

check-code-yaml-tab-spacing:
	sed -n '/^const .*= `/,/^`/p' $(FILE) | cat -vet
# usage: make check-code-yaml-tab-spacing FILE=pkg/loader/files_test.go. Look for ^I`, which marks a tab, if valid ^I will not be returned

# Demo on a local kind cluster with Calico (needs docker, kind, kubectl, go).
DEMO_CLUSTER ?= nerion-demo

demo:
	CLUSTER=$(DEMO_CLUSTER) ./hack/demo/demo.sh

demo-clean:
	kind delete cluster --name $(DEMO_CLUSTER)

demo-gif:
	vhs hack/demo/demo.tape
