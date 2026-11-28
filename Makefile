VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
PKG     := github.com/behzadtaghdisi/asanspart/internal/buildinfo
LDFLAGS := -s -w -X $(PKG).Version=$(VERSION) -X $(PKG).Commit=$(COMMIT) -X $(PKG).Date=$(DATE)

.PHONY: build web test vet fmt check clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/asanspart ./cmd/asanspart

# web rebuilds the interface into web/dist, which the panel embeds.
# Commit web/dist after changing web/src.
web:
	cd web && npm ci --no-audit --no-fund && npm run build

test:
	go test -race ./...
	go test -run 'TestAdvancedInbounds' ./internal/panel/syncer

vet:
	go vet ./...

fmt:
	gofmt -w cmd internal

# check is what CI runs.
check: vet
	@test -z "$$(gofmt -l cmd internal)" || (echo "run 'make fmt':"; gofmt -l cmd internal; exit 1)
	go test -race ./...
	go test -run 'TestAdvancedInbounds' ./internal/panel/syncer

clean:
	rm -rf bin dist
