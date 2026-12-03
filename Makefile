# edge-protection — build and development
#
# Note: BPF objects are built HERE, not on the edge node. The compiled .o is
# embedded into the binary via go:embed, so edge nodes need no compiler.

SHELL := /bin/bash
.DEFAULT_GOAL := help
.DELETE_ON_ERROR:
MAKEFLAGS += --no-print-directory

# Go may live under ~/.local/go during development (no system install needed).
export PATH := $(HOME)/.local/go/bin:$(PATH)

GO      ?= go
CLANG   ?= clang
BINDIR  ?= bin
DISTDIR ?= dist
PKG     := edge-protection
CMDS    := edged edge-sentry edgectl xdp-probe edge-wg-exporter edge-mcp

VERSION    ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT     ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
BUILD_DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)

VERSION_PKG := github.com/AveGamers/edge-protection/internal/version
LDFLAGS := -s -w \
	-X '$(VERSION_PKG).Version=$(VERSION)' \
	-X '$(VERSION_PKG).Commit=$(COMMIT)' \
	-X '$(VERSION_PKG).BuildDate=$(BUILD_DATE)'

# Edge nodes are Linux/amd64. CGO stays off to get a static binary that runs
# regardless of the target's libc version.
export CGO_ENABLED := 0
export GOOS        := linux
export GOARCH      := amd64

## help: Show this overview
.PHONY: help
help:
	@echo "edge-protection — available targets:"
	@echo
	@grep -hE '^## ' $(MAKEFILE_LIST) | sed 's/## /  /' | column -t -s ':'
	@echo
	@echo "Version: $(VERSION) ($(COMMIT))"

## build: Build all binaries into bin/
.PHONY: build
build: $(addprefix $(BINDIR)/,$(CMDS))

$(BINDIR)/%: FORCE
	@mkdir -p $(BINDIR)
	$(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $@ ./cmd/$*
	@echo "built: $@"

.PHONY: FORCE
FORCE:

## test: Run tests with the race detector
.PHONY: test
test:
	CGO_ENABLED=1 $(GO) test -race -count=1 ./...

## test-short: Run tests without the race detector (fast)
.PHONY: test-short
test-short:
	$(GO) test -count=1 ./...

## cover: Test coverage as HTML report
.PHONY: cover
cover:
	$(GO) test -coverprofile=coverage.out ./...
	$(GO) tool cover -html=coverage.out -o coverage.html
	@echo "Report: coverage.html"

## fmt: Format code
.PHONY: fmt
fmt:
	$(GO) fmt ./...

## vet: go vet
.PHONY: vet
vet:
	$(GO) vet ./...

## lint: golangci-lint (if installed), otherwise vet
.PHONY: lint
lint: vet
	@if command -v golangci-lint >/dev/null 2>&1; then \
		golangci-lint run ./...; \
	else \
		echo "golangci-lint not installed, only go vet ran"; \
	fi

## check: Format check, vet and tests (what CI runs)
.PHONY: check
check:
	@unformatted=$$(git ls-files -z -- '*.go' | xargs -0 gofmt -l); \
	if [ -n "$$unformatted" ]; then \
		echo "Not formatted:"; echo "$$unformatted"; exit 1; \
	fi
	@$(MAKE) vet
	@$(MAKE) test

## bpf: Compile XDP programs (needs clang)
.PHONY: bpf
bpf:
	@command -v $(CLANG) >/dev/null 2>&1 || { \
		echo "ERROR: clang not found. Install with:"; \
		echo "  sudo apt install clang llvm libbpf-dev"; exit 1; }
	@if [ -d bpf ] && ls bpf/*.c >/dev/null 2>&1; then \
		$(GO) generate ./bpf/...; \
	else \
		echo "No BPF sources under bpf/ yet - skipped."; \
	fi

## caddy: Build Caddy with the DNS modules from deploy/caddy/modules.txt into bin/caddy
XCADDY := github.com/caddyserver/xcaddy/cmd/xcaddy@v0.4.7
.PHONY: caddy
caddy:
	@ver=$$(awk '$$1=="caddy"{print $$2}' deploy/caddy/modules.txt); \
	mods=$$(grep '^github.com/' deploy/caddy/modules.txt | sed 's/^/--with /'); \
	$(GO) run $(XCADDY) build "$$ver" --output $(BINDIR)/caddy $$mods
	@EDGE_CADDY_BIN=$(CURDIR)/$(BINDIR)/caddy $(GO) test -count=1 -run TestCaddyAdapts ./internal/registry/

## web: Build the web interface
.PHONY: web
web:
	@if [ -f web/package.json ]; then \
		cd web && npm ci && npm run build; \
	else \
		echo "No web interface under web/ yet - skipped."; \
	fi

## dist: Full release artifact (bpf + web + build)
.PHONY: dist
dist: bpf web build
	@echo "Release $(VERSION) ready in $(BINDIR)/"

## package: Versioned release tarball + SHA256 checksum in dist/ (builds everything)
.PHONY: package
package: dist caddy
	@$(MAKE) package-only

## package-only: Package only, using the existing bin/ (BPF + web are versioned, so `make build` suffices)
# Contains binaries, deploy config/scripts and docs: everything install.sh/update.sh need.
# The CI release job uses this with the artifacts of the build job.
.PHONY: package-only
package-only:
	@test -x $(BINDIR)/edged || { echo "ERROR: $(BINDIR)/edged missing - run 'make build' first"; exit 1; }
	@test -x $(BINDIR)/caddy || { echo "ERROR: $(BINDIR)/caddy missing - run 'make caddy' first"; exit 1; }
	@rm -rf $(DISTDIR)/$(PKG)-$(VERSION)
	@mkdir -p $(DISTDIR)/$(PKG)-$(VERSION)
	@cp -a $(BINDIR)   $(DISTDIR)/$(PKG)-$(VERSION)/bin
	@cp -a deploy      $(DISTDIR)/$(PKG)-$(VERSION)/deploy
	@cp -a docs        $(DISTDIR)/$(PKG)-$(VERSION)/docs
	@cp -a LICENSE README.md $(DISTDIR)/$(PKG)-$(VERSION)/
	@printf '%s\n' "$(VERSION)" > $(DISTDIR)/$(PKG)-$(VERSION)/VERSION
	@cd $(DISTDIR) && tar czf $(PKG)-$(VERSION).tar.gz $(PKG)-$(VERSION)
	@cd $(DISTDIR) && sha256sum $(PKG)-$(VERSION).tar.gz > $(PKG)-$(VERSION).tar.gz.sha256
	@rm -rf $(DISTDIR)/$(PKG)-$(VERSION)
	@echo "Package: $(DISTDIR)/$(PKG)-$(VERSION).tar.gz"
	@cat   $(DISTDIR)/$(PKG)-$(VERSION).tar.gz.sha256

## clean: Remove build artifacts (BPF objects stay, they are versioned)
.PHONY: clean
clean:
	rm -rf $(BINDIR) $(DISTDIR) coverage.out coverage.html

## clean-bpf: Also remove generated BPF artifacts (needs clang afterwards)
.PHONY: clean-bpf
clean-bpf: clean
	rm -f bpf/*_bpfe[lb].o bpf/*_bpfe[lb].go

## tidy: Tidy go.mod
.PHONY: tidy
tidy:
	$(GO) mod tidy
