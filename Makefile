BINARY      := ringwatch
BIN_DIR     := bin
DIST_DIR    := dist
VERSION     ?= dev
CMD         := ./cmd/ringwatch
BPF_DIR     := bpf
BPF_HEADERS := $(BPF_DIR)/headers
VMLINUX_H   := $(BPF_HEADERS)/vmlinux.h
BTF_FILE    := /sys/kernel/btf/vmlinux

GO          ?= go
BPFTOOL     ?= bpftool
LDFLAGS     := -s -w

.PHONY: all build build-linux package-linux generate vmlinux vet test test-race fmt tidy clean help

all: vet test build

## vmlinux: Generate CO-RE vmlinux.h from kernel BTF (Linux only)
vmlinux:
	@test -e $(BTF_FILE) || (echo "error: $(BTF_FILE) not found (requires Linux kernel >= 5.8 with CONFIG_DEBUG_INFO_BTF=y)" >&2 && exit 1)
	@mkdir -p $(BPF_HEADERS)
	$(BPFTOOL) btf dump file $(BTF_FILE) format c > $(VMLINUX_H)

## generate: Generate eBPF Go bindings via bpf2go (Linux only)
generate: $(VMLINUX_H)
	CGO_ENABLED=0 $(GO) generate ./internal/ebpf/...

$(VMLINUX_H):
	@$(MAKE) vmlinux

## build: Build ringwatch binary for the host OS/arch (CGO_ENABLED=0)
build:
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags="$(LDFLAGS)" -o $(BIN_DIR)/$(BINARY) $(CMD)

## build-linux: Cross-compile static Linux amd64 binary (CGO_ENABLED=0)
build-linux:
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build -trimpath -ldflags="$(LDFLAGS)" -o $(BIN_DIR)/$(BINARY)-linux-amd64 $(CMD)

## package-linux: Build versioned Linux amd64 release tarball + SHA-256 checksum
package-linux: build-linux
	@mkdir -p $(DIST_DIR)/stage/deploy/systemd $(DIST_DIR)/stage/rules
	@cp $(BIN_DIR)/$(BINARY)-linux-amd64 $(DIST_DIR)/stage/$(BINARY)
	@chmod +x $(DIST_DIR)/stage/$(BINARY)
	@cp rules/default.yaml $(DIST_DIR)/stage/rules/default.yaml
	@cp deploy/config.example.yaml $(DIST_DIR)/stage/deploy/config.example.yaml
	@cp deploy/install.sh $(DIST_DIR)/stage/deploy/install.sh
	@chmod +x $(DIST_DIR)/stage/deploy/install.sh
	@cp deploy/systemd/ringwatch.service $(DIST_DIR)/stage/deploy/systemd/ringwatch.service
	@tar -C $(DIST_DIR)/stage -czf $(DIST_DIR)/$(BINARY)-$(VERSION)-linux-amd64.tar.gz .
	@cd $(DIST_DIR) && sha256sum $(BINARY)-$(VERSION)-linux-amd64.tar.gz > $(BINARY)-$(VERSION)-linux-amd64.tar.gz.sha256
	@rm -rf $(DIST_DIR)/stage

## vet: Run go vet across all packages
vet:
	$(GO) vet ./...

## test: Run unit tests across all packages
test:
	$(GO) test ./...

## test-race: Run unit tests with the race detector enabled
test-race:
	$(GO) test -race ./...

## fmt: Format all Go source files
fmt:
	$(GO) fmt ./...

## tidy: Tidy go.mod and go.sum
tidy:
	$(GO) mod tidy

## clean: Remove build outputs and generated eBPF artifacts
clean:
	rm -rf $(BIN_DIR) $(DIST_DIR) $(VMLINUX_H) internal/ebpf/*_bpf*.go internal/ebpf/*_bpf*.o coverage.out

## help: Show available Makefile targets
help:
	@grep -E '^## ' $(MAKEFILE_LIST) | sed 's/^## //' | column -t -s ':'
