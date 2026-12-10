BINARY      := ringwatch
BIN_DIR     := bin
CMD         := ./cmd/ringwatch
BPF_DIR     := bpf
BPF_HEADERS := $(BPF_DIR)/headers
VMLINUX_H   := $(BPF_HEADERS)/vmlinux.h
BTF_FILE    := /sys/kernel/btf/vmlinux

GO          ?= go
BPFTOOL     ?= bpftool
LDFLAGS     := -s -w

.PHONY: all build build-linux generate vmlinux vet test test-race fmt tidy clean help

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
	rm -rf $(BIN_DIR) $(VMLINUX_H) internal/ebpf/*_bpf*.go internal/ebpf/*_bpf*.o coverage.out

## help: Show available Makefile targets
help:
	@grep -E '^## ' $(MAKEFILE_LIST) | sed 's/^## //' | column -t -s ':'
