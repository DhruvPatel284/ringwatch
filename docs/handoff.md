# Session Handoff — ringwatch

- **Current Phase:** Phase 1 — Step 1.2 (`bpf/common.h` & `bpf/exec_probe.c`)
- **Active Branch:** `main`
- **Last Updated:** 2026-12-10
- **Completed:**
  - Created Phase 1 directory skeleton and empty starter files.
  - Added `AGENTS.md`, `.agents/rules/*`, `docs/architecture.md`, `docs/roadmap.md`, and `docs/handoff.md`.
  - **Step 1.1:** Populated `go.mod` (`module github.com/DhruvPatel284/ringwatch`, `go 1.26`), `.gitignore` (binaries, `bpf/headers/vmlinux.h`, `bpf2go` generated `*_bpf*.go`/`*.o`, editor/OS files), and `Makefile` (`vmlinux`, `generate`, `build`, `build-linux`, `vet`, `test`, `test-race`, `fmt`, `tidy`, `clean`, `help` with `CGO_ENABLED=0`).
- **Key Decisions Recorded:**
  - Project name: `ringwatch`
  - Go module path: `github.com/DhruvPatel284/ringwatch` targeting `go 1.26`.
  - Stack: Go (`cilium/ebpf`, `bpf2go`, `CGO_ENABLED=0`) + C (`libbpf` CO-RE) + `BPF_MAP_TYPE_RINGBUF` + Docker Engine SDK.
- **Verification Status:**
  - `go vet ./...` and `go test ./...` currently fail with `expected 'package', found 'EOF'` on the 0-byte starter `.go` files (`cmd/ringwatch/main.go`, `internal/*/*.go`), which will be populated in Steps 1.3–1.7.
- **Exact Next Step:**
  - Implement `bpf/common.h` and `bpf/exec_probe.c` (Phase 1, Step 1.2).
- **Open Blockers / Notes:**
  - Verify target Linux dev environment has kernel >= 5.8, `clang`, `llvm`, `bpftool`, and `/sys/kernel/btf/vmlinux` available for `make generate`.