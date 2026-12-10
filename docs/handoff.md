# Session Handoff — ringwatch

- **Current Phase:** Phase 1 — Step 1.1 (Repo Setup & Build Toolchain)
- **Active Branch:** `main`
- **Last Updated:** 2026-12-10
- **Completed:**
  - Created Phase 1 directory skeleton and empty starter files.
  - Added `AGENTS.md`, `.agents/rules/*`, `docs/architecture.md`, `docs/roadmap.md`, and `docs/handoff.md`.
- **Key Decisions Recorded:**
  - Project name: `ringwatch`
  - Stack: Go (`cilium/ebpf`, `bpf2go`, `CGO_ENABLED=0`) + C (`libbpf` CO-RE) + `BPF_MAP_TYPE_RINGBUF` + Docker Engine SDK.
- **Exact Next Step:**
  - Populate `go.mod`, `.gitignore`, and `Makefile` (Phase 1, Step 1.1), then implement `bpf/common.h` and `bpf/exec_probe.c` (Step 1.2).
- **Open Blockers / Notes:**
  - Verify target Linux dev environment has kernel >= 5.8, `clang`, `llvm`, `bpftool`, and `/sys/kernel/btf/vmlinux` available for `make generate`.