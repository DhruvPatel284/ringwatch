# AGENTS.md — ringwatch

## Project Identity
`ringwatch` is a lightweight, single-binary eBPF container runtime security & syscall monitor written in Go (`cilium/ebpf`) and C (`libbpf` CO-RE), targeting Docker hosts on Linux (kernel 5.8+).

## Mandatory Session Startup Protocol
Before proposing or editing code on ANY machine:
1. Read `docs/handoff.md` to restore current phase, completed files, and the exact next task.
2. Read `docs/architecture.md` and `docs/roadmap.md` to stay aligned with system boundaries and phase scope.
3. Follow all standards in `.agents/rules/go-ebpf-standards.md` and `.agents/rules/git-handoff.md`.

## Core Engineering Guardrails
- **Phase Precedence:**
  - **Track A (Phases 1–3) is frozen baseline:** Do NOT refactor `bpf/*.c`, `bpf/common.h`, `internal/consumer`, or `internal/ebpf` unless a Track B (Phase 4+) requirement explicitly forces a change.
  - **Track B (Phases 4–6) is active priority:** Prioritize UX, CLI, config, validation, dry-run, packaging, `doctor`, `systemd`, layered rules, drift noise filtering, and sinks.
  - **Handoff Hygiene:** End-of-session updates to `docs/handoff.md` must only track remaining steps in the active phase; keep historical Track A details in `docs/archive/phases-1-3.md`.
- **Scope Discipline:** Implement only the active phase in `docs/roadmap.md`. Do not pull future-phase abstractions prematurely.
- **Zero CGo Runtime:** Use `cilium/ebpf` and `bpf2go` (`CGO_ENABLED=0`). Never introduce `bcc` or CGo wrappers.
- **Kernel Minimalism:** Filter non-container processes inside eBPF (`tracked_cgroups` map) before `bpf_ringbuf_reserve()`. Keep regexes, JSON, and network I/O strictly in Go user space.
- **Clean Architecture:** Business logic in `internal/policy` and `internal/alert` must depend on interfaces (`RuntimeResolver`, `AlertSink`), never directly on Docker SDK or `cilium/ebpf` types.
- **Verification Gate:** Never mark a task complete without passing `go vet ./...` and `go test -race ./...` (plus `make generate` whenever `bpf/*.c` or `bpf/*.h` changes).

## End-of-Session Protocol
Before ending a work session, update `docs/handoff.md` with completed work, test status, decisions made, and the exact next step for the next machine.