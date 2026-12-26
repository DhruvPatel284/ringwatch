# Session Handoff — ringwatch

- **Current Active Scope:** Track B Complete (Phases 4–6 Implemented)
- **Active Branch:** `main`
- **Last Updated:** 2026-12-26
- **Implementation Plans:** [docs/plans/phase-4-ux.md](plans/phase-4-ux.md), [docs/plans/phase-5-packaging.md](plans/phase-5-packaging.md), [docs/plans/phase-6-polish.md](plans/phase-6-polish.md)
- **Archived Track A History (Phases 1–3):** [docs/archive/phases-1-3.md](archive/phases-1-3.md)

## Package Scope
- **Frozen Packages (Track A Baseline — Do Not Refactor):**
  - `bpf/*.c`, `bpf/common.h`
  - `internal/consumer`
  - `internal/ebpf`
- **In-Scope Packages (Track B — Phase 4):**
  - `internal/config`
  - `internal/container`
  - `internal/policy` (`containment.go`)
  - `cmd/ringwatch` (`main.go`, `run_linux.go`, `run_other.go`)
  - `deploy/` (as needed for config examples/docs)

## Active Phase Status (Phase 6 Complete)
- [x] **Step 6.1:** Layered `rules.d/` loading (`internal/policy/layered.go`, `cmd/ringwatch/main.go`, `run_linux.go`).
- [x] **Step 6.2:** Baseline drift noise filtering + `baseline export`/`diff` (`internal/policy/baseline.go`, `cmd/ringwatch/main.go`).
- [x] **Step 6.3:** `RotatingFileSink`, `--webhook-url`/`--alert-file` wiring, and `ringwatch tail` (`internal/alert/file_sink.go`, `tail.go`).
- [x] **Step 6.4:** Prometheus/Grafana assets (`deploy/observability/`) and `README.md` Quickstart + Known Environment Caveats.

## Key Decisions Recorded
- **Module & Stack:** `github.com/DhruvPatel284/ringwatch` (`go 1.26.0`), `cilium/ebpf v0.22.0` (`bpf2go`, `CGO_ENABLED=0`), `libbpf` CO-RE, `BPF_MAP_TYPE_RINGBUF`, Docker Engine SDK (`v28.5.2+incompatible`).
- **Event Struct Layout (`bpf/common.h`):** 328 bytes, 8-byte aligned (`timestamp_ns`, `cgroup_id`, `pid`, `ppid`, `uid`, `event_type`, `flags`, `addr_family`, `dst_port`, `dst_ip[16]`, `comm[16]`, `filename[256]`), with `unused_event` anchor so `clang` emits `struct event` into `.BTF` for `bpf2go -type event`.
- **Consumer Backpressure (`internal/consumer`):** Bounded channel queue + `sync.Pool` of `*ExecEvent`; drops immediately on full queue with atomic `Dropped` + `MetricsHooks.OnDropped`.
- **Policy & Alerting (`internal/policy`, `internal/alert`):** `go.yaml.in/yaml/v3`; rules pre-compile at load time. `Alert.Container` omits labels/env vars to prevent secret leakage.
- **Safety Default:** Containment (`kill`/`pause`) is disabled by default (`--enable-containment=false`) and guards `PID <= 1`.

## Verification Status
- `go vet ./...` (`windows/amd64`): Passed (`exit 0`, confirmed 2026-12-25).
- `go test -race ./...` (`windows/amd64`, with `GOTMPDIR` on `D:`): Passed across `internal/alert`, `internal/config`, `internal/consumer`, `internal/container`, `internal/lineage`, `internal/policy`, `internal/telemetry` (`exit 0`, confirmed 2026-12-25).
- `GOOS=linux GOARCH=amd64 go vet ./...`: `cmd/ringwatch` passes with zero errors; `internal/ebpf/loader.go` reports only the expected `bpf2go`-generated symbols (`execObjects`, `fileObjects`, `netObjects`, etc.) until `make generate` runs on Linux.
- Linux `make generate`, `TestLoaderLifecycle`, and live container `scripts/bench_syscalls.sh`: `UNVERIFIED` on this Windows host (requires Linux kernel >= 5.8 with `/sys/kernel/btf/vmlinux` and `libbpf-dev`).

## Exact Next Step
- On a Linux Docker host (kernel `>= 5.8` with `/sys/kernel/btf/vmlinux` and `libbpf-dev`), run `make generate && make build`, `sudo ./bin/ringwatch doctor`, and end-to-end live probe/sink verification (`UNVERIFIED` on Windows).
