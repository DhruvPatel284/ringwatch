# Session Handoff — ringwatch

- **Current Active Scope:** Track B — Phase 5 Complete; Next: Phase 6 (Layered `rules.d/`, Drift Noise Filtering, Sinks & Observability Docs)
- **Active Branch:** `main`
- **Last Updated:** 2026-12-26
- **Implementation Plans:** [docs/plans/phase-4-ux.md](plans/phase-4-ux.md), [docs/plans/phase-5-packaging.md](plans/phase-5-packaging.md)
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

## Active Phase Status (Phase 5 Complete)
- [x] **Step 5.1:** `ringwatch doctor` preflight subcommand (`internal/doctor/`, `cmd/ringwatch/main.go`).
- [x] **Step 5.2:** `deploy/install.sh` + `Makefile` `package-linux` tarball/SHA-256 + CI `libbpf-dev` & `validate` step.
- [x] **Step 5.3:** `deploy/systemd/ringwatch.service` + `deploy/config.example.yaml`.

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
- Begin **Phase 6** (layered `rules.d/` loading, baseline drift noise filtering, webhook/gRPC/rotating-file sinks, and observability docs), and verify `make generate && make package-linux` + `sudo ./deploy/install.sh` on the Linux Docker host.
