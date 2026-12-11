# Phased Implementation Roadmap — ringwatch

## Phase 1: MVP — `execve` Monitoring + Container Tagging + JSON Alerts
- [x] **Step 1.1:** Initialize `go.mod`, `Makefile`, `.gitignore`, and `vmlinux.h` generation workflow.
- [x] **Step 1.2:** Implement `bpf/common.h` and `bpf/exec_probe.c` (`sched_process_exec` + `tracked_cgroups` map + `events` ringbuf).
- [x] **Step 1.3:** Wire `internal/ebpf/gen.go` (`bpf2go`) and `internal/ebpf/loader.go` (load, attach, map updates, clean close).
- [x] **Step 1.4:** Build `internal/container` (`RuntimeResolver`, thread-safe `Cache`, Docker API sync + `/events` watcher).
- [x] **Step 1.5:** Build `internal/consumer/reader.go` (RingBuf reader, binary struct decode, worker pool).
- [x] **Step 1.6:** Build `internal/policy` (YAML schema + `exec` binary matcher) and `internal/alert/sink.go` (JSON stdout sink).
- [x] **Step 1.7:** Wire `cmd/ringwatch/main.go`, `rules/default.yaml`, `deploy/Dockerfile`, `deploy/docker-compose.yml`, and CI workflow.

## Phase 2: Multi-Syscall Coverage, Rate-Limited Alerting & Observability
- [x] **Step 2.1:** Add `bpf/file_probe.c` (`sys_enter_openat`) for sensitive path monitoring (`/etc/shadow`, credentials).
- [x] **Step 2.2:** Add `bpf/net_probe.c` (`sys_enter_connect`) for IPv4/IPv6 outbound connection monitoring.
- [x] **Step 2.3:** Extend `internal/policy` with path prefix/glob matchers, CIDR matchers, and severity levels.
- [x] **Step 2.4:** Add `internal/alert/dispatcher.go` (token-bucket deduplication + webhook sink) and `grpc_server.go` (`api/proto/v1/alert.proto`).
- [ ] **Step 2.5:** Add `internal/telemetry/metrics.go` (`/metrics` Prometheus counters & latency histograms).

## Phase 3: Process Lineage, Baseline Drift & Benchmarks
- [ ] **Step 3.1:** Build `internal/lineage/tree.go` (`PID -> PPID/binary` tracking) for suspicious parent-child rules (e.g., `node -> /bin/sh`).
- [ ] **Step 3.2:** Build `internal/policy/baseline.go` (learn mode to generate starter YAML allowlists & flag drift).
- [ ] **Step 3.3:** Add optional explicit containment actions (`kill`/`pause`, disabled by default).
- [ ] **Step 3.4:** Run `scripts/bench_syscalls.sh`, capture `pprof` profiles, and document reproducible benchmarks in `README.md`.