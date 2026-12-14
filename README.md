# ringwatch

`ringwatch` is a lightweight, single-binary eBPF container runtime security and syscall monitor written in Go (`cilium/ebpf`, `CGO_ENABLED=0`) and C (`libbpf` CO-RE), targeting Docker hosts on Linux (kernel 5.8+).

## Features
- **Zero-CGo eBPF Probes (`bpf/`):** CO-RE tracepoints for `sched_process_exec` (`exec`), `sys_enter_openat` (`file`), and `sys_enter_connect` (`net`), filtered in kernel space via `tracked_cgroups` before `BPF_MAP_TYPE_RINGBUF` reservation.
- **Cached Docker Enrichment (`internal/container`):** Syncs running containers and `/events` (`start`/`die`/`destroy`) into a `sync.RWMutex` cache without querying Docker per syscall.
- **Bounded Consumer (`internal/consumer`):** Decodes fixed-size ringbuf events with `sync.Pool` reuse and dispatches through a bounded worker pool with drop metrics.
- **Policy Engine & Baseline Drift (`internal/policy`):** Pre-compiled YAML rules for `exec`, `file` (exact, boundary-safe prefix, glob), `net` (IPv4/IPv6 CIDR, IP, port/range), process lineage (`parent_comms`/`parent_binaries`), baseline learn/drift mode (`--learn-out`, `--baseline`), and optional disabled-by-default containment (`--enable-containment`).
- **Rate-Limited Alerting & Observability (`internal/alert`, `internal/telemetry`):** Token-bucket deduplication per `(container_id, rule_id)`, JSON stdout, HTTP webhook with retries, gRPC `AlertService.StreamAlerts`, Prometheus `/metrics` (`--metrics-addr`), and optional `pprof` (`--pprof-addr`).

## Quick Start (Linux Docker Host)

```bash
# 1. Generate kernel BTF header & bpf2go bindings
make generate

# 2. Build static binary (CGO_ENABLED=0)
make build

# 3. Run with default rules
sudo ./bin/ringwatch --rules rules/default.yaml --metrics-addr :9090
```

## Benchmarks & Profiling

### Running Go Microbenchmarks
Run the cross-platform Go microbenchmarks (covers ringbuf binary decoding, bounded worker dispatch, cgroup cache lookups, process lineage tracking, and `exec`/`net` policy evaluation) without root or a live kernel:

```bash
go test -run=^$ -bench=. -benchmem ./...
```

### Reproducible Syscall & `pprof` Harness (`scripts/bench_syscalls.sh`)
Use `scripts/bench_syscalls.sh` to capture environment metadata (`uname`, CPU model/cores, Go version, Git commit), run repeated Go benchmarks, optionally drive container syscall load, and capture `pprof` profiles:

```bash
# Microbenchmarks + environment metadata only
./scripts/bench_syscalls.sh

# Full Linux integration run with live pprof capture
sudo ./bin/ringwatch --rules rules/default.yaml --pprof-addr 127.0.0.1:6060 &
PPROF_URL=http://127.0.0.1:6060 CONTAINER_NAME=ringwatch-victim ./scripts/bench_syscalls.sh
```

Inspect captured profiles with `go tool pprof`:

```bash
go tool pprof -http=:8080 ./bench-results/<timestamp>/cpu.pb.gz
go tool pprof -top ./bench-results/<timestamp>/allocs.pb.gz
```

### What to Record & How to Interpret Results
Always record `env.txt` alongside `go-benchmarks.txt` (kernel version, CPU model/core count, Go version, `BENCH_TIME`, and `BENCH_COUNT`). When evaluating results:
- **`ns/op`:** Per-operation latency on the hot path (`DecodeRawEvent`, `Evaluate`, `LookupByCgroup`, `Ancestors`).
- **`B/op` and `allocs/op`:** Heap pressure per event; hot-path decoding (`DecodeRawEvent`) and pre-compiled policy evaluation (`Engine.Evaluate`) are designed to minimize allocations under bursty syscall traffic.
- **`ringwatch_events_dropped_total{reason="queue_full"}`:** Check `/metrics` during container load bursts to verify worker/queue sizing (`--workers`, `--queue-size`) keeps drops at zero for your target syscall rate.
