# ringwatch

`ringwatch` is a lightweight, single-binary eBPF container runtime security and syscall monitor written in Go (`cilium/ebpf`, `CGO_ENABLED=0`) and C (`libbpf` CO-RE), targeting Docker hosts on Linux (kernel 5.8+).

## 5-Command Quickstart (Linux Docker Host)

```bash
# 1. Generate kernel BTF header & bpf2go bindings (requires clang, llvm, bpftool, libbpf-dev)
make generate

# 2. Build static binary (CGO_ENABLED=0)
make build

# 3. Run host preflight checks and validate rules
sudo ./bin/ringwatch doctor && ./bin/ringwatch validate --rules ./rules/default.yaml

# 4. Start monitoring with Prometheus metrics on 127.0.0.1:9090
sudo ./bin/ringwatch --rules ./rules/default.yaml --metrics-addr 127.0.0.1:9090

# 5. (Optional) Filter live JSON alerts in another terminal
sudo ./bin/ringwatch --rules ./rules/default.yaml | ./bin/ringwatch tail --severity high
```

## Features
- **Zero-CGo eBPF Probes (`bpf/`):** CO-RE tracepoints for `sched_process_exec` (`exec`), `sys_enter_openat` (`file`), and `sys_enter_connect` (`net`), filtered in kernel space via `tracked_cgroups` before `BPF_MAP_TYPE_RINGBUF` reservation.
- **Cached Docker Enrichment & Scoping (`internal/container`):** Syncs running containers and `/events` (`start`/`die`/`destroy`) into a `sync.RWMutex` cache without querying Docker per syscall, with optional `include_images`, `include_containers`, and `exclude_containers` scoping.
- **Layered Policy Engine & Baseline Drift (`internal/policy`):** Pre-compiled YAML rules (`--rules` and lexicographical `--rules-dir`), process lineage (`parent_comms`/`parent_binaries`), baseline learn/drift mode with default noisy-path filtering (`/proc/self/fd/*`, `/dev/pts/*`, `*.so*`), `baseline export`/`diff` helpers, and optional disabled-by-default containment (`--enable-containment`, `--containment-dry-run`).
- **Rate-Limited Alerting & Observability (`internal/alert`, `internal/telemetry`):** Token-bucket deduplication per `(container_id, rule_id)`, JSON stdout, HTTP webhook with retries (`--webhook-url`), rotating JSONL file sink (`--alert-file`), gRPC `AlertService.StreamAlerts`, Prometheus `/metrics` (`--metrics-addr`), and optional `pprof` (`--pprof-addr`). Starter Prometheus & Grafana assets live in `deploy/observability/`.

## Sample Alert & Containment Fixtures

### Alert Event (JSONL)
```json
{
  "timestamp": "2026-12-26T12:00:00Z",
  "rule_id": "exec-shell-in-container",
  "rule_name": "Interactive Shell in Container",
  "severity": "high",
  "event_type": "exec",
  "action": "alert",
  "process": { "pid": 4321, "ppid": 4100, "uid": 0, "comm": "sh", "filename": "/bin/sh" },
  "container": { "id": "a1b2c3d4e5f6", "name": "ringwatch-victim", "image": "alpine:3.20" }
}
```

### Containment Dry-Run Outcome
```json
{
  "action": "kill",
  "status": "dry_run",
  "message": "dry-run: would kill PID 4321"
}
```

## Benchmarks & Profiling

### Running Go Microbenchmarks
Run the cross-platform Go microbenchmarks without root or a live kernel:

```bash
go test -run=^$ -bench=. -benchmem ./...
```

(In Windows PowerShell, quote the regex flags: `go test "-run=^$" "-bench=." -benchmem ./...`.)

### Reproducible Syscall & `pprof` Harness (`scripts/bench_syscalls.sh`)
```bash
# Microbenchmarks + environment metadata only
./scripts/bench_syscalls.sh

# Full Linux integration run with live pprof capture
sudo ./bin/ringwatch --rules rules/default.yaml --pprof-addr 127.0.0.1:6060 &
PPROF_URL=http://127.0.0.1:6060 CONTAINER_NAME=ringwatch-victim ./scripts/bench_syscalls.sh
```

## Known Environment Caveats
- **VirtualBox / Nested VM Kernel Scheduling (`7.0.0-56-generic`):** On VirtualBox VMs running Ubuntu kernel `7.0.0-56-generic`, CPU soft-lockups or vCPU scheduling stalls under heavy container/eBPF load are a hypervisor/kernel scheduling caveat (allocate >= 2 vCPUs, enable hardware virtualization/KVM paravirt, and avoid overcommitting host CPU), not a `ringwatch` Go runtime bug.
- **`libbpf-dev` on Ubuntu/Debian:** `make generate` requires `libbpf-dev` in addition to `clang`, `llvm`, `make`, and `bpftool` so `<bpf/bpf_helpers.h>` is available.
