# System Architecture — ringwatch

## 1. End-to-End Pipeline
1. **Kernel Probes (`bpf/*.c`):** Attach to stable Linux tracepoints (`sched_process_exec`, later `sys_enter_openat` and `sys_enter_connect`).
2. **Kernel Filtering:** Check `bpf_get_current_cgroup_id()` against `tracked_cgroups` BPF HashMap. Host processes exit immediately; container events reserve space in `BPF_MAP_TYPE_RINGBUF` and submit.
3. **Ring Buffer Consumer (`internal/consumer`):** Single reader goroutine reads records via `cilium/ebpf/ringbuf`, decodes binary structs using `sync.Pool`, and pushes to a bounded worker pool.
4. **Container Enrichment (`internal/container`):** Resolves `cgroup_id` -> `ContainerInfo` (`ID`, `Name`, `Image`, `Labels`) from an in-memory `RWMutex` cache synced with `/var/run/docker.sock` (`/containers/json` on startup + `/events` stream).
5. **Policy Engine (`internal/policy`):** Pre-compiled YAML rule evaluator indexed by event type (`exec`, `file`, `net`).
6. **Alert Dispatcher (`internal/alert`):** Deduplicates/rate-limits matches per `(container_id, rule_id)` and fans out to sinks (`stdout` JSON, rotating JSONL file, async HTTP webhook). *(Note: `grpc_server.go` exists as a scaffold with a JSON codec and is not yet wired into `cmd/ringwatch`.)*

## 2. Architecture Decision Records (ADRs)
- **ADR-001 (`cilium/ebpf` + CO-RE):** Chosen over `bcc` and CGo wrappers to ship a single static binary (`CGO_ENABLED=0`) with zero runtime compiler bloat.
- **ADR-002 (`BPF_MAP_TYPE_RINGBUF`):** Chosen over per-CPU perf buffers for strict event ordering and shared memory efficiency.
- **ADR-003 (In-Kernel Cgroup Filtering):** Host OS syscall noise is dropped in kernel space via `tracked_cgroups` map before waking Go user space.
- **ADR-004 (Cached Docker Enrichment):** Docker socket is never queried per syscall; container metadata is cached in memory and updated via Docker's event stream.