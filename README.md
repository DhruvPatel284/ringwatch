# ringwatch

**Single-binary eBPF container runtime security & syscall monitor for Linux Docker hosts**

[![Release](https://img.shields.io/badge/release-v0.2.1-blue.svg)](https://github.com/DhruvPatel284/ringwatch/releases/tag/v0.2.1)
[![Go](https://img.shields.io/badge/Go-1.26-00ADD8.svg)](https://go.dev/)
[![eBPF](https://img.shields.io/badge/eBPF-CO--RE%20BTF-orange.svg)](https://ebpf.io/)
[![CGO](https://img.shields.io/badge/CGO__ENABLED-0-brightgreen.svg)](https://github.com/DhruvPatel284/ringwatch)

<!-- TODO: add architecture diagram URL -->
<!-- ![ringwatch architecture](docs/architecture.png) -->
<!-- TODO: add video demo link -->

---

## Executive Summary

`ringwatch` solves container runtime visibility on Linux Docker hosts without sidecar bloat, kernel module compilation, or CGo dependencies. It attaches CO-RE eBPF tracepoints (`sched_process_exec`, `sys_enter_openat`, `sys_enter_connect`), filters out host OS noise in kernel space via `tracked_cgroups`, enriches events from an in-memory Docker container cache, evaluates pre-compiled YAML rules, and exposes rate-limited alerts alongside loopback-only Prometheus `/metrics` (`127.0.0.1:9090`).

| Layer | Technology |
| --- | --- |
| **Kernel Probes** | C (`libbpf` CO-RE), `/sys/kernel/btf/vmlinux`, `BPF_MAP_TYPE_RINGBUF`, in-kernel `tracked_cgroups` HashMap |
| **User Space** | Go `1.26` (`CGO_ENABLED=0`), `cilium/ebpf`, `bpf2go`, `sync.Pool` decoding, bounded worker pool |
| **Runtime & Scoping** | Docker Engine API (`/containers/json` + `/events`), `cgroup v2` inode resolution, glob-based container scoping |
| **Safety & Ops** | Offline `validate`, host preflight `doctor`, `containment.dry_run`, `systemd` unit, GitHub Actions release pipeline |

---

## Architecture Overview

```text
Linux Kernel (Tracepoints: sched_process_exec, sys_enter_openat, sys_enter_connect)
  │  bpf_get_current_cgroup_id() ∈ tracked_cgroups? (host syscalls exit early)
  ▼
BPF_MAP_TYPE_RINGBUF ("events", 1 MiB shared ring buffer)
  │  zero-copy record read
  ▼
Go Consumer (internal/consumer)
  │  sync.Pool 328-byte struct decode → bounded channel & worker pool (drop metrics on overflow)
  ▼
Enrichment & Lineage (internal/container, internal/lineage)
  │  RWMutex cgroup_id → ContainerInfo cache + bounded (CgroupID, PID) parent-child tree
  ▼
Policy Engine & Containment Gate (internal/policy)
  │  pre-compiled exec/file/net matchers + optional baseline drift + disabled-by-default kill/pause (or dry_run)
  ▼
Alert Dispatcher & Telemetry (internal/alert, internal/telemetry)
  └─► token-bucket rate limiter → JSON stdout / rotating JSONL file / webhook / gRPC + 127.0.0.1:9090/metrics
```

<!-- TODO: add architecture diagram URL -->

---

## Quickstart (From Release Assets — `v0.2.1`)

On a Linux Docker host (kernel `>= 5.8` with `/sys/kernel/btf/vmlinux` enabled):

```bash
# 1. Download v0.2.1 release tarball and SHA-256 checksum
curl -fsSLO https://github.com/DhruvPatel284/ringwatch/releases/download/v0.2.1/ringwatch-v0.2.1-linux-amd64.tar.gz
curl -fsSLO https://github.com/DhruvPatel284/ringwatch/releases/download/v0.2.1/ringwatch-v0.2.1-linux-amd64.tar.gz.sha256
sha256sum -c ringwatch-v0.2.1-linux-amd64.tar.gz.sha256

# 2. Extract and install binary, /etc/ringwatch/config.yaml, default rules, and systemd unit
mkdir -p /tmp/ringwatch-pkg
tar -xzf ringwatch-v0.2.1-linux-amd64.tar.gz -C /tmp/ringwatch-pkg
cd /tmp/ringwatch-pkg
sudo ./deploy/install.sh --bin ./ringwatch

# 3. Verify host prerequisites and configuration offline
sudo ringwatch doctor
ringwatch validate --config /etc/ringwatch/config.yaml

# 4. Enable and start the systemd service
sudo systemctl enable --now ringwatch
sudo journalctl -u ringwatch -f
```

*(To build from source on Ubuntu: `sudo apt install -y make clang llvm bpftool libbpf-dev`, then `make generate && make build`.)*

---

## Configuration, Rules & CLI Reference

### `config.yaml` ([deploy/config.example.yaml](deploy/config.example.yaml))

| Key | Default | Purpose |
| --- | --- | --- |
| `runtime.workers` | `4` | Event consumer worker goroutines |
| `runtime.queue_size` | `1024` | Bounded consumer queue capacity |
| `runtime.log_level` | `info` | Structured `slog` level (`debug`, `info`, `warn`, `error`) |
| `runtime.pprof_addr` | `""` | Optional localhost `pprof` HTTP listener (e.g. `127.0.0.1:6060`) |
| `rules_path` | `/etc/ringwatch/rules/default.yaml` | Primary YAML policy file |
| `metrics_addr` | `127.0.0.1:9090` | Loopback Prometheus `/metrics` listener (empty string disables) |
| `baseline` / `learn_out` | `""` | Optional baseline drift input / learned YAML export path |
| `scope.include_images` | `[]` | Glob patterns of container images to track |
| `scope.include_containers` | `[]` | Glob patterns of container names to track |
| `scope.exclude_containers` | `[]` | Container name patterns to exclude (takes precedence) |
| `containment.enabled` | `false` | Global opt-in for `kill` / `pause` rule actions |
| `containment.dry_run` | `false` | Validate & log intended `kill` / `pause` actions without mutating targets |

### Default Detection Rules ([rules/default.yaml](rules/default.yaml))

| Rule ID | Type | Severity | Detection |
| --- | --- | --- | --- |
| `exec-shell-in-container` | `exec` | `high` | Interactive shell execution (`sh`, `bash`, `ash`, `zsh`) |
| `exec-net-recon-tools` | `exec` | `medium` | Network/download utilities (`curl`, `wget`, `nc`, `ncat`, `netcat`, `socat`, `nmap`) |
| `exec-temp-directory` | `exec` | `critical` | Binary execution from writable temp paths (`/tmp/`, `/var/tmp/`, `/dev/shm/`) |
| `exec-package-manager` | `exec` | `low` | Runtime package manager usage (`apt`, `apt-get`, `apk`, `yum`, `dnf`, `pip`, `pip3`) |

### CLI Subcommands & Key Flags

| Command | Purpose | Key Flags |
| --- | --- | --- |
| `ringwatch [flags]` | Run the eBPF monitor | `--config`, `--rules`, `--rules-dir`, `--metrics-addr`, `--webhook-url`, `--alert-file`, `--enable-containment`, `--containment-dry-run` |
| `ringwatch doctor` | Run Linux host preflight checks | `--json`, `--docker-sock` (default `/var/run/docker.sock`) |
| `ringwatch validate` | Lint config, rules, and baseline offline | `--config`, `--rules`, `--rules-dir`, `--baseline` |
| `ringwatch tail` | Filter JSONL alert streams for debugging | `--file` (defaults to `stdin`), `--severity`, `--container`, `--rule`, `--json` |
| `ringwatch baseline` | Export or diff learned baselines | `export --baseline <file> [--out <file>]`, `diff --baseline <base> --candidate <new>` |

---

## Observability & Security Hardening

- **Loopback-Only Telemetry:** `metrics_addr` defaults to `127.0.0.1:9090` (not `0.0.0.0`), exposing `ringwatch_events_processed_total`, `ringwatch_events_dropped_total`, `ringwatch_policy_evaluations_total`, `ringwatch_policy_matches_total`, `ringwatch_alerts_total`, `ringwatch_tracked_containers`, and processing/evaluation latency histograms. Starter Prometheus and Grafana configs live in `deploy/observability/`.
- **`systemd` Hardening ([deploy/systemd/ringwatch.service](deploy/systemd/ringwatch.service)):**
  - `ExecStartPre=/usr/local/bin/ringwatch validate --config /etc/ringwatch/config.yaml` prevents broken configs from starting.
  - `NoNewPrivileges=true`, `ProtectSystem=strict`, `ProtectHome=true`, `PrivateTmp=true`, and `ReadWritePaths=/etc/ringwatch`.
  - Minimal capability bounding/ambient set: `CAP_BPF CAP_PERFMON CAP_SYS_RESOURCE CAP_SYS_ADMIN CAP_DAC_READ_SEARCH CAP_KILL`.
- **Safe Containment (`dry_run` vs. Live):** Containment is disabled by default (`enabled: false`), guards `PID <= 1`, and supports `containment.dry_run: true` (`--containment-dry-run`) to emit `status: "dry_run"` alerts without signalling processes or pausing containers.

---

## Verified QA & Known Limitations (`v0.2.1`)

- **Verified Environment:** Tested on Ubuntu Linux kernel `7.0.0-56-generic` (`cgroup v2` unified hierarchy, `/sys/kernel/btf/vmlinux` CO-RE ready, `ringwatch doctor` passing, and `ringwatch_alerts_total{status="dispatched"}` incremented on live container events).
- **VirtualBox / Nested VM Caveat:** Under heavy container load on VirtualBox with kernel `7.0.0-56-generic`, CPU soft-lockups/scheduling stalls are a hypervisor scheduling caveat (use `>= 2` vCPUs and hardware virtualization), not a `ringwatch` Go bug.
- **Known `v0.2.1` Limitations:**
  - `deploy/config.example.yaml` currently configures `rules_path` (single file), even though `--rules-dir` (`rules_dir`) is already supported in `internal/config` and `validate`.
  - `ringwatch tail` reads JSONL from `stdin` or `--file`; it does not query `journald` directly (pipe `journalctl -u ringwatch -o cat | ringwatch tail` if needed).
  - Very short-lived containers can exit before `/proc/<pid>/cgroup` inspection completes during `DockerWatcher` sync/start events, causing a logged lookup race warning for that container.

---

## Roadmap / Next Steps

- Expose `rules_dir` and sink examples (`webhook_url`, `alert_file`) directly in `deploy/config.example.yaml`.
- Add `LogsDirectory=ringwatch` in `deploy/systemd/ringwatch.service` for out-of-the-box `/var/log/ringwatch/alerts.jsonl` persistence.
- Improve cgroup metadata caching/resolution resilience for ultra-short-lived containers.
