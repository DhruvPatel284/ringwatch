# ringwatch

**Single-binary eBPF container runtime security & syscall monitor for Linux Docker hosts**

[![Release](https://img.shields.io/badge/release-v0.2.3-blue.svg)](https://github.com/DhruvPatel284/ringwatch/releases)
[![Go](https://img.shields.io/badge/Go-1.26-00ADD8.svg)](https://go.dev/)
[![eBPF](https://img.shields.io/badge/eBPF-CO--RE%20BTF-orange.svg)](https://ebpf.io/)
[![CGO](https://img.shields.io/badge/CGO__ENABLED-0-brightgreen.svg)](https://github.com/DhruvPatel284/ringwatch)

![ringwatch architecture](docs/architecture.png)
<!-- TODO: add video demo link -->

---

## Executive Summary

`ringwatch` provides container runtime visibility on Linux Docker hosts without sidecar bloat, kernel module compilation, or CGo dependencies. It attaches CO-RE eBPF tracepoints (`sched_process_exec`, `sys_enter_openat`/`open`/`openat2`, `sys_enter_connect`), filters out host OS noise in kernel space via `tracked_cgroups`, tracks kernel ring buffer drops via a per-CPU `ringbuf_drops` map, enriches events from an in-memory Docker container cache, evaluates pre-compiled YAML rules, and exposes rate-limited alerts alongside loopback-only Prometheus `/metrics` (`127.0.0.1:9090`).

| Layer | Technology |
| --- | --- |
| **Kernel Probes** | C (`libbpf` CO-RE), `/sys/kernel/btf/vmlinux`, `BPF_MAP_TYPE_RINGBUF`, `tracked_cgroups` HashMap, `ringbuf_drops` per-CPU array |
| **User Space** | Go `1.26` (`CGO_ENABLED=0`), `cilium/ebpf`, `bpf2go`, `sync.Pool` decoding, bounded worker pool |
| **Runtime & Scoping** | Docker Engine API (`/containers/json` + `/events` with subscribe-before-sync & stale pruning), `cgroup v2`, glob scoping |
| **Safety & Ops** | Offline `validate`, host preflight `doctor`, `containment.dry_run`, async retrying webhook sink, rotating JSONL sink, `systemd` |

---

## Architecture Overview

```text
Linux Kernel (Tracepoints: sched_process_exec, sys_enter_openat/open/openat2, sys_enter_connect)
  │  bpf_get_current_cgroup_id() ∈ tracked_cgroups? (host syscalls exit early; failed reserves increment ringbuf_drops)
  ▼
BPF_MAP_TYPE_RINGBUF ("events", 1 MiB shared ring buffer)
  │  ringbuf.Reader.Read()
  ▼
Go Consumer (internal/consumer)
  │  sync.Pool 328-byte struct decode → bounded channel & worker pool (drop metrics on overflow)
  ▼
Enrichment, Path Resolution & Lineage (internal/container, internal/policy, internal/lineage)
  │  RWMutex cgroup_id → ContainerInfo cache + /proc/<pid>/cwd relative path resolution + best-effort lineage tree
  ▼
Policy Engine & Containment Gate (internal/policy)
  │  pre-compiled exec/file/net matchers + optional baseline drift + disabled-by-default kill/pause (or dry_run)
  ▼
Alert Dispatcher & Telemetry (internal/alert, internal/telemetry)
  └─► token-bucket rate limiter → JSON stdout / rotating JSONL file / async retrying webhook + 127.0.0.1:9090/metrics
```

---

## Quickstart (Release `v0.2.3`)

On a Linux Docker host (`amd64`, kernel `>= 5.8` with `/sys/kernel/btf/vmlinux` enabled):

```bash
# 1. Download and verify the release
mkdir -p ringwatch-v0.2.3 && cd ringwatch-v0.2.3
BASE=https://github.com/DhruvPatel284/ringwatch/releases/download/v0.2.3
curl -fsSLO $BASE/ringwatch-v0.2.3-linux-amd64.tar.gz
curl -fsSLO $BASE/ringwatch-v0.2.3-linux-amd64.tar.gz.sha256
sha256sum -c ringwatch-v0.2.3-linux-amd64.tar.gz.sha256
tar -xzf ringwatch-v0.2.3-linux-amd64.tar.gz

# 2. Install the binary, config, default rules and systemd unit
sudo ./deploy/install.sh --bin ./ringwatch

# 3. Enable the alert file, check the host, and start the service
sudo sed -i 's|^alert_file: ""|alert_file: /var/log/ringwatch/alerts.jsonl|' /etc/ringwatch/config.yaml
sudo ringwatch doctor
sudo ringwatch validate --config /etc/ringwatch/config.yaml
sudo systemctl enable --now ringwatch
```

### Try It

```bash
# Terminal 1: follow alerts
sudo ringwatch tail --file /var/log/ringwatch/alerts.jsonl --follow

# Terminal 2: start a long-running container, then trigger rules with docker exec
docker run -d --name ringwatch-demo alpine:3.20 sleep infinity
sleep 3
docker exec ringwatch-demo sh -c id                      # shell in container
docker exec ringwatch-demo apk --version                 # package manager
docker exec ringwatch-demo sh -c 'cp /bin/busybox /tmp/sleep && cd /tmp && ./sleep 5'   # relative exec from /tmp

# Clean up
docker rm -f ringwatch-demo
```

Alerts also go to the journal: `sudo journalctl -u ringwatch -o cat -f | ringwatch tail`.

### Build From Source

Requires Go `1.26`.

```bash
sudo apt install -y make clang llvm bpftool libbpf-dev
make generate && make build
sudo ./bin/ringwatch --rules ./rules/default.yaml
```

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
| `rules_dir` | `""` | Optional directory of layered `*.yaml` / `*.yml` rule files, loaded in sorted order; a later rule with the same ID overrides an earlier one |
| `metrics_addr` | `127.0.0.1:9090` | Loopback Prometheus `/metrics` listener (empty string disables) |
| `webhook_url` | `""` | Optional HTTP webhook URL (delivered via bounded async queue with 2 retries) |
| `alert_file` | `""` | Optional rotating JSONL alert log path (e.g. `/var/log/ringwatch/alerts.jsonl`) |
| `alert_file_max_mb` / `alert_file_backups` | `10` / `3` | Rotation size threshold (MiB) and backup file count |
| `baseline` / `learn_out` | `""` | Optional baseline drift input / learned YAML export path |
| `scope.include_images` / `include_containers` / `exclude_containers` | `[]` | Glob patterns for container tracking (`exclude_containers` takes precedence) |
| `containment.enabled` / `containment.dry_run` | `false` / `false` | Global opt-in for `kill`/`pause` actions and non-mutating `dry_run` mode |

### Default Detection Rules ([rules/default.yaml](rules/default.yaml))

All four rules in `rules/default.yaml` are `exec` rules:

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
| `ringwatch tail` | Filter JSONL alert streams | `--file`, `--follow` / `-f` (rotation-aware), `--severity`, `--container`, `--rule`, `--json` |
| `ringwatch baseline` | Export or diff learned baselines | `export --baseline <file> [--out <file>]`, `diff --baseline <base> --candidate <new>` |

---

## Observability & Security Hardening

- **Loopback-Only Telemetry:** `metrics_addr` defaults to `127.0.0.1:9090`, exposing `ringwatch_events_processed_total`, `ringwatch_events_dropped_total` (including `reason="kernel_ringbuf_full"` and `reason="queue_full"`), `ringwatch_policy_evaluations_total`, `ringwatch_policy_matches_total`, `ringwatch_alerts_total`, `ringwatch_tracked_containers`, and processing/evaluation latency histograms. Starter Prometheus and Grafana configs live in `deploy/observability/`.
- **`systemd` Hardening ([deploy/systemd/ringwatch.service](deploy/systemd/ringwatch.service)):**
  - `ExecStartPre=/usr/local/bin/ringwatch validate --config /etc/ringwatch/config.yaml` prevents invalid configs from starting.
  - `NoNewPrivileges=true`, `ProtectSystem=strict`, `ProtectHome=true`, `PrivateTmp=true`, `LogsDirectory=ringwatch` (creates `/var/log/ringwatch`), and `ReadWritePaths=/etc/ringwatch`.
  - Grants `CAP_BPF CAP_PERFMON CAP_SYS_RESOURCE CAP_SYS_ADMIN CAP_DAC_READ_SEARCH CAP_KILL CAP_SYS_PTRACE` for eBPF loading, `/proc/<pid>/cgroup` and `/proc/<pid>/cwd` reads, and optional `kill` containment.
- **Safe Containment (`dry_run` vs. Live):** Containment is disabled by default (`enabled: false`), guards `PID <= 1`, and supports `containment.dry_run: true` (`--containment-dry-run`) to emit `status: "dry_run"` alerts without signalling processes or pausing containers. Note: containment runs before alert rate-limiting so suppressed alerts can still trigger containment, and every containment result is logged explicitly.

---

## Verified QA & Known Limitations

- **Verified on a live host:** Ubuntu kernel `7.0.0-56-generic` (`cgroup v2`, BTF), using the `v0.2.2` release binary with the `CAP_SYS_PTRACE` unit change from `v0.2.3`: `doctor`, `exec`/`file`/`net` detection, relative paths, `dry_run`, live `kill` and `pause`, resync after a Docker restart, webhook delivery and failure, baseline drift, a short load test, and start after reboot. The released `v0.2.3` package was then installed on the same VM, and relative-path detection was confirmed.
- **Not yet verified:** the `openat2` tracepoint, kernel ring buffer drops under overload, and the Docker image build.
- **Known Limitations:**
  - **`openat` with a directory handle:** a relative path is resolved against the working directory, not the directory handle, so the reported path can be wrong.
  - **Container startup race:** Tracking begins only after Docker's `start` event, so the very first process spawned at container startup can be missed; ultra-short-lived containers can also exit before `/proc/<pid>/cgroup` inspection completes.
  - **Relative path resolution race:** Relative paths (e.g. `cd /tmp && ./evil`) are resolved via `/proc/<pid>/cwd` in user space, which can fail if the process exits before lookup.
  - **Best-effort process lineage:** Process exits are not tracked, and concurrent consumer workers can process a child event before its parent `exec`.
  - **VirtualBox / Nested VM Caveat:** Under heavy container load on VirtualBox with kernel `7.0.0-56-generic`, CPU soft-lockups/scheduling stalls are a hypervisor scheduling caveat (use `>= 2` vCPUs and hardware virtualization), not a `ringwatch` Go bug.

---

## License

Licensed under the [MIT License](LICENSE), except the eBPF programs in `bpf/`, which are dual BSD/GPL.