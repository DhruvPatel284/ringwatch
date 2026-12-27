# Phase 5 Implementation Plan — Packaging, Preflight Doctor & Systemd

> **Scope:** Track B, Phase 5 only. Track A (`bpf/*.c`, `bpf/common.h`, `internal/consumer`, `internal/ebpf`) remains frozen.

## Deliverables Implemented
1. **`ringwatch doctor` Subcommand:**
   - [internal/doctor/doctor.go](../../internal/doctor/doctor.go): Portable `CheckResult`, `Report`, `ParseKernelVersion`, `CheckKernelVersion` (`>= 5.8`), `HasBlockingFailure`, `FormatText`, and `FormatJSON`.
   - [internal/doctor/probe_linux.go](../../internal/doctor/probe_linux.go): `//go:build linux` checks for OS, kernel version (`/proc/sys/kernel/osrelease`), `/sys/kernel/btf/vmlinux` (CO-RE), `/sys/fs/cgroup/cgroup.controllers` (cgroup v2), root/`CAP_BPF`/`CAP_SYS_ADMIN` privileges, and Docker socket reachability.
   - [internal/doctor/probe_other.go](../../internal/doctor/probe_other.go): `//go:build !linux` stub returning a blocking OS failure.
   - [internal/doctor/doctor_test.go](../../internal/doctor/doctor_test.go): Unit tests for kernel version parsing, text/JSON formatting, and blocking failure detection.
   - [cmd/ringwatch/main.go](../../cmd/ringwatch/main.go) & [cmd/ringwatch/main_test.go](../../cmd/ringwatch/main_test.go): Wired `doctor [--json] [--docker-sock <path>]` subcommand.
2. **`systemd` Service & Starter Config:**
   - [deploy/systemd/ringwatch.service](../../deploy/systemd/ringwatch.service): Runs `/usr/local/bin/ringwatch --config /etc/ringwatch/config.yaml` with `ExecStartPre` validation, `on-failure` restart, `journald` logging, and minimal eBPF/cgroup/containment capabilities.
   - [deploy/config.example.yaml](../../deploy/config.example.yaml): Starter `/etc/ringwatch/config.yaml` matching Phase 4 `internal/config` schema.
3. **Install Script & Release Packaging:**
   - [deploy/install.sh](../../deploy/install.sh): `install` / `uninstall [--purge]` script installing binary, starter config, default rules, and `systemd` unit, plus running `validate` and `doctor`.
   - [Makefile](../../Makefile): Added `VERSION`, `DIST_DIR`, and `package-linux` (versioned `linux-amd64` tarball + `.sha256`).
   - [.github/workflows/ci.yml](../../.github/workflows/ci.yml): Added `libbpf-dev` on Linux and `validate --rules ./rules/default.yaml` step.

## Host & Hypervisor Environment Caveats
- **VirtualBox / Nested VM Kernel Scheduling (`7.0.0-56-generic`):** On VirtualBox VMs running Ubuntu kernel `7.0.0-56-generic`, CPU soft-lockup or vCPU scheduling stalls under heavy container/eBPF load are a hypervisor/kernel scheduling caveat (allocate >= 2 vCPUs, enable hardware virtualization/KVM paravirt, and avoid overcommitting host CPU), not a `ringwatch` Go runtime bug.
- **Unverified on Windows:** `ringwatch doctor` Linux probes (`probe_linux.go`), `systemd` unit activation (`systemctl enable --now ringwatch`), `deploy/install.sh`, and `make generate && make package-linux` must be verified on the target Linux Docker host.
