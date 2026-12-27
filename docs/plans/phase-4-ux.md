# Phase 4 Implementation Plan — Config UX, Container Scoping, Validation & Dry-Run

> **Scope:** Track B, Phase 4 only. Track A (`bpf/*.c`, `bpf/common.h`, `internal/consumer`, `internal/ebpf`) is frozen and must not be modified.

## Existing Files Inspected
- [cmd/ringwatch/main.go](../../cmd/ringwatch/main.go): Parses flags via `config.ParseFlags(os.Args[1:])`, configures `slog`, sets up `signal.NotifyContext`, and calls `run(ctx, cfg, logger)`. No subcommand dispatch exists yet.
- [cmd/ringwatch/run_linux.go](../../cmd/ringwatch/run_linux.go): Wires `policy.LoadEngineFromFile`, `policy.Baseline`, `telemetry.Metrics`, `telemetry.ServePprof`, `ebpf.NewLoader`, `lineage.Tree`, `container.NewDockerWatcher`, `alert.NewDispatcher` (`JSONStdoutSink`), `policy.NewContainmentExecutor`, and `consumer.NewReader`.
- [cmd/ringwatch/run_other.go](../../cmd/ringwatch/run_other.go): `//go:build !linux` stub returning an unsupported-OS error.
- [internal/config/config.go](../../internal/config/config.go): Defines `Config` (`RulesPath`, `Workers`, `QueueSize`, `LogLevel`, `MetricsAddr`, `PprofAddr`, `LearnOut`, `BaselinePath`, `EnableContainment`), `Default()`, `ParseFlags(args []string)`, `Validate()`, and `SlogLevel()`.
- [internal/config/config_test.go](../../internal/config/config_test.go): Unit tests for flag parsing and validation.
- [internal/container/docker.go](../../internal/container/docker.go): `DockerWatcher` (`Sync`, `Watch`, `PauseContainer`) tracks all running containers via `CgroupHooks.OnTrack` / `OnUntrack` without include/exclude filtering.
- [internal/container/cache.go](../../internal/container/cache.go): Thread-safe `Cache` storing `ContainerInfo` by container ID and cgroup ID.
- [internal/policy/containment.go](../../internal/policy/containment.go): `SafeContainmentExecutor` (`ContainmentConfig{Enabled, Killer, Pauser}`) with `ContainmentStatusNone`, `ContainmentStatusApplied`, `ContainmentStatusSkippedDisabled`, `ContainmentStatusFailed`.
- [internal/policy/containment_test.go](../../internal/policy/containment_test.go): Unit tests for `SafeContainmentExecutor`.

---

## Step-by-Step Implementation Plan

### Step 4.1 — Declarative `--config` YAML + CLI Override Precedence
- **Target files:** `internal/config/config.go`, `internal/config/config_test.go`
- **Changes:**
  - Add `--config` flag (optional path to a YAML config file) using `go.yaml.in/yaml/v3` (already in `go.mod`).
  - Support nested or structured YAML fields mapping cleanly to `Config` (including new Phase 4 fields: container scoping and `containment.dry_run`).
  - Enforce precedence: **Defaults < YAML `--config` file < explicitly passed CLI flags** (using `fs.Visit` to detect which flags were explicitly set on the command line).
  - Reject unknown YAML fields (`KnownFields(true)`) so typos in config files fail fast during `ParseFlags` / `validate`.
- **Tests:**
  - YAML file loads all fields cleanly.
  - Explicit CLI flags override values from `--config`.
  - Unset CLI flags preserve values from `--config` (not overwritten by defaults).
  - Missing file or unknown YAML keys return contextual errors.

### Step 4.2 — Container Include/Exclude Scoping
- **Target files:** `internal/config/config.go`, `internal/container/docker.go` (and/or a small filter helper in `internal/container/`), `cmd/ringwatch/run_linux.go`
- **Changes:**
  - Add container scoping config (e.g., `ScopeConfig` with `IncludeNames`, `ExcludeNames`, `IncludeImages`, `ExcludeImages`, `IncludeLabels`, `ExcludeLabels` — exact field names finalized in Step 4.1/4.2).
  - Apply the filter in `DockerWatcher` during `Sync` and `Watch` (before `cache.Upsert` / `hooks.OnTrack`) so excluded containers are never added to `tracked_cgroups` in eBPF.
  - If a container is excluded, ensure no cgroup tracking or alert noise is generated for it.
- **Tests:**
  - Unit tests in `internal/container/` verifying include/exclude matching on container name, image, and labels (including exclude-takes-precedence-over-include semantics).

### Step 4.3 — Offline `validate` Subcommand
- **Target files:** `cmd/ringwatch/main.go`, `internal/config/config.go`
- **Changes:**
  - Support `ringwatch validate [flags]` in `cmd/ringwatch/main.go` (preserving backward compatibility when no subcommand is given, i.e., `ringwatch --rules ...` still runs the agent).
  - `validate` parses `--config` / `--rules` / `--baseline`, runs `cfg.Validate()`, `policy.LoadEngineFromFile(cfg.RulesPath)`, and (if `cfg.BaselinePath != ""`) `policy.LoadBaselineFromFile(...)`.
  - Works cross-platform (Windows, macOS, Linux) without root, Docker, or eBPF.
  - Prints a concise summary (or structured JSON/text) and exits `0` on valid inputs or non-zero on invalid config/rules/baseline.
- **Tests:**
  - Unit/CLI tests verifying `validate` succeeds on `rules/default.yaml` and fails cleanly on invalid YAML, missing files, or invalid rule schemas.

### Step 4.4 — `containment.dry_run` Mode
- **Target files:** `internal/policy/containment.go`, `internal/policy/containment_test.go`, `internal/config/config.go`, `cmd/ringwatch/run_linux.go`
- **Changes:**
  - Add `DryRun bool` to `policy.ContainmentConfig` and `SafeContainmentExecutor`, plus `--containment-dry-run` / `containment.dry_run` in `internal/config/config.go`.
  - Add `ContainmentStatusDryRun = "dry_run"` (or equivalent clear status constant) in `internal/policy/containment.go`.
  - When `DryRun` is true (and `Enabled` is true, or when dry-run is explicitly enabled), validate target preconditions (`PID > 1`, `Container.ID != ""`, etc.) and return `ContainmentStatus{Action: action, Status: ContainmentStatusDryRun, Message: "dry-run: would ..."}` **without** calling `killer.KillProcess` or `pauser.PauseContainer`.
  - Wire `DryRun` in `cmd/ringwatch/run_linux.go`.
- **Tests:**
  - Verify `killer` and `pauser` mocks are **never** invoked when `DryRun` is true, while precondition checks (e.g., `PID <= 1`, missing container ID) still report `failed`.

---

## Acceptance Checks (Phase 4 Gate)
1. `gofmt -l .` returns no unformatted files (or no newly introduced formatting diffs).
2. `go vet ./...` exits `0` on host OS.
3. `go test -race ./...` passes across all packages without root or a Linux kernel.
4. `go run ./cmd/ringwatch validate --rules ./rules/default.yaml` exits `0` on both Windows and Linux.
5. `GOOS=linux GOARCH=amd64 go vet ./...` reports zero errors in `cmd/ringwatch`, `internal/config`, `internal/container`, and `internal/policy` (only expected `bpf2go`-generated symbols in `internal/ebpf/loader.go` when `make generate` has not been run).
