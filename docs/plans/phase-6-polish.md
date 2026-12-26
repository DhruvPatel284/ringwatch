# Phase 6 Implementation Plan — Layered Rules, Noise Filtering, Sinks & Observability

> **Scope:** Track B, Phase 6 only. Track A (`bpf/*.c`, `bpf/common.h`, `internal/consumer`, `internal/ebpf`) remains frozen.

## Deliverables Implemented
1. **Layered Rule Loading (`rules.d/`):**
   - [internal/policy/layered.go](../../internal/policy/layered.go) & [layered_test.go](../../internal/policy/layered_test.go): Added `LoadPolicyDir`, `LoadPolicyFiles`, and `LoadEngineFromSources` for deterministic lexicographical loading and ID-based rule overrides.
   - Wired into `validate` ([cmd/ringwatch/main.go](../../cmd/ringwatch/main.go)) and Linux runtime ([cmd/ringwatch/run_linux.go](../../cmd/ringwatch/run_linux.go)).
2. **Baseline Drift Noise Filtering & CLI Helpers:**
   - [internal/policy/baseline.go](../../internal/policy/baseline.go) & [baseline_noise_test.go](../../internal/policy/baseline_noise_test.go): Added `DefaultNoiseFilePatterns` (`/proc/self/fd/*`, `/proc/*/fd/*`, `/dev/pts/ptmx`, `/dev/pts/*`, `*.so`, `*.so.*`), `IsNoisyFilePath`, configurable `IgnoreFilePatterns` / `DisableDefaultNoiseFilter`, and `DiffBaselines`.
   - [cmd/ringwatch/main.go](../../cmd/ringwatch/main.go): Added `ringwatch baseline export` and `ringwatch baseline diff`.
3. **Production Alert Sinks & Operator `tail`:**
   - [internal/alert/file_sink.go](../../internal/alert/file_sink.go) & [file_sink_test.go](../../internal/alert/file_sink_test.go): Added size-based `RotatingFileSink` and unit test verifying `Dispatcher` `OnSinkError` (`ringwatch_alerts_total{status="sink_error"}`).
   - [internal/config/config.go](../../internal/config/config.go) & [cmd/ringwatch/run_linux.go](../../cmd/ringwatch/run_linux.go): Added `--webhook-url`, `--alert-file`, `--alert-file-max-mb`, and `--alert-file-backups` wiring.
   - [internal/alert/tail.go](../../internal/alert/tail.go) & [tail_test.go](../../internal/alert/tail_test.go) + [cmd/ringwatch/main.go](../../cmd/ringwatch/main.go): Added `ringwatch tail` with `--severity`, `--container`, `--rule`, `--file`, and `--json`.
4. **Observability Assets & Quickstart:**
   - [deploy/observability/prometheus.yml](../../deploy/observability/prometheus.yml) and [deploy/observability/grafana-dashboard.json](../../deploy/observability/grafana-dashboard.json) aligned with `internal/telemetry/metrics.go`.
   - Updated [README.md](../../README.md) with 5-command Quickstart, alert/dry-run fixtures, and `Known Environment Caveats`.
