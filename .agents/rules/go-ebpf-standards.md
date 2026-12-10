# Go & eBPF Coding Standards

## C (Kernel Space — `bpf/`)
- Use `vmlinux.h` + `bpf/bpf_helpers.h` + `bpf/bpf_core_read.h` for CO-RE portability.
- Always bound strings and loops explicitly so the eBPF Verifier accepts the bytecode across kernels.
- Use fixed-size, explicitly padded event structs in `bpf/common.h` (e.g., `__u64`, `__u32`, fixed `char[N]`) so C and Go memory layouts match byte-for-byte.
- Prefer `BPF_MAP_TYPE_RINGBUF` over perf buffers; always check for `NULL` return from `bpf_ringbuf_reserve()` and call `bpf_ringbuf_discard()` on early error exits.

## Go (User Space — `cmd/` & `internal/`)
- **Context & Lifecycle:** Pass `ctx context.Context` through all blocking readers, watchers, and sinks. Handle `SIGINT`/`SIGTERM` via `signal.NotifyContext` and detach eBPF links cleanly on exit.
- **Concurrency:** Protect shared caches (`cgroup_id -> ContainerInfo`) with `sync.RWMutex`. Size all channels explicitly and expose drop metrics rather than blocking indefinitely.
- **Memory on Hot Paths:** Reuse decoded event buffers via `sync.Pool` in `internal/consumer`. Pre-compile YAML rules at load time in `internal/policy`.
- **Errors & Logging:** Wrap errors with context (`fmt.Errorf("load bpf objects: %w", err)`). Use standard library `log/slog` with structured key-value fields; never log sensitive env vars or secrets.
- **Testing:** Every new package in `internal/` requires `*_test.go` unit tests runnable without root/Linux. Kernel-dependent tests must use `//go:build linux`.