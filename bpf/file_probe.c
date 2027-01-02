//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include "common.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

/*
 * Map definitions match bpf/exec_probe.c; Go loader binds these via
 * MapReplacements so all probes share tracked_cgroups, events, and ringbuf_drops.
 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u64);
	__type(value, __u8);
} tracked_cgroups SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 20); /* 1 MiB */
} events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} ringbuf_drops SEC(".maps");

static __always_inline int emit_file_event(__u64 cgroup_id, const char *filename_ptr, __u32 flags)
{
	/* Drop host OS processes in kernel space before reserving ringbuf memory. */
	if (!bpf_map_lookup_elem(&tracked_cgroups, &cgroup_id)) {
		return 0;
	}

	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		__u32 zero = 0;
		__u64 *drops = bpf_map_lookup_elem(&ringbuf_drops, &zero);
		if (drops) {
			(*drops)++;
		}
		return 0;
	}

	e->timestamp_ns = bpf_ktime_get_ns();
	e->cgroup_id = cgroup_id;
	e->pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
	e->uid = (__u32)bpf_get_current_uid_gid();
	e->event_type = EVENT_TYPE_FILE;
	e->flags = flags;
	e->addr_family = 0;
	e->dst_port = 0;
	__builtin_memset(e->dst_ip, 0, sizeof(e->dst_ip));

	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	e->ppid = BPF_CORE_READ(task, real_parent, tgid);

	if (bpf_get_current_comm(&e->comm, sizeof(e->comm)) < 0) {
		bpf_ringbuf_discard(e, 0);
		return 0;
	}

	if (!filename_ptr || bpf_probe_read_user_str(&e->filename, sizeof(e->filename), filename_ptr) < 0) {
		bpf_ringbuf_discard(e, 0);
		return 0;
	}

	bpf_ringbuf_submit(e, 0);
	return 0;
}

/*
 * openat(int dfd, const char *filename, int flags, umode_t mode)
 */
SEC("tracepoint/syscalls/sys_enter_openat")
int handle_openat(struct trace_event_raw_sys_enter *ctx)
{
	__u64 cgroup_id = bpf_get_current_cgroup_id();
	const char *filename_ptr = (const char *)BPF_CORE_READ(ctx, args[1]);
	__u32 flags = (__u32)BPF_CORE_READ(ctx, args[2]);
	return emit_file_event(cgroup_id, filename_ptr, flags);
}

/*
 * open(const char *filename, int flags, umode_t mode) — used on x86-64 (e.g., musl/Alpine).
 */
SEC("tracepoint/syscalls/sys_enter_open")
int handle_open(struct trace_event_raw_sys_enter *ctx)
{
	__u64 cgroup_id = bpf_get_current_cgroup_id();
	const char *filename_ptr = (const char *)BPF_CORE_READ(ctx, args[0]);
	__u32 flags = (__u32)BPF_CORE_READ(ctx, args[1]);
	return emit_file_event(cgroup_id, filename_ptr, flags);
}

/*
 * openat2(int dfd, const char *filename, struct open_how *how, size_t usize)
 * struct open_how begins with __u64 flags.
 */
SEC("tracepoint/syscalls/sys_enter_openat2")
int handle_openat2(struct trace_event_raw_sys_enter *ctx)
{
	__u64 cgroup_id = bpf_get_current_cgroup_id();
	const char *filename_ptr = (const char *)BPF_CORE_READ(ctx, args[1]);
	const void *how_ptr = (const void *)BPF_CORE_READ(ctx, args[2]);
	__u64 how_flags = 0;
	if (how_ptr) {
		bpf_probe_read_user(&how_flags, sizeof(how_flags), how_ptr);
	}
	return emit_file_event(cgroup_id, filename_ptr, (__u32)how_flags);
}
