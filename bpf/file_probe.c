//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include "common.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

/*
 * Map definitions match bpf/exec_probe.c; Go loader binds these via
 * MapReplacements so all probes share one tracked_cgroups and events ringbuf.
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

/*
 * openat(int dfd, const char *filename, int flags, umode_t mode)
 *   ctx->args[0]: dfd
 *   ctx->args[1]: filename (user-space pointer)
 *   ctx->args[2]: flags
 */
SEC("tracepoint/syscalls/sys_enter_openat")
int handle_openat(struct trace_event_raw_sys_enter *ctx)
{
	__u64 cgroup_id = bpf_get_current_cgroup_id();

	/* Drop host OS processes in kernel space before reserving ringbuf memory. */
	if (!bpf_map_lookup_elem(&tracked_cgroups, &cgroup_id)) {
		return 0;
	}

	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		return 0;
	}

	e->timestamp_ns = bpf_ktime_get_ns();
	e->cgroup_id = cgroup_id;
	e->pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
	e->uid = (__u32)bpf_get_current_uid_gid();
	e->event_type = EVENT_TYPE_FILE;
	e->flags = (__u32)BPF_CORE_READ(ctx, args[2]);
	e->addr_family = 0;
	e->dst_port = 0;
	__builtin_memset(e->dst_ip, 0, sizeof(e->dst_ip));

	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	e->ppid = BPF_CORE_READ(task, real_parent, tgid);

	if (bpf_get_current_comm(&e->comm, sizeof(e->comm)) < 0) {
		bpf_ringbuf_discard(e, 0);
		return 0;
	}

	const char *filename_ptr = (const char *)BPF_CORE_READ(ctx, args[1]);
	if (!filename_ptr || bpf_probe_read_user_str(&e->filename, sizeof(e->filename), filename_ptr) < 0) {
		bpf_ringbuf_discard(e, 0);
		return 0;
	}

	bpf_ringbuf_submit(e, 0);
	return 0;
}
