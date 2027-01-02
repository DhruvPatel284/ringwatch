//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include "common.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

/*
 * tracked_cgroups holds cgroup_ids belonging to active containers.
 * Populated and pruned from Go user space via Docker container sync/events.
 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u64);
	__type(value, __u8);
} tracked_cgroups SEC(".maps");

/*
 * events is the shared ring buffer for emitting matched container events
 * to the Go consumer without per-CPU ordering issues.
 */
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

SEC("tracepoint/sched/sched_process_exec")
int handle_exec(struct trace_event_raw_sched_process_exec *ctx)
{
	__u64 cgroup_id = bpf_get_current_cgroup_id();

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
	e->event_type = EVENT_TYPE_EXEC;
	e->flags = 0;
	e->addr_family = 0;
	e->dst_port = 0;
	__builtin_memset(e->dst_ip, 0, sizeof(e->dst_ip));

	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	e->ppid = BPF_CORE_READ(task, real_parent, tgid);

	if (bpf_get_current_comm(&e->comm, sizeof(e->comm)) < 0) {
		bpf_ringbuf_discard(e, 0);
		return 0;
	}

	__u32 fname_off = BPF_CORE_READ(ctx, __data_loc_filename) & 0xFFFF;
	if (bpf_probe_read_str(&e->filename, sizeof(e->filename), (const void *)ctx + fname_off) < 0) {
		bpf_ringbuf_discard(e, 0);
		return 0;
	}

	bpf_ringbuf_submit(e, 0);
	return 0;
}
