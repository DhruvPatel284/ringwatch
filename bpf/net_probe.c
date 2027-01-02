//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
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

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} ringbuf_drops SEC(".maps");

/*
 * connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen)
 *   ctx->args[0]: sockfd
 *   ctx->args[1]: addr (user-space pointer)
 *   ctx->args[2]: addrlen
 */
SEC("tracepoint/syscalls/sys_enter_connect")
int handle_connect(struct trace_event_raw_sys_enter *ctx)
{
	__u64 cgroup_id = bpf_get_current_cgroup_id();

	/* Drop host OS processes in kernel space before reading user memory. */
	if (!bpf_map_lookup_elem(&tracked_cgroups, &cgroup_id)) {
		return 0;
	}

	const struct sockaddr *addr = (const struct sockaddr *)BPF_CORE_READ(ctx, args[1]);
	__u32 addrlen = (__u32)BPF_CORE_READ(ctx, args[2]);
	if (!addr || addrlen < sizeof(__u16)) {
		return 0;
	}

	__u16 family = 0;
	if (bpf_probe_read_user(&family, sizeof(family), &addr->sa_family) < 0) {
		return 0;
	}
	if (family != AF_INET && family != AF_INET6) {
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
	e->event_type = EVENT_TYPE_NET;
	e->flags = 0;
	e->addr_family = family;
	e->dst_port = 0;
	__builtin_memset(e->dst_ip, 0, sizeof(e->dst_ip));
	e->filename[0] = '\0';

	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	e->ppid = BPF_CORE_READ(task, real_parent, tgid);

	if (bpf_get_current_comm(&e->comm, sizeof(e->comm)) < 0) {
		bpf_ringbuf_discard(e, 0);
		return 0;
	}

	if (family == AF_INET) {
		if (addrlen < sizeof(struct sockaddr_in)) {
			bpf_ringbuf_discard(e, 0);
			return 0;
		}
		struct sockaddr_in sin = {};
		if (bpf_probe_read_user(&sin, sizeof(sin), addr) < 0) {
			bpf_ringbuf_discard(e, 0);
			return 0;
		}
		e->dst_port = bpf_ntohs(sin.sin_port);
		__builtin_memcpy(e->dst_ip, &sin.sin_addr.s_addr, 4);
	} else {
		if (addrlen < sizeof(struct sockaddr_in6)) {
			bpf_ringbuf_discard(e, 0);
			return 0;
		}
		struct sockaddr_in6 sin6 = {};
		if (bpf_probe_read_user(&sin6, sizeof(sin6), addr) < 0) {
			bpf_ringbuf_discard(e, 0);
			return 0;
		}
		e->dst_port = bpf_ntohs(sin6.sin6_port);
		__builtin_memcpy(e->dst_ip, &sin6.sin6_addr, 16);
	}

	bpf_ringbuf_submit(e, 0);
	return 0;
}
