#ifndef __RINGWATCH_COMMON_H
#define __RINGWATCH_COMMON_H

#define TASK_COMM_LEN    16
#define MAX_FILENAME_LEN 256

#define EVENT_TYPE_EXEC  1
#define EVENT_TYPE_FILE  2
#define EVENT_TYPE_NET   3

#ifndef AF_INET
#define AF_INET          2
#endif
#ifndef AF_INET6
#define AF_INET6         10
#endif

/*
 * struct event is shared byte-for-byte between eBPF C and Go (via bpf2go).
 * Fields are ordered from largest to smallest alignment with explicit sizing
 * so there is zero implicit compiler padding on 64-bit/32-bit targets.
 *
 * Layout (328 bytes total, 8-byte aligned):
 *   [  0..  7] __u64 timestamp_ns
 *   [  8.. 15] __u64 cgroup_id
 *   [ 16.. 19] __u32 pid
 *   [ 20.. 23] __u32 ppid
 *   [ 24.. 27] __u32 uid
 *   [ 28.. 31] __u32 event_type
 *   [ 32.. 35] __u32 flags
 *   [ 36.. 37] __u16 addr_family
 *   [ 38.. 39] __u16 dst_port
 *   [ 40.. 55] __u8  dst_ip[16]
 *   [ 56.. 71] char  comm[16]
 *   [ 72..327] char  filename[256]
 */
struct event {
	__u64 timestamp_ns;
	__u64 cgroup_id;
	__u32 pid;
	__u32 ppid;
	__u32 uid;
	__u32 event_type;
	__u32 flags;
	__u16 addr_family;
	__u16 dst_port;
	__u8 dst_ip[16];
	char comm[TASK_COMM_LEN];
	char filename[MAX_FILENAME_LEN];
};

/* Force clang to emit struct event into .BTF for bpf2go -type event. */
const struct event *unused_event __attribute__((unused));

#endif /* __RINGWATCH_COMMON_H */
