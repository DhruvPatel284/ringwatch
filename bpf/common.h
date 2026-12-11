#ifndef __RINGWATCH_COMMON_H
#define __RINGWATCH_COMMON_H

#define TASK_COMM_LEN    16
#define MAX_FILENAME_LEN 256

#define EVENT_TYPE_EXEC  1
#define EVENT_TYPE_FILE  2

/*
 * struct event is shared byte-for-byte between eBPF C and Go (via bpf2go).
 * Fields are ordered from largest to smallest alignment with explicit sizing
 * and padding so there is zero implicit compiler padding on 64-bit/32-bit targets.
 *
 * Layout (312 bytes total, 8-byte aligned):
 *   [  0..  7] __u64 timestamp_ns
 *   [  8.. 15] __u64 cgroup_id
 *   [ 16.. 19] __u32 pid
 *   [ 20.. 23] __u32 ppid
 *   [ 24.. 27] __u32 uid
 *   [ 28.. 31] __u32 event_type
 *   [ 32.. 35] __u32 flags
 *   [ 36.. 39] __u32 _pad
 *   [ 40.. 55] char  comm[16]
 *   [ 56..311] char  filename[256]
 */
struct event {
	__u64 timestamp_ns;
	__u64 cgroup_id;
	__u32 pid;
	__u32 ppid;
	__u32 uid;
	__u32 event_type;
	__u32 flags;
	__u32 _pad;
	char comm[TASK_COMM_LEN];
	char filename[MAX_FILENAME_LEN];
};

#endif /* __RINGWATCH_COMMON_H */
