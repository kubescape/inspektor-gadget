// SPDX-License-Identifier: (GPL-2.0 WITH Linux-syscall-note) OR Apache-2.0
/* Copyright (c) 2026 The Inspektor Gadget authors */

// Tracks the inheritance of mount namespaces: which mount namespace a new one
// was created from. Gadgets use it to treat a container started inside a
// selected container as part of it (see include/gadget/mntns_filter.h).

#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

#define CLONE_NEWNS 0x00020000
#define MAX_ERRNO 4095

// Mount namespace id of the host. A namespace created from it belongs to an
// ordinary container and is not recorded.
const volatile __u64 host_mntns = 0;

// Mount namespace id -> id of the mount namespace it was created from.
// Keep compatible with the map of the same name in
// include/gadget/mntns_filter.h and with MapSpec in the Go package.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, __u64);
	__type(value, __u64);
	__uint(max_entries, 16384);
} gadget_nested_mntns_map SEC(".maps");

// Keeps the old mount namespace id between the kprobe and the kretprobe of
// copy_mnt_ns. Key: pid_tgid.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, __u64);
	__type(value, __u64);
	__uint(max_entries, 1024);
} ig_nested_start SEC(".maps");

// struct mnt_namespace *copy_mnt_ns(unsigned long flags,
//		struct mnt_namespace *ns, struct user_namespace *user_ns,
//		struct fs_struct *new_fs)
//
// Called for clone() and unshare(). With CLONE_NEWNS it returns a copy of ns,
// otherwise ns itself.
SEC("kprobe/copy_mnt_ns")
int BPF_KPROBE(ig_mntns_copy_e, unsigned long flags, struct mnt_namespace *ns)
{
	__u64 pid_tgid;
	__u64 old;

	if (!(flags & CLONE_NEWNS))
		return 0;

	old = BPF_CORE_READ(ns, ns.inum);
	pid_tgid = bpf_get_current_pid_tgid();
	bpf_map_update_elem(&ig_nested_start, &pid_tgid, &old, BPF_ANY);
	return 0;
}

SEC("kretprobe/copy_mnt_ns")
int BPF_KRETPROBE(ig_mntns_copy_x, struct mnt_namespace *new_ns)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u64 *oldp;
	__u64 old;
	__u64 new;

	oldp = bpf_map_lookup_elem(&ig_nested_start, &pid_tgid);
	if (!oldp)
		return 0;
	old = *oldp;
	bpf_map_delete_elem(&ig_nested_start, &pid_tgid);

	// NULL or ERR_PTR()
	if (!new_ns || (unsigned long)new_ns >= (unsigned long)-MAX_ERRNO)
		return 0;

	new = BPF_CORE_READ(new_ns, ns.inum);
	if (new == 0 || new == old)
		return 0;

	if (old == 0 || old == host_mntns) {
		// Not nested. Ids are reused: make sure that no entry of an
		// earlier namespace with this id is left.
		bpf_map_delete_elem(&gadget_nested_mntns_map, &new);
		return 0;
	}

	bpf_map_update_elem(&gadget_nested_mntns_map, &new, &old, BPF_ANY);
	return 0;
}

// static void free_mnt_ns(struct mnt_namespace *ns)
SEC("kprobe/free_mnt_ns")
int BPF_KPROBE(ig_mntns_free, struct mnt_namespace *ns)
{
	__u64 inum = BPF_CORE_READ(ns, ns.inum);

	bpf_map_delete_elem(&gadget_nested_mntns_map, &inum);
	return 0;
}

char _license[] SEC("license") = "GPL";
