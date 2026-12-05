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

// Mount namespace id of the host. A namespace created from it is an ordinary
// container: it has no ancestors.
const volatile __u64 host_mntns = 0;

#define NESTED_MAX_DEPTH 4

// What is known about a mount namespace. Keep the layout equal to
// struct gadget_nested_mntns in include/gadget/mntns_filter.h and to Entry in
// the Go package.
struct nested_entry {
	// Mount namespace ids are reused. gen tells the namespaces that had
	// the same id apart: every entry gets a new one.
	__u64 gen;
	// Not 0 once the namespace is freed. The entry stays: user space reads
	// the last events of a namespace after it is freed. It is replaced
	// when the id is given to a new namespace.
	__u64 freed;
	// The mount namespaces this one was created from, the nearest first,
	// 0 after the last. ancestor_gen[i] is the generation ancestor[i] had
	// then. An ancestor counts only while its entry still has it.
	__u64 ancestor[NESTED_MAX_DEPTH];
	__u64 ancestor_gen[NESTED_MAX_DEPTH];
};

// Mount namespace id -> struct nested_entry. Keep compatible with the map of
// the same name in include/gadget/mntns_filter.h and with MapSpec in the Go
// package.
//
// Entries are not deleted. Ids are reused, lowest first, so an entry is
// normally replaced by the next namespace with its id. When the map is full
// the entries that were not used for the longest time go first: those of
// freed namespaces are not looked up any more.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__type(key, __u64);
	__type(value, struct nested_entry);
	__uint(max_entries, 16384);
} gadget_nested_mntns_map SEC(".maps");

// Keeps the old mount namespace id between the kprobe and the kretprobe of
// copy_mnt_ns. Key: pid_tgid. Only used when fexit is not available.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, __u64);
	__type(value, __u64);
	__uint(max_entries, 1024);
} ig_nested_start SEC(".maps");

// The generations given by user space (the scan of /proc) have the highest
// bit set.
__u64 ig_nested_next_gen = 1;

// record stores the entry of the mount namespace new_id, created from old_id.
static __always_inline void record(__u64 old_id, __u64 new_id)
{
	struct nested_entry entry;
	struct nested_entry *parent;

	if (new_id == 0 || new_id == old_id)
		return;

	__builtin_memset(&entry, 0, sizeof(entry));
	entry.gen = __sync_fetch_and_add(&ig_nested_next_gen, 1);

	if (old_id != 0 && old_id != host_mntns) {
		parent = bpf_map_lookup_elem(&gadget_nested_mntns_map, &old_id);
		if (!parent || parent->freed) {
			// A namespace that exists since before the tracker
			// started and that the scan gave no entry, or one whose
			// creation was missed: what is there is the entry of an
			// earlier namespace with this id.
			struct nested_entry root;

			__builtin_memset(&root, 0, sizeof(root));
			root.gen = __sync_fetch_and_add(&ig_nested_next_gen, 1);
			bpf_map_update_elem(&gadget_nested_mntns_map, &old_id,
					    &root, parent ? BPF_ANY : BPF_NOEXIST);
			parent = bpf_map_lookup_elem(&gadget_nested_mntns_map,
						     &old_id);
		}
		if (!parent) {
			// An entry of an earlier namespace with this id must
			// not stay.
			bpf_map_delete_elem(&gadget_nested_mntns_map, &new_id);
			return;
		}

		if (parent->ancestor[NESTED_MAX_DEPTH - 1] != 0) {
			// No room for one more: the oldest ancestors are kept,
			// they are the containers. A process cannot push them
			// out by creating namespaces.
			__builtin_memcpy(entry.ancestor, parent->ancestor,
					 sizeof(entry.ancestor));
			__builtin_memcpy(entry.ancestor_gen,
					 parent->ancestor_gen,
					 sizeof(entry.ancestor_gen));
		} else {
			entry.ancestor[0] = old_id;
			entry.ancestor_gen[0] = parent->gen;
			for (int i = 0; i < NESTED_MAX_DEPTH - 1; i++) {
				entry.ancestor[i + 1] = parent->ancestor[i];
				entry.ancestor_gen[i + 1] =
					parent->ancestor_gen[i];
			}
		}
	}

	// Replaces the entry of an earlier namespace with this id, if its end
	// was missed.
	bpf_map_update_elem(&gadget_nested_mntns_map, &new_id, &entry, BPF_ANY);
}

// struct mnt_namespace *copy_mnt_ns(unsigned long flags,
//		struct mnt_namespace *ns, struct user_namespace *user_ns,
//		struct fs_struct *new_fs)
//
// Called for clone() and unshare() with a namespace flag. With CLONE_NEWNS it
// returns a copy of ns, otherwise ns itself.
//
// Two ways to attach, one is loaded. fexit is preferred: a kretprobe has a
// limited number of instances per function, and misses returns when more
// tasks are inside copy_mnt_ns at the same time.
SEC("fexit/copy_mnt_ns")
int BPF_PROG(ig_mntns_copy_fx, unsigned long flags, struct mnt_namespace *ns,
	     struct user_namespace *user_ns, struct fs_struct *new_fs,
	     struct mnt_namespace *new_ns)
{
	if (!(flags & CLONE_NEWNS))
		return 0;
	// NULL or ERR_PTR()
	if (!new_ns || (unsigned long)new_ns >= (unsigned long)-MAX_ERRNO)
		return 0;

	record(BPF_CORE_READ(ns, ns.inum), BPF_CORE_READ(new_ns, ns.inum));
	return 0;
}

SEC("kprobe/copy_mnt_ns")
int BPF_KPROBE(ig_mntns_copy_e, unsigned long flags, struct mnt_namespace *ns)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u64 old;

	if (!(flags & CLONE_NEWNS)) {
		// What a missed return of this task left must not be taken
		// for this call.
		bpf_map_delete_elem(&ig_nested_start, &pid_tgid);
		return 0;
	}

	old = BPF_CORE_READ(ns, ns.inum);
	bpf_map_update_elem(&ig_nested_start, &pid_tgid, &old, BPF_ANY);
	return 0;
}

SEC("kretprobe/copy_mnt_ns")
int BPF_KRETPROBE(ig_mntns_copy_x, struct mnt_namespace *new_ns)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u64 *oldp;
	__u64 old;

	oldp = bpf_map_lookup_elem(&ig_nested_start, &pid_tgid);
	if (!oldp)
		return 0;
	old = *oldp;
	bpf_map_delete_elem(&ig_nested_start, &pid_tgid);

	// NULL or ERR_PTR()
	if (!new_ns || (unsigned long)new_ns >= (unsigned long)-MAX_ERRNO)
		return 0;

	record(old, BPF_CORE_READ(new_ns, ns.inum));
	return 0;
}

// static void free_mnt_ns(struct mnt_namespace *ns)
//
// Called before the id is released, so the entry is marked before the id can
// be given to another namespace.
SEC("kprobe/free_mnt_ns")
int BPF_KPROBE(ig_mntns_free, struct mnt_namespace *ns)
{
	__u64 inum = BPF_CORE_READ(ns, ns.inum);
	struct nested_entry *entry;

	entry = bpf_map_lookup_elem(&gadget_nested_mntns_map, &inum);
	if (entry)
		entry->freed = 1;
	return 0;
}

char _license[] SEC("license") = "GPL";
