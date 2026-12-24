// SPDX-License-Identifier: (GPL-2.0 WITH Linux-syscall-note) OR Apache-2.0
/* Copyright (c) 2026 The Inspektor Gadget authors */

// Tracks the inheritance of mount namespaces: which mount namespace a new one
// was created from. Gadgets use it to treat a container started inside a
// selected container as part of it (see include/gadget/mntns_filter.h).

#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

// Mount namespace id of the host. A namespace created from it is an ordinary
// container: it gets no entry.
const volatile __u64 host_mntns = 0;

#define NESTED_MAX_DEPTH 4

// What is known about a mount namespace. Keep the layout equal to
// struct gadget_nested_mntns in include/gadget/mntns_filter.h and to Entry in
// the Go package.
struct nested_entry {
	// Mount namespace ids are reused. gen tells the namespaces that had
	// the same id apart: every entry of an id gets another one.
	__u64 gen;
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
// It holds the namespaces that were created inside another namespace than the
// one of the host, and the namespaces they were created from. The kernel
// gives no stable event for the end of a mount namespace: user space deletes
// the entries of the namespaces that have no process any more. An LRU map, so
// that a full map drops entries instead of refusing new ones.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__type(key, __u64);
	__type(value, struct nested_entry);
	__uint(max_entries, 16384);
} gadget_nested_mntns_map SEC(".maps");

// The network namespaces that hold a nested container: the network namespace
// of each task that created a mount namespace inside another one than the one
// of the host. Key: network namespace id. Keep compatible with the map of the
// same name in include/gadget/filter.h and with NetnsMapSpec in the Go
// package.
//
// A nested container with a network namespace of its own sends its packets
// through the network namespace it was created in, where no socket matches
// them. A network gadget keeps such a packet only in the network namespaces
// of this map. User space adds the namespaces that exist when the tracker
// starts and deletes the ones that hold no nested container any more.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__type(key, __u32);
	__type(value, __u32);
	__uint(max_entries, 4096);
} gadget_nested_netns_map SEC(".maps");

// What unshare() needs from its entry at its exit.
struct unshare_enter {
	__u64 mntns;
	__u32 netns;
};

// Keeps the namespaces of a task between the entry and the exit of
// unshare(). Key: pid_tgid. An LRU map: an entry whose exit never came (a
// task killed inside the system call) must not stay for ever.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__type(key, __u64);
	__type(value, struct unshare_enter);
	__uint(max_entries, 1024);
} ig_nested_unshare SEC(".maps");

// new_gen returns a generation for a new entry of an id. prev is the entry
// the id has now, if any. Two namespaces cannot get the same id at the same
// time of the clock unless the clock is coarse: then the generation of the
// entry that is replaced is counted up.
//
// The generations given by user space (the scan of /proc) have the highest
// bit set.
static __always_inline __u64 new_gen(struct nested_entry *prev)
{
	__u64 gen = bpf_ktime_get_ns();

	if (prev && prev->gen >= gen)
		gen = prev->gen + 1;
	return gen;
}

static __always_inline __u64 task_mntns(struct task_struct *task)
{
	return BPF_CORE_READ(task, nsproxy, mnt_ns, ns.inum);
}

static __always_inline __u32 task_netns(struct task_struct *task)
{
	return BPF_CORE_READ(task, nsproxy, net_ns, ns.inum);
}

// record stores the entry of the mount namespace new_id, created from old_id
// by a task that was in the network namespace netns.
static __always_inline void record(__u64 old_id, __u64 new_id, __u32 netns)
{
	__u32 one = 1;

	struct nested_entry entry;
	struct nested_entry *parent;

	if (new_id == 0 || new_id == old_id)
		return;

	if (old_id == 0 || old_id == host_mntns) {
		// An ordinary container. What an earlier namespace with this
		// id left must not stay.
		bpf_map_delete_elem(&gadget_nested_mntns_map, &new_id);
		return;
	}

	parent = bpf_map_lookup_elem(&gadget_nested_mntns_map, &old_id);
	if (!parent) {
		// The first namespace created from old_id: a container, or a
		// namespace that exists since before the tracker started.
		// When two tasks get here at once, both use the entry that
		// was stored first.
		struct nested_entry root;

		__builtin_memset(&root, 0, sizeof(root));
		root.gen = new_gen(NULL);
		bpf_map_update_elem(&gadget_nested_mntns_map, &old_id, &root,
				    BPF_NOEXIST);
		parent = bpf_map_lookup_elem(&gadget_nested_mntns_map, &old_id);
	}
	if (!parent) {
		// An entry of an earlier namespace with this id must not stay.
		bpf_map_delete_elem(&gadget_nested_mntns_map, &new_id);
		return;
	}

	__builtin_memset(&entry, 0, sizeof(entry));
	entry.gen =
		new_gen(bpf_map_lookup_elem(&gadget_nested_mntns_map, &new_id));

	if (parent->ancestor[NESTED_MAX_DEPTH - 1] != 0) {
		// No room for one more: the oldest ancestors are kept, they
		// are the containers. A process cannot push them out by
		// creating namespaces.
		__builtin_memcpy(entry.ancestor, parent->ancestor,
				 sizeof(entry.ancestor));
		__builtin_memcpy(entry.ancestor_gen, parent->ancestor_gen,
				 sizeof(entry.ancestor_gen));
	} else {
		entry.ancestor[0] = old_id;
		entry.ancestor_gen[0] = parent->gen;
		for (int i = 0; i < NESTED_MAX_DEPTH - 1; i++) {
			entry.ancestor[i + 1] = parent->ancestor[i];
			entry.ancestor_gen[i + 1] = parent->ancestor_gen[i];
		}
	}

	// Replaces the entry of an earlier namespace with this id.
	bpf_map_update_elem(&gadget_nested_mntns_map, &new_id, &entry, BPF_ANY);

	if (netns != 0)
		bpf_map_update_elem(&gadget_nested_netns_map, &netns, &one,
				    BPF_ANY);
}

// A mount namespace is created by clone() or clone3() with CLONE_NEWNS, or by
// unshare() with it. Both are followed with tracepoints, which are part of
// the stable interface of the kernel. (A kernel function such as
// copy_mnt_ns() can be inlined by the compiler in one version and so
// disappear for a kprobe.)

// sched_process_fork(struct task_struct *parent, struct task_struct *child)
//
// Runs for every new task, after its namespaces were set up. The child of a
// clone() with CLONE_NEWNS is in another mount namespace than its parent.
SEC("raw_tracepoint/sched_process_fork")
int ig_mntns_fork(struct bpf_raw_tracepoint_args *ctx)
{
	struct task_struct *parent = (struct task_struct *)ctx->args[0];
	struct task_struct *child = (struct task_struct *)ctx->args[1];
	__u64 old_id = task_mntns(parent);
	__u64 new_id = task_mntns(child);

	if (old_id == new_id)
		return 0;

	// The child can be in a new network namespace: the one of the parent
	// is where its packets pass.
	record(old_id, new_id, task_netns(parent));
	return 0;
}

// The flags are not looked at: what counts is whether the task is in another
// mount namespace when the system call returns.
SEC("tracepoint/syscalls/sys_enter_unshare")
int ig_mntns_unshare_e(struct syscall_trace_enter *ctx)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	struct unshare_enter enter = {};

	enter.mntns = task_mntns(task);
	enter.netns = task_netns(task);
	bpf_map_update_elem(&ig_nested_unshare, &pid_tgid, &enter, BPF_ANY);
	return 0;
}

SEC("tracepoint/syscalls/sys_exit_unshare")
int ig_mntns_unshare_x(struct syscall_trace_exit *ctx)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	struct unshare_enter *enterp;
	struct unshare_enter enter;

	enterp = bpf_map_lookup_elem(&ig_nested_unshare, &pid_tgid);
	if (!enterp)
		return 0;
	enter = *enterp;
	bpf_map_delete_elem(&ig_nested_unshare, &pid_tgid);

	if (ctx->ret != 0)
		return 0;

	// unshare() can also have moved the task to a new network namespace:
	// the one it was in before is where its packets pass.
	record(enter.mntns,
	       task_mntns((struct task_struct *)bpf_get_current_task()),
	       enter.netns);
	return 0;
}

char _license[] SEC("license") = "GPL";
