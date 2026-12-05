/* SPDX-License-Identifier: (GPL-2.0 WITH Linux-syscall-note) OR Apache-2.0 */

#ifndef MNTNS_FILTER_H
#define MNTNS_FILTER_H

#include <gadget/types.h>

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

const volatile bool gadget_filter_by_mntns = false;

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, gadget_mntns_id);
	__type(value, __u32);
	__uint(max_entries, 1024);
} gadget_mntns_filter_map SEC(".maps");

// Nested containers
//
// A container started inside a selected container gets a mount namespace of
// its own, which is not in gadget_mntns_filter_map. It was created from the
// mount namespace of the selected container. When gadget_filter_nested is
// set, user space replaces gadget_nested_mntns_map with the map of
// pkg/nestedcontainers, which holds that relation, and a mount namespace is
// also kept when one of its ancestors is selected.

const volatile bool gadget_filter_nested = false;

// How many ancestors of a mount namespace are remembered. Keep in sync with
// MaxDepth in pkg/nestedcontainers.
#define GADGET_NESTED_MAX_DEPTH 4

// What is known about a mount namespace. Keep the layout equal to
// struct nested_entry in pkg/nestedcontainers/bpf/nested-mntns.bpf.c.
struct gadget_nested_mntns {
	// Mount namespace ids are reused. gen tells the namespaces that had
	// the same id apart.
	__u64 gen;
	// Not 0 once the namespace is freed. No task runs in it then: an entry
	// that is still found with it set is the one of an earlier namespace
	// with this id.
	__u64 freed;
	// The mount namespaces this one was created from, the nearest first,
	// 0 after the last, and the generation each of them had then.
	__u64 ancestor[GADGET_NESTED_MAX_DEPTH];
	__u64 ancestor_gen[GADGET_NESTED_MAX_DEPTH];
};

// Mount namespace id -> struct gadget_nested_mntns. Keep compatible with
// MapSpec in pkg/nestedcontainers.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__type(key, gadget_mntns_id);
	__type(value, struct gadget_nested_mntns);
	__uint(max_entries, 16384);
} gadget_nested_mntns_map SEC(".maps");

// gadget_should_discard_mntns_id returns true if events generated from the given mntns_id should
// not be taken into consideration.
static __always_inline bool
gadget_should_discard_mntns_id(gadget_mntns_id mntns_id)
{
	gadget_mntns_id id = mntns_id;
	struct gadget_nested_mntns *entry;
	struct gadget_nested_mntns *ancestor;

	if (!gadget_filter_by_mntns)
		return false;
	if (bpf_map_lookup_elem(&gadget_mntns_filter_map, &id))
		return false;
	if (!gadget_filter_nested)
		return true;

	// The mount namespace of the host has no entry, and the one of an
	// ordinary container has no ancestors.
	entry = bpf_map_lookup_elem(&gadget_nested_mntns_map, &id);
	if (!entry || entry->freed)
		return true;

#pragma unroll
	for (int i = 0; i < GADGET_NESTED_MAX_DEPTH; i++) {
		id = entry->ancestor[i];
		if (id == 0)
			return true;
		if (!bpf_map_lookup_elem(&gadget_mntns_filter_map, &id))
			continue;
		// The id of the ancestor can belong to another mount namespace
		// by now: only the one this namespace was created from counts.
		ancestor = bpf_map_lookup_elem(&gadget_nested_mntns_map, &id);
		if (ancestor && !ancestor->freed &&
		    ancestor->gen == entry->ancestor_gen[i])
			return false;
	}

	return true;
}

#endif
