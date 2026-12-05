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

// How many steps up the chain of mount namespaces are followed. Keep in sync
// with MaxDepth in pkg/nestedcontainers.
#define GADGET_NESTED_MAX_DEPTH 4

// Mount namespace id -> id of the mount namespace it was created from. Mount
// namespaces created from the one of the host are not in it. Keep compatible
// with MapSpec in pkg/nestedcontainers.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, gadget_mntns_id);
	__type(value, gadget_mntns_id);
	__uint(max_entries, 16384);
} gadget_nested_mntns_map SEC(".maps");

// gadget_should_discard_mntns_id returns true if events generated from the given mntns_id should
// not be taken into consideration.
static __always_inline bool
gadget_should_discard_mntns_id(gadget_mntns_id mntns_id)
{
	gadget_mntns_id id = mntns_id;
	gadget_mntns_id *parent;

	if (!gadget_filter_by_mntns)
		return false;
	if (bpf_map_lookup_elem(&gadget_mntns_filter_map, &id))
		return false;
	if (!gadget_filter_nested)
		return true;

	// For the mount namespace of the host or of an ordinary container, the
	// first lookup finds nothing.
#pragma unroll
	for (int i = 0; i < GADGET_NESTED_MAX_DEPTH; i++) {
		parent = bpf_map_lookup_elem(&gadget_nested_mntns_map, &id);
		if (!parent)
			return true;
		id = *parent;
		if (bpf_map_lookup_elem(&gadget_mntns_filter_map, &id))
			return false;
	}

	return true;
}

#endif
