/* SPDX-License-Identifier: GPL-2.0 */
/* Copyright 2026 The Inspektor Gadget authors */
#ifndef ENFORCE_EXEC_SE_ORDER_H
#define ENFORCE_EXEC_SE_ORDER_H

/* SE_SMP_MB: a full memory barrier for the few lockless brackets over kernel
 * memory (seqcount-style check, copy, re-check) that x86 orders by itself.
 *
 * x86 (TSO) keeps loads in order, so a compiler barrier is enough there and
 * that is all SE_SMP_MB() is on x86. arm64 may satisfy a later load before
 * an earlier one. BPF has no load-acquire before ~6.15 and this object also
 * loads on 6.12, so on arm64 the barrier is a fetching atomic: BPF_FETCH
 * atomics are fully ordered (the arm64 JIT emits ldsetal, or ldxr/stlxr and
 * dmb ish without LSE). It operates on a per-CPU word, so no cache line is
 * shared. The result is used, or clang emits the unordered non-fetch form.
 *
 * SE_SMP_MB() is 0 when fenced, -1 when the per-CPU word cannot be looked
 * up; every caller then treats its bracket as UNKNOWN (fail closed).
 *
 * The map exists where the fence can run: every arm64 build, and the product
 * composition on both architectures (so both product objects carry the same
 * map set; x86 never uses it). x86 diagnostic candidates get no map, so
 * their exact map sets are unchanged. */
#if defined(__TARGET_ARCH_arm64) || \
	defined(ENFORCE_EXEC_POOL_OPAQUE_PRODUCT_PUBLISHER_CANDIDATE)
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} se_order_fence SEC(".maps");
#endif

#if defined(__TARGET_ARCH_arm64)
static __always_inline int se_smp_mb(void)
{
	__u32 zero = 0;
	__u64 *word = bpf_map_lookup_elem(&se_order_fence, &zero);
	if (!word)
		return -1;
	__u64 v = __sync_fetch_and_or(word, 0);
	asm volatile("" : "+r"(v)::"memory");
	return 0;
}
#define SE_SMP_MB() se_smp_mb()
#elif defined(__TARGET_ARCH_x86)
#define SE_SMP_MB()                            \
	({                                     \
		asm volatile("" ::: "memory"); \
		0;                             \
	})
#else
#error "SE_SMP_MB: x86 and arm64 only"
#endif

#endif
