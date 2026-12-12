/* Copyright 2026 The Inspektor Gadget authors
 * SPDX-License-Identifier: Apache-2.0 */
/* The executable-mapping gate's counter cells and cover record
 * (shared_exec_map.h), shared with the verdict's host contract
 * (shared_exec_map_judge.h, fullruntime/testdata/exec_map_judge_contract.c). */
#ifndef ENFORCE_EXEC_SHARED_EXEC_MAP_CELLS_H
#define ENFORCE_EXEC_SHARED_EXEC_MAP_CELLS_H

#define EM_EACCES 13

/* exec_map_faults keys. */
#define EM_FAULT_ROUTE 0U
#define EM_FAULT_UNKNOWN 1U

#define EM_HOOK_MMAP 1U
#define EM_HOOK_MPROTECT 2U

enum em_cell {
	EM_JUDGED = 0, /* executable mappings judged (file or anonymous) */
	EM_ALLOW_IMAGE, /* file from the image */
	EM_ALLOW_EXE, /* the program file of the exec record (EXE_EXEMPT) */
	EM_NOT_IMAGE, /* file not from the image */
	EM_UNKNOWN, /* provenance UNKNOWN (read fault, race) */
	EM_ANON, /* anonymous executable memory (MAP_ANONYMOUS) */
	EM_MODIFIED, /* private file mapping with an anon_vma made executable */
	EM_DENIED, /* Strict denials */
	EM_WOULD_DENY, /* Audit: allowed, Strict would deny */
	EM_RACE, /* the snapshot record moved during the lookup (retried) */
	EM_MPROTECT, /* judged in file_mprotect (subset of EM_JUDGED) */
	EM_SHMEM, /* memfd, shared anonymous, SysV shm, hugetlb (anonymous) */
	EM_DEV_ZERO_CELL, /* /dev/zero (anonymous) */
	EM_CELLS,
};

/* consistent: the ACTIVE record was read whole (its serial and phase did not
 * change around the reads). Only then are flags, handle and dev the
 * binding's. A record is immutable once PREPARED, so an unchanged serial
 * means unchanged metadata. */
struct em_cover {
	__u64 cgroup, serial, handle, generation, scope;
	__u32 slot, incarnation, record, dev, known, flags, consistent,
		reserved;
};

/* em_verdict, em_refuse: judge again against the new record. */
#define EM_RETRY 1

#endif
