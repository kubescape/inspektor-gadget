/* Copyright 2026 The Inspektor Gadget authors
 * SPDX-License-Identifier: Apache-2.0 */
/* Host contract of full/shared_pass_argv.h (SUB-10871): the judge and the
 * commit check over host memory, with addresses that fault on read. Not a
 * verifier or live-kernel proof (the attached argv test is). */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef uint8_t __u8;
typedef uint32_t __u32;
typedef uint64_t __u64;
#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif

/* Reads from [fault, fault + 4096) fail. */
static char fault_page[4096];
static int faults(const void *p)
{
	return (const char *)p >= fault_page &&
	       (const char *)p < fault_page + sizeof(fault_page);
}
static long read_user(void *dst, __u32 size, const void *src)
{
	if (faults(src))
		return -14;
	memcpy(dst, src, size);
	return 0;
}
/* bpf_probe_read_user_str: at most size - 1 bytes and a NUL; the copied
 * length with its NUL. */
static long read_user_str(void *dst, __u32 size, const void *src)
{
	if (!size)
		return -22;
	if (faults(src))
		return -14;
	size_t n = strnlen(src, size - 1);
	memcpy(dst, src, n);
	((char *)dst)[n] = 0;
	return (long)n + 1;
}
static long loop(__u32 count, long (*cb)(__u32, void *), void *ctx)
{
	__u32 i = 0;
	while (i < count) {
		long stop = cb(i, ctx);
		i++;
		if (stop)
			break;
	}
	return i;
}
#define SE_AV_READ_USER(dst, size, src) read_user(dst, size, src)
#define SE_AV_READ_USER_STR(dst, size, src) read_user_str(dst, size, src)
#define SE_AV_READ_KERNEL(dst, size, src) (memcpy(dst, src, size), 0)
#define SE_AV_LOOP(count, cb, ctx) loop(count, cb, ctx)
#include "shared_pass_argv.h"

static int failures;
#define CHECK(cond, ...)                                    \
	do {                                                \
		if (!(cond)) {                              \
			printf("FAIL %s:%d: ", __FILE__, __LINE__); \
			printf(__VA_ARGS__);                \
			printf("\n");                       \
			failures++;                         \
		}                                           \
	} while (0)

static struct se_argv_judged s;

static __u32 judge(const char *const *argv, int argc)
{
	memset(&s, 0x5a, sizeof(s));
	return se_av_judge(&s, (__u64)(uintptr_t)argv, argc);
}

/* The final argv laid out as copy_strings leaves it: NUL-separated. */
static char stack[16384];
static __u64 lay(const char *const *argv, int argc)
{
	size_t at = 0;
	for (int i = 0; i < argc; i++) {
		size_t n = strlen(argv[i]) + 1;
		memcpy(stack + at, argv[i], n);
		at += n;
	}
	return (__u64)(uintptr_t)stack;
}
static int verify(const char *const *final, int argc, int interp,
		  const char *filename)
{
	return se_av_verify(&s, lay(final, argc), argc, interp, filename);
}

int main(void)
{
	static char big[SE_AV_MAX_BYTES + 8];

	/* Judge. */
	const char *const sh[] = { "sh", "-c", "x" };
	CHECK(judge(sh, 3) == 0 && s.argc == 3 && s.bytes == 8 &&
		      s.offsets[0] == 0 && s.offsets[1] == 3 &&
		      s.offsets[2] == 6 && !memcmp(s.judged, "sh\0-c\0x", 8),
	      "plain argv: argc %u bytes %u", s.argc, s.bytes);
	/* An empty caller argv: the kernel's "" with argc 1. */
	const char *const empty[] = { 0 };
	CHECK(judge(empty, 1) == 0 && s.argc == 1 && s.bytes == 1 &&
		      s.judged[0] == 0,
	      "empty argv");
	CHECK(judge(0, 1) == 0 && s.argc == 1 && s.bytes == 1, "NULL argv");
	CHECK(judge(0, 2) == SE_AV_FAULT, "NULL argv with argc 2");
	CHECK(judge(sh, 0) == SE_AV_FAULT, "argc 0");
	/* A pointer array shorter than the kernel's count. */
	const char *const shorter[] = { "a", 0 };
	CHECK(judge(shorter, 2) == SE_AV_FAULT, "NULL before argc");
	/* Bounds. */
	const char *many[SE_AV_MAX_ARGS + 1];
	for (int i = 0; i <= (int)SE_AV_MAX_ARGS; i++)
		many[i] = "a";
	CHECK(judge(many, SE_AV_MAX_ARGS) == 0 && s.bytes == 2 * SE_AV_MAX_ARGS,
	      "64 arguments");
	CHECK(judge(many, SE_AV_MAX_ARGS + 1) == SE_AV_COUNT, "65 arguments");
	memset(big, 'b', sizeof(big));
	big[SE_AV_MAX_BYTES - 1] = 0; /* 4095 bytes and the NUL: exactly 4096 */
	const char *const fit[] = { big };
	CHECK(judge(fit, 1) == 0 && s.bytes == SE_AV_MAX_BYTES, "4096 bytes");
	big[SE_AV_MAX_BYTES - 1] = 'b';
	big[SE_AV_MAX_BYTES] = 0; /* 4097 bytes */
	CHECK(judge(fit, 1) == SE_AV_BYTES, "4097 bytes in one argument");
	big[SE_AV_MAX_BYTES - 1] = 0;
	const char *const over[] = { big, "x" };
	CHECK(judge(over, 2) == SE_AV_BYTES, "4098 bytes over two arguments");
	/* Faults: never a match, never "no argv". */
	const char *const bad_str[] = { "a", fault_page };
	CHECK(judge(bad_str, 2) == SE_AV_FAULT, "string read fault");
	CHECK(se_av_judge(&s, (__u64)(uintptr_t)fault_page, 1) == SE_AV_FAULT,
	      "pointer read fault");

	/* Commit check, a direct exec. */
	judge(sh, 3);
	CHECK(verify(sh, 3, 0, "/bin/sh") == SE_AV_OK, "same argv");
	const char *const changed[] = { "sh", "-c", "y" };
	CHECK(verify(changed, 3, 0, "/bin/sh") == SE_AV_CHANGED, "changed byte");
	const char *const longer[] = { "sh", "-c", "x", "z" };
	CHECK(verify(longer, 4, 0, "/bin/sh") == SE_AV_CHANGED,
	      "an extra argument with the same prefix");
	const char *const shorter3[] = { "sh", "-c", "xx" };
	CHECK(verify(shorter3, 3, 0, "/bin/sh") == SE_AV_CHANGED,
	      "longer last argument");
	CHECK(se_av_verify(&s, (__u64)(uintptr_t)fault_page, 3, 0, "/bin/sh") ==
		      SE_AV_VERIFY_FAULT,
	      "kernel copy read fault");
	struct se_argv_judged saved = s;
	s.argc = 0;
	CHECK(verify(sh, 3, 0, "/bin/sh") == SE_AV_VERIFY_FAULT,
	      "no judged argv");
	s = saved;

	/* Commit check after a script (#!/bin/sh -e): the kernel replaced
	 * argv[0] with the exec path and put the interpreter head first. */
	const char *const script[] = { "name", "a", "b" };
	judge(script, 3);
	const char *const via_sh[] = { "/bin/sh", "-e", "/w/s", "a", "b" };
	CHECK(verify(via_sh, 5, 1, "/w/s") == SE_AV_OK, "script");
	const char *const via_sh_changed[] = { "/bin/sh", "-e", "/w/s", "a", "c" };
	CHECK(verify(via_sh_changed, 5, 1, "/w/s") == SE_AV_CHANGED,
	      "script with a changed tail");
	const char *const via_other[] = { "/bin/sh", "-e", "/w/t", "a", "b" };
	CHECK(verify(via_other, 5, 1, "/w/s") == SE_AV_CHANGED,
	      "script with another path before the tail");
	/* binfmt_misc with the P flag keeps the judged argv[0]. */
	const char *const misc_p[] = { "/interp", "/w/s", "name", "a", "b" };
	CHECK(verify(misc_p, 5, 1, "/w/s") == SE_AV_OK, "binfmt_misc P");
	/* One judged argument: no tail. */
	const char *const one[] = { "only" };
	judge(one, 1);
	const char *const via_one[] = { "/bin/sh", "/w/s" };
	CHECK(verify(via_one, 2, 1, "/w/s") == SE_AV_OK, "script, no tail");
	CHECK(verify(via_one, 1, 1, "/w/s") == SE_AV_CHANGED,
	      "fewer final arguments than judged");

	if (failures) {
		printf("%d failures\n", failures);
		return 1;
	}
	printf("argv contract: ok\n");
	return 0;
}
