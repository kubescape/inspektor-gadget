/* Copyright 2026 The Inspektor Gadget authors
 * SPDX-License-Identifier: Apache-2.0 */
/* SUB-10871: the argv fact of the shared product evaluator, and the check
 * at commit that the verdict rests on the kernel's copy of argv.
 *
 * No hook that can deny an exec sees the kernel's copy of the new argv:
 * copy_strings() writes it into the new mm before the first bprm hook, and
 * that mm becomes current only in exec_mmap(), after the point of no
 * return. So the exec is judged in two steps:
 *
 *  1. Judge (bprm_check, the first pass only, in a binding whose policy has
 *     an argv rule, SE_FACT_ARGV): read the caller's argv strings through
 *     the exec syscall's argv pointer (native execve and execveat only) into
 *     the task's struct se_argv_judged, at most SE_AV_MAX_ARGS arguments
 *     and SE_AV_MAX_BYTES bytes with their NULs, and copy them into the
 *     pass's fe_facts. Past a bound or on any failed read argv stays
 *     UNKNOWN (argv_complete 0) and fe_facts argc holds the reason (SE_AV_*):
 *     an argv rule is then UNKNOWN, so Strict denies wherever the decision
 *     needs argv and Audit records it. A failed read is never "no match".
 *  2. Verify (bprm_committed_creds): when the decision used argv (a rule
 *     reached its argv test), the finish program armed the check. After
 *     exec_mmap() the new mm is current and private to the single exec'ing
 *     thread: the strings at bprm->p are the ones the program's argv[]
 *     points to (setup_arg_pages() only moves them). They are compared
 *     byte for byte with the judged ones. A difference or a failed read is
 *     reported (SE_AV_CHANGED, SE_AV_VERIFY_FAULT); Strict then kills the
 *     task before it returns to user mode, Audit only records it.
 *
 * After an interpreter pass (#!, binfmt_misc; bprm->interp no longer the
 * exec path) the kernel replaced the head of argv: the check compares the
 * judged arguments after the first with the tail of the final argv, and the
 * judged first argument with the string before that tail, which is either
 * that argument (binfmt_misc P flag) or the exec path. Interpreter passes
 * have no argv fact of their own (SE_AV_INTERP).
 *
 * Pure: the caller defines SE_AV_READ_USER(dst, size, src) and
 * SE_AV_READ_USER_STR(dst, size, src) (0 or a negative error, and the
 * string length with its NUL or a negative error), SE_AV_READ_KERNEL(dst,
 * size, src) and SE_AV_LOOP(count, callback, ctx) (bpf_loop in BPF). */
#ifndef ENFORCE_EXEC_SHARED_PASS_ARGV_H
#define ENFORCE_EXEC_SHARED_PASS_ARGV_H
#if !defined(SE_AV_READ_USER) || !defined(SE_AV_READ_USER_STR) || \
	!defined(SE_AV_READ_KERNEL) || !defined(SE_AV_LOOP)
#error "argv facts need SE_AV_READ_USER, SE_AV_READ_USER_STR, SE_AV_READ_KERNEL and SE_AV_LOOP"
#endif

#define SE_AV_MAX_ARGS 64U
#define SE_AV_MAX_BYTES 4096U

/* fe_facts argc while argv_complete is 0 (shared_verdict_event.h maps them
 * to SE_VERDICT_ARGV_* bits). */
enum {
	SE_AV_NONE = 0, /* not read: the binding has no argv rule */
	SE_AV_COUNT = 1, /* more than SE_AV_MAX_ARGS arguments */
	SE_AV_BYTES = 2, /* more than SE_AV_MAX_BYTES bytes */
	SE_AV_FAULT = 3, /* a failed read of the caller's argv */
	SE_AV_INTERP = 4, /* an interpreter pass */
	SE_AV_ABI = 5, /* not a native execve/execveat syscall */
	SE_AV_STORE = 6, /* no task storage for the commit check */
};

/* struct se_argv_judged state. */
enum { SE_AV_IDLE = 0, SE_AV_JUDGED = 1, SE_AV_ARMED = 2 };

/* Commit check results. */
enum { SE_AV_OK = 0, SE_AV_CHANGED = 1, SE_AV_VERIFY_FAULT = 2 };

/* Cells of opaque_real_argv_stats (fullruntime/shared_argv.go). */
enum {
	SE_AV_STAT_READ = 0, /* first passes whose argv was read */
	SE_AV_STAT_COUNT, /* over the argument bound */
	SE_AV_STAT_BYTES, /* over the byte bound */
	SE_AV_STAT_FAULT, /* a failed read at the check */
	SE_AV_STAT_ABI, /* compat, x32 or kernel-initiated exec */
	SE_AV_STAT_STORE, /* no task storage */
	SE_AV_STAT_INTERP, /* interpreter passes of an argv binding */
	SE_AV_STAT_ARMED, /* decisions that used argv: commit check armed */
	SE_AV_STAT_ARM_FAILED, /* the check could not be armed: class failure */
	SE_AV_STAT_VERIFIED, /* commit checks that matched */
	SE_AV_STAT_CHANGED, /* commit checks that found a different argv */
	SE_AV_STAT_VERIFY_FAULT, /* commit checks that could not read it */
	SE_AV_STAT_KILLED, /* Strict tasks killed by a failed check */
	SE_AV_STAT_KILL_FAILED, /* Strict kills that failed: NotReady */
	SE_AV_STATS
};

/* The exec'ing task's judged argv (task storage, created by the judge, the
 * commit check deletes it). copy is the commit check's scratch for the
 * kernel's copy; it also follows judged so that a string read at a
 * variable offset of judged stays inside the value for the verifier. */
struct se_argv_judged {
	__u64 bprm, invocation;
	__u32 state, exec_class, argc, bytes;
	__u32 offsets[SE_AV_MAX_ARGS];
	__u8 judged[SE_AV_MAX_BYTES + 1];
	__u8 copy[SE_AV_MAX_BYTES + 1];
};

/* Judge: one argument per call. */
struct se_av_read_ctx {
	struct se_argv_judged *s;
	__u64 uargv;
	__u32 argc, off, done, reason;
};
static long se_av_read_arg(__u32 i, void *opaque)
{
	struct se_av_read_ctx *c = opaque;
	if (i >= SE_AV_MAX_ARGS || i >= c->argc)
		return 1;
	__u64 ptr = 0;
	if (SE_AV_READ_USER(&ptr, sizeof(ptr),
			    (const void *)(c->uargv + 8ULL * i))) {
		c->reason = SE_AV_FAULT;
		return 1;
	}
	__u32 off = c->off;
	if (off >= SE_AV_MAX_BYTES) {
		c->reason = SE_AV_BYTES;
		return 1;
	}
	if (!ptr) {
		/* An empty caller argv: the kernel copied "" as argv[0]
		 * (argc 1). Anything else no longer matches the kernel's
		 * count: the check could not decide. */
		if (i || c->argc != 1) {
			c->reason = SE_AV_FAULT;
			return 1;
		}
		c->s->judged[0] = 0;
		c->s->offsets[0] = 0;
		c->off = 1;
		c->done = 1;
		return 1;
	}
	long n = SE_AV_READ_USER_STR(&c->s->judged[off & (SE_AV_MAX_BYTES - 1)],
				     SE_AV_MAX_BYTES + 1 - off,
				     (const void *)ptr);
	if (n <= 0) {
		c->reason = SE_AV_FAULT;
		return 1;
	}
	/* A string that filled the rest of the buffer may be cut: over. */
	if ((__u64)off + (__u64)n > SE_AV_MAX_BYTES) {
		c->reason = SE_AV_BYTES;
		return 1;
	}
	c->s->offsets[i & (SE_AV_MAX_ARGS - 1)] = off;
	c->off = off + (__u32)n;
	c->done = i + 1;
	return 0;
}

/* Judge the caller's argv of argc (bprm->argc) arguments at uargv into s.
 * 0 and s->argc/bytes set, or the SE_AV_* reason. */
static __always_inline __u32 se_av_judge(struct se_argv_judged *s, __u64 uargv,
					 int argc)
{
	s->argc = 0;
	s->bytes = 0;
	if (argc < 1)
		return SE_AV_FAULT;
	if (argc > (int)SE_AV_MAX_ARGS)
		return SE_AV_COUNT;
	struct se_av_read_ctx c = { .s = s, .uargv = uargv, .argc = argc };
	if (!uargv) {
		if (argc != 1)
			return SE_AV_FAULT;
		s->judged[0] = 0;
		s->offsets[0] = 0;
		c.off = 1;
		c.done = 1;
	} else if (SE_AV_LOOP(SE_AV_MAX_ARGS, se_av_read_arg, &c) < 0) {
		return SE_AV_FAULT;
	}
	if (c.reason)
		return c.reason;
	if (c.done != (__u32)argc || !c.off || c.off > SE_AV_MAX_BYTES)
		return SE_AV_FAULT;
	s->argc = argc;
	s->bytes = c.off;
	return 0;
}

/* Verify: judged[from + i] == copy[i] for i < len. */
struct se_av_cmp_ctx {
	struct se_argv_judged *s;
	__u32 from, len, diff;
};
static long se_av_cmp_byte(__u32 i, void *opaque)
{
	struct se_av_cmp_ctx *c = opaque;
	if (i >= c->len || i >= SE_AV_MAX_BYTES)
		return 1;
	__u32 at = c->from + i;
	if (at >= SE_AV_MAX_BYTES) {
		c->diff = 1;
		return 1;
	}
	if (c->s->judged[at] != c->s->copy[i & (SE_AV_MAX_BYTES - 1)]) {
		c->diff = 1;
		return 1;
	}
	return 0;
}
/* SE_AV_OK when copy[0, len) equals judged[from, from + len). */
static __always_inline int se_av_cmp(struct se_argv_judged *s, __u32 from,
				     __u32 len)
{
	if (len > SE_AV_MAX_BYTES || from > SE_AV_MAX_BYTES ||
	    from + len > SE_AV_MAX_BYTES)
		return SE_AV_CHANGED;
	struct se_av_cmp_ctx c = { .s = s, .from = from, .len = len };
	if (len && SE_AV_LOOP(SE_AV_MAX_BYTES, se_av_cmp_byte, &c) < 0)
		return SE_AV_VERIFY_FAULT;
	return c.diff ? SE_AV_CHANGED : SE_AV_OK;
}
/* SE_AV_OK when the len user bytes at p equal judged[from, from + len). */
static __always_inline int se_av_cmp_user(struct se_argv_judged *s, __u64 p,
					  __u32 from, __u32 len)
{
	if (!len)
		return SE_AV_OK;
	if (len > SE_AV_MAX_BYTES || from > SE_AV_MAX_BYTES ||
	    from + len > SE_AV_MAX_BYTES)
		return SE_AV_CHANGED;
	/* Clang folds the checks above into a copy of len that older
	 * verifiers (6.12) do not link back: bound the register passed. */
	asm volatile("" : "+r"(len));
	if (len > SE_AV_MAX_BYTES)
		return SE_AV_CHANGED;
	if (SE_AV_READ_USER(s->copy, len, (const void *)p))
		return SE_AV_VERIFY_FAULT;
	return se_av_cmp(s, from, len);
}

/* Skip strings of the final argv (the head an interpreter pass added). */
struct se_av_skip_ctx {
	struct se_argv_judged *s;
	__u64 p;
	__u32 count, result;
};
static long se_av_skip_string(__u32 i, void *opaque)
{
	struct se_av_skip_ctx *c = opaque;
	if (i >= c->count || i >= 16)
		return 1;
	long n = SE_AV_READ_USER_STR(c->s->copy, SE_AV_MAX_BYTES + 1,
				     (const void *)c->p);
	if (n <= 0) {
		c->result = SE_AV_VERIFY_FAULT;
		return 1;
	}
	/* Longer than any string the kernel adds (PATH_MAX). */
	if (n > (long)SE_AV_MAX_BYTES) {
		c->result = SE_AV_CHANGED;
		return 1;
	}
	c->p += (__u64)n;
	return 0;
}

/* Verify: copy[i] == the kernel string at name, for i < len (len counts
 * the NUL). */
struct se_av_name_ctx {
	struct se_argv_judged *s;
	const char *name;
	__u32 len, diff;
};
static long se_av_name_byte(__u32 i, void *opaque)
{
	struct se_av_name_ctx *c = opaque;
	if (i >= c->len || i >= SE_AV_MAX_BYTES)
		return 1;
	char byte = 0;
	if (SE_AV_READ_KERNEL(&byte, 1, c->name + i) ||
	    (__u8)byte != c->s->copy[i & (SE_AV_MAX_BYTES - 1)]) {
		c->diff = 1;
		return 1;
	}
	return 0;
}

/* The commit check. p and argc are the final argv (bprm->p, bprm->argc,
 * the new mm current); interp is 1 when an interpreter pass replaced the
 * exec (bprm->interp is not bprm->filename), filename the exec path. */
static __always_inline int se_av_verify(struct se_argv_judged *s, __u64 p,
					int argc, int interp,
					const char *filename)
{
	__u32 n = s->argc, bytes = s->bytes;
	if (!n || n > SE_AV_MAX_ARGS || !bytes || bytes > SE_AV_MAX_BYTES ||
	    argc < 1)
		return SE_AV_VERIFY_FAULT;
	if (!interp) {
		if ((__u32)argc != n)
			return SE_AV_CHANGED;
		return se_av_cmp_user(s, p, 0, bytes);
	}
	if ((__u32)argc < n)
		return SE_AV_CHANGED;
	struct se_av_skip_ctx skip = { .s = s, .p = p, .count = argc - n };
	if (skip.count > 16)
		return SE_AV_CHANGED;
	if (skip.count &&
	    SE_AV_LOOP(16, se_av_skip_string, &skip) < 0)
		return SE_AV_VERIFY_FAULT;
	if (skip.result)
		return skip.result;
	p = skip.p;
	/* The string before the tail: the judged argv[0], or the exec path. */
	__u32 first = n > 1 ? s->offsets[1] : bytes;
	if (!first || first > bytes)
		return SE_AV_VERIFY_FAULT;
	long m = SE_AV_READ_USER_STR(s->copy, SE_AV_MAX_BYTES + 1,
				     (const void *)p);
	if (m <= 0)
		return SE_AV_VERIFY_FAULT;
	if (m > (long)SE_AV_MAX_BYTES)
		return SE_AV_CHANGED;
	int same = (__u32)m == first && se_av_cmp(s, 0, first) == SE_AV_OK;
	if (!same && filename) {
		struct se_av_name_ctx name = { .s = s, .name = filename,
					       .len = (__u32)m };
		same = SE_AV_LOOP(SE_AV_MAX_BYTES, se_av_name_byte, &name) >=
			       0 &&
		       !name.diff;
	}
	if (!same)
		return SE_AV_CHANGED;
	return se_av_cmp_user(s, p + (__u64)m, first, bytes - first);
}
#endif
