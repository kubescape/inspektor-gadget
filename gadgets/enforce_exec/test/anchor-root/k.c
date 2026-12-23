// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0
// Root anchor kernel-test helper (static; runs as a container's init or
// child): gadgets/enforce_exec/fullruntime/shared_product_anchor_root_attached_test.go.
// Every probe prints "RES <name> <errno>" (0: the call succeeded).
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <linux/mount.h>
#include <linux/stat.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static void res(const char *name, long rc)
{
	printf("RES %s %d\n", name, rc < 0 ? errno : 0);
	fflush(stdout);
}

static void spin(long ns)
{
	if (ns <= 0)
		return;
	struct timespec ts = { ns / 1000000000L, ns % 1000000000L };
	while (nanosleep(&ts, &ts) && errno == EINTR)
		;
}

int main(int argc, char **argv)
{
	if (argc < 2)
		return 2;
	const char *op = argv[1];
#if defined(__i386__)
	// 32-bit (compat) probes: chroot and unshare through int 0x80 (libc's
	// syscall() on i386 enters through the vDSO / int 0x80 compat entry).
	if (!strcmp(op, "chroot32") && argc >= 3) {
		res("chroot32", syscall(SYS_chroot, argv[2]));
		return 0;
	}
	if (!strcmp(op, "chroot32_exec") && argc >= 4) {
		long rc = syscall(SYS_chroot, argv[2]);
		res("chroot32", rc);
		if (rc == 0) {
			// After the chroot, a failed chdir or exec is a probe
			// failure (a denied chroot is reported by RES chroot32).
			if (chdir("/") != 0) {
				res("chdir32", -1);
				return 1;
			}
			char *a[] = { "true", NULL };
			execv(argv[3], a);
			res("exec32", -1);
			return 1;
		}
		return 0;
	}
	if (!strcmp(op, "unshare32")) {
		res("unshare32_newns", syscall(SYS_unshare, CLONE_NEWNS));
		res("unshare32_newuser", syscall(SYS_unshare, CLONE_NEWUSER));
		return 0;
	}
	return 2;
#else
	if (!strcmp(op, "toggle") && argc >= 4) {
		// toggle <fake> <phase-ns>: print the real and fake roots, then
		// chroot into <fake> and back (saved fd, fchdir, chroot(".")) forever;
		// failures (the Strict barrier after publication) are ignored.
		struct stat r, f;
		if (stat("/", &r) || stat(argv[2], &f)) {
			perror("stat");
			return 1;
		}
		printf("ROOTS real=%lu:%lu fake=%lu:%lu\n",
		       (unsigned long)r.st_ino, (unsigned long)r.st_dev,
		       (unsigned long)f.st_ino, (unsigned long)f.st_dev);
		fflush(stdout);
		int rfd = open("/", O_DIRECTORY | O_RDONLY);
		long phase = atol(argv[3]);
		if (rfd < 0)
			return 1;
		for (unsigned long i = 0;; i++) {
			long j = phase / 2 + (long)((i * 2654435761UL) %
						    (unsigned long)(phase + 1));
			(void)chroot(argv[2]);
			spin(j);
			if (fchdir(rfd) == 0)
				(void)chroot(".");
			spin(j);
		}
	}
	if (!strcmp(op, "forks") && argc >= 4) {
		// Own adoption refusal (shared_product_own_adoption_attached_test.go):
		// "child" keeps a child alive through the adoption, "userns" enters
		// a user namespace of its own first, "busy" forks from the start.
		// Once the go file (argv[2]) exists, it forks argv[3] times (a
		// refused fork never ends the loop), reports "FORKS ok=N fail=M",
		// then idles.
		const char *how = argc >= 5 ? argv[4] : "";
		int busy = !strcmp(how, "busy"), n = atoi(argv[3]), ok = 0,
		    fail = 0;
		if (!strcmp(how, "child") && fork() == 0)
			for (;;)
				pause();
		if (!strcmp(how, "userns"))
			res("unshare_user", unshare(CLONE_NEWUSER));
		printf("READY\n");
		fflush(stdout);
		while (access(argv[2], F_OK)) {
			pid_t p = busy ? fork() : -1;
			if (p == 0)
				_exit(0);
			if (p > 0)
				waitpid(p, NULL, 0);
			if (!busy)
				spin(1000000);
		}
		for (int i = 0; i < n; i++) {
			pid_t p = fork();
			if (p == 0)
				_exit(0);
			if (p < 0) {
				fail++;
				continue;
			}
			ok++;
			waitpid(p, NULL, 0);
		}
		printf("FORKS ok=%d fail=%d\n", ok, fail);
		fflush(stdout);
		for (;;)
			pause();
	}
	if (!strcmp(op, "zombies") && argc >= 5) {
		// Once the go file (argv[2]) exists, fork argv[4] children that
		// exit at once and are not waited for (they stay zombies), report
		// "ZOMBIES ok=N fail=M", and once the stop file (argv[3]) exists,
		// reap them all and report "ZOMBIES reaped=N".
		int n = atoi(argv[4]), ok = 0, fail = 0, reaped = 0;
		printf("READY\n");
		fflush(stdout);
		while (access(argv[2], F_OK))
			spin(1000000);
		for (int i = 0; i < n; i++) {
			pid_t p = fork();
			if (p == 0)
				_exit(0);
			if (p < 0)
				fail++;
			else
				ok++;
		}
		printf("ZOMBIES ok=%d fail=%d\n", ok, fail);
		fflush(stdout);
		while (access(argv[3], F_OK))
			spin(10000000);
		while (waitpid(-1, NULL, 0) > 0)
			reaped++;
		printf("ZOMBIES reaped=%d\n", reaped);
		fflush(stdout);
		for (;;)
			pause();
	}
	if (!strcmp(op, "holds") && argc >= 5) {
		// Once the go file (argv[2]) exists, fork argv[4] children that
		// stay alive, report "HOLDS ok=N fail=M", and once the stop file
		// (argv[3]) exists, kill and reap them and report "HOLDS done".
		int n = atoi(argv[4]), ok = 0, fail = 0;
		pid_t *kids = calloc(n > 0 ? n : 1, sizeof(*kids));
		printf("READY\n");
		fflush(stdout);
		while (access(argv[2], F_OK))
			spin(1000000);
		for (int i = 0; i < n; i++) {
			pid_t p = fork();
			if (p == 0)
				for (;;)
					pause();
			if (p < 0) {
				fail++;
				continue;
			}
			kids[ok++] = p;
		}
		printf("HOLDS ok=%d fail=%d\n", ok, fail);
		fflush(stdout);
		while (access(argv[3], F_OK))
			spin(10000000);
		for (int i = 0; i < ok; i++)
			kill(kids[i], SIGKILL);
		for (int i = 0; i < ok; i++)
			waitpid(kids[i], NULL, 0);
		printf("HOLDS done\n");
		fflush(stdout);
		for (;;)
			pause();
	}
	if (!strcmp(op, "execs") && argc >= 4) {
		// Once the go file (argv[2]) exists, fork and exec /bin/true until
		// the stop file (argv[3]) exists, then report "EXECS ok=N fail=M"
		// (fail: a refused fork or exec, or a nonzero exit) and idle. Between
		// two execs it sleeps argv[4] ns (default 1000000: about one exec a
		// millisecond; 0: as fast as fork and exec allow).
		int ok = 0, fail = 0;
		long gap = 1000000;
		if (argc >= 5) {
			char *end;
			errno = 0;
			gap = strtol(argv[4], &end, 10);
			if (errno || end == argv[4] || *end || gap < 0)
				return 2;
		}
		printf("READY\n");
		fflush(stdout);
		while (access(argv[2], F_OK))
			spin(1000000);
		while (access(argv[3], F_OK)) {
			int st = 0;
			pid_t p = fork();
			if (p == 0) {
				execl("/bin/true", "true", (char *)NULL);
				_exit(127);
			}
			if (p < 0 || waitpid(p, &st, 0) != p || !WIFEXITED(st) ||
			    WEXITSTATUS(st))
				fail++;
			else
				ok++;
			spin(gap);
		}
		printf("EXECS ok=%d fail=%d\n", ok, fail);
		fflush(stdout);
		for (;;)
			pause();
	}
	if (!strcmp(op, "sleep")) {
		printf("READY\n");
		fflush(stdout);
		for (;;)
			pause();
	}
	if (!strcmp(op, "userns_sleep")) {
		// The init enters a user namespace of its own (mount namespace and
		// root unchanged) before any Bind, then idles.
		res("unshare_user", unshare(CLONE_NEWUSER));
		for (;;)
			pause();
	}
	if (!strcmp(op, "sig_unshare") && argc >= 4) {
		// sig_unshare <flags> <delay-us>: on SIGUSR1 (sent by the test
		// right before Publish), wait delay-us, then unshare(flags).
		sigset_t set;
		sigemptyset(&set);
		sigaddset(&set, SIGUSR1);
		sigprocmask(SIG_BLOCK, &set, NULL);
		unsigned long flags = strtoul(argv[2], NULL, 0);
		long delay = atol(argv[3]);
		printf("READY\n");
		fflush(stdout);
		int sig = 0;
		sigwait(&set, &sig);
		if (delay)
			spin(delay * 1000);
		res("unshare", unshare(flags));
		for (;;)
			pause();
	}
	if (!strcmp(op, "hops")) {
		// hops: from this task's root mount (statx STATX_MNT_ID_UNIQUE of
		// "/"), follow statmount mnt_parent_id up to the mount that is its
		// own parent (the namespace's absolute root). Prints the hop count
		// and each mount's id and superblock magic. Run via nsenter -m from
		// the host: its root is then the namespace's "/", which is where
		// the adopted init's root was proven to be.
#ifdef STATMOUNT_MNT_BASIC
		struct statx stx;
		if (statx(AT_FDCWD, "/", 0, 0x4000 /* STATX_MNT_ID_UNIQUE */,
			  &stx)) {
			res("statx", -1);
			return 0;
		}
		unsigned long long id = stx.stx_mnt_id;
		char chain[1024];
		int off = 0, hops = 0;
		for (int i = 0; i < 16; i++) {
			struct mnt_id_req req = { .size = MNT_ID_REQ_SIZE_VER0,
						  .mnt_id = id,
						  .param = STATMOUNT_MNT_BASIC |
							   STATMOUNT_SB_BASIC };
			union {
				struct statmount sm;
				char buf[4096];
			} u;
			if (syscall(457 /* statmount */, &req, &u.sm, sizeof(u),
				    0)) {
				res("statmount", -1);
				return 0;
			}
			off += snprintf(chain + off, sizeof(chain) - off,
					"%s%llu(0x%llx)", i ? "->" : "",
					(unsigned long long)u.sm.mnt_id,
					(unsigned long long)u.sm.sb_magic);
			if (u.sm.mnt_parent_id == u.sm.mnt_id) {
				printf("HOPS %d %s\n", hops, chain);
				fflush(stdout);
				return 0;
			}
			id = u.sm.mnt_parent_id;
			hops++;
		}
		printf("HOPS ? %s\n", chain);
#else
		printf("HOPS unsupported\n");
#endif
		return 0;
	}
	if (!strcmp(op, "chroot_exec") && argc >= 4) {
		long rc = chroot(argv[2]);
		res("chroot", rc);
		if (rc == 0) {
			// After the chroot, a failed chdir or exec is a probe
			// failure (a denied chroot is reported by RES chroot).
			if (chdir("/") != 0) {
				res("chdir", -1);
				return 1;
			}
			char *a[] = { "true", NULL };
			execv(argv[3], a);
			res("exec", -1);
			return 1;
		}
		return 0;
	}
	if (!strcmp(op, "pivot")) {
		if (chdir("/") != 0)
			return 1;
		res("pivot_root", syscall(SYS_pivot_root, ".", "."));
		return 0;
	}
	if (!strcmp(op, "mount_tmpfs") && argc >= 3) {
		res("mount_tmpfs", mount("none", argv[2], "tmpfs", 0, NULL));
		return 0;
	}
	if (!strcmp(op, "setns_mnt") && argc >= 3) {
		int fd = open(argv[2], O_RDONLY);
		if (fd < 0) {
			res("open_ns", -1);
			return 0;
		}
		res("setns_mnt", setns(fd, CLONE_NEWNS));
		return 0;
	}
	if (!strcmp(op, "unshare")) {
		res("unshare_newns", unshare(CLONE_NEWNS));
		res("unshare_newuser", unshare(CLONE_NEWUSER));
		res("unshare_newuser_newns",
		    unshare(CLONE_NEWUSER | CLONE_NEWNS));
		return 0;
	}
	if (!strcmp(op, "clone_newns")) {
		for (int k = 0; k < 2; k++) {
			unsigned long flags =
				(k ? CLONE_NEWUSER : CLONE_NEWNS) | SIGCHLD;
			long pid = syscall(SYS_clone, flags, 0, 0, 0, 0);
			if (pid == 0)
				_exit(0);
			if (pid > 0)
				waitpid(pid, NULL, 0);
			res(k ? "clone_newuser" : "clone_newns", pid);
			struct {
				unsigned long long flags, pidfd, child_tid,
					parent_tid, exit_signal, stack,
					stack_size, tls;
			} args = { 0 };
			args.flags = k ? CLONE_NEWUSER : CLONE_NEWNS;
			args.exit_signal = SIGCHLD;
			pid = syscall(435 /* clone3 */, &args, sizeof(args));
			if (pid == 0)
				_exit(0);
			if (pid > 0)
				waitpid(pid, NULL, 0);
			res(k ? "clone3_newuser" : "clone3_newns", pid);
		}
		return 0;
	}
	if (!strcmp(op, "prctl_exe") && argc >= 3) {
		int fd = open(argv[2], O_RDONLY);
		if (fd < 0) {
			res("open_exe", -1);
			return 0;
		}
		res("prctl_set_mm_exe_file",
		    prctl(PR_SET_MM, PR_SET_MM_EXE_FILE, fd, 0, 0));
		return 0;
	}
	return 2;
#endif
}
