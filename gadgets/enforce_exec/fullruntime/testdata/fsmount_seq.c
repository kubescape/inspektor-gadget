/* Copyright 2026 The Inspektor Gadget authors
 * SPDX-License-Identifier: Apache-2.0 */
/* fsmount_seq OP...: the new mount API, one call per OP on one fs context,
 * as runc prepares the private procfs of an exec entry. For the K3 tests.
 *   open:TYPE     fsopen
 *   set:KEY=VAL   fsconfig(FSCONFIG_SET_STRING)
 *   create        fsconfig(FSCONFIG_CMD_CREATE)
 *   mount         fsmount
 *   reconf        fsconfig(FSCONFIG_CMD_RECONFIGURE)
 *   move:PATH     move_mount of the mount to PATH
 *   race:N        N rounds of two threads that fsmount at the same time, one
 *                 a procfs with subset=pid, the other a tmpfs
 * A failed call exits 1. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

enum { SET_STRING = 1, CMD_CREATE = 6, CMD_RECONFIGURE = 7 };
static pthread_barrier_t gate;
static int rounds;

static long check(long ret, const char *what)
{
	if (ret < 0) {
		perror(what);
		exit(1);
	}
	return ret;
}
static int fs_open(const char *type)
{
	return check(syscall(SYS_fsopen, type, 1 /* CLOEXEC */), "fsopen");
}
static void fs_set(int fs, const char *key, const char *value)
{
	check(syscall(SYS_fsconfig, fs, SET_STRING, key, value, 0), key);
}
static void fs_cmd(int fs, int cmd)
{
	check(syscall(SYS_fsconfig, fs, cmd, NULL, NULL, 0), "fsconfig");
}
static int fs_mount(int fs)
{
	return check(syscall(SYS_fsmount, fs, 1 /* CLOEXEC */, 0), "fsmount");
}
static void *race(void *type)
{
	for (int i = 0; i < rounds; i++) {
		int fs = fs_open(type);
		if (!strcmp(type, "proc"))
			fs_set(fs, "subset", "pid");
		fs_cmd(fs, CMD_CREATE);
		pthread_barrier_wait(&gate);
		close(fs_mount(fs));
		close(fs);
	}
	return NULL;
}

int main(int argc, char **argv)
{
	int fs = -1, mnt = -1;
	for (int i = 1; i < argc; i++) {
		char *op = argv[i], *arg = strchr(op, ':');
		if (arg)
			*arg++ = 0;
		if (!strcmp(op, "open") && arg) {
			fs = fs_open(arg);
		} else if (!strcmp(op, "set") && arg && strchr(arg, '=')) {
			char *value = strchr(arg, '=');
			*value++ = 0;
			fs_set(fs, arg, value);
		} else if (!strcmp(op, "create")) {
			fs_cmd(fs, CMD_CREATE);
		} else if (!strcmp(op, "mount")) {
			mnt = fs_mount(fs);
		} else if (!strcmp(op, "reconf")) {
			fs_cmd(fs, CMD_RECONFIGURE);
		} else if (!strcmp(op, "move") && arg) {
			check(syscall(SYS_move_mount, mnt, "", AT_FDCWD, arg,
				      4 /* F_EMPTY_PATH */),
			      "move_mount");
		} else if (!strcmp(op, "race") && arg) {
			pthread_t t;
			rounds = atoi(arg);
			pthread_barrier_init(&gate, NULL, 2);
			if (pthread_create(&t, NULL, race, "proc"))
				return 1;
			race("tmpfs");
			pthread_join(t, NULL);
		} else {
			return fprintf(stderr, "bad op %s\n", op), 2;
		}
	}
	return 0;
}
