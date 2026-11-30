// compat_arm64.h - the Linux system calls the generic (arm64) table lacks, as the calls that replace them
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0
// built with -include compat_arm64.h: syscall() takes the x86 numbers these files use and maps them to what arm64 has

#ifndef PDLINUX_COMPAT_ARM64_H
#define PDLINUX_COMPAT_ARM64_H

#if defined(__aarch64__)
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define PD_LEGACY_BASE 0x7000
#define SYS_open (PD_LEGACY_BASE + 1)
#define SYS_poll (PD_LEGACY_BASE + 2)
#define SYS_readlink (PD_LEGACY_BASE + 3)
#define SYS_unlink (PD_LEGACY_BASE + 4)
#define SYS_rmdir (PD_LEGACY_BASE + 5)
#define SYS_symlink (PD_LEGACY_BASE + 6)
#define SYS_chmod (PD_LEGACY_BASE + 7)
#define SYS_utimes (PD_LEGACY_BASE + 8)
#define SYS_futimesat_legacy (PD_LEGACY_BASE + 9)
#define SYS_rename (PD_LEGACY_BASE + 10)
#define SYS_mkdir (PD_LEGACY_BASE + 11)
#define SYS_dup2 (PD_LEGACY_BASE + 12)
#define SYS_fork (PD_LEGACY_BASE + 13)
#ifndef SYS_futimesat
#define SYS_futimesat (PD_LEGACY_BASE + 9)
#endif

static inline long pd_syscall(long nr, ...)
{
	va_list ap;
	long a[6];
	struct timespec ts[2];

	va_start(ap, nr);
	for (int i = 0; i < 6; i++)
		a[i] = va_arg(ap, long);
	va_end(ap);
	switch (nr) {
	case SYS_open: return syscall(SYS_openat, AT_FDCWD, a[0], a[1], a[2]);
	case SYS_poll: {
		struct timespec t, *tp = NULL;
		if (a[2] >= 0) {
			t.tv_sec = a[2] / 1000;
			t.tv_nsec = (a[2] % 1000) * 1000000;
			tp = &t;
		}
		return syscall(SYS_ppoll, a[0], a[1], tp, NULL, 0);
	}
	case SYS_readlink: return syscall(SYS_readlinkat, AT_FDCWD, a[0], a[1], a[2]);
	case SYS_unlink: return syscall(SYS_unlinkat, AT_FDCWD, a[0], 0);
	case SYS_rmdir: return syscall(SYS_unlinkat, AT_FDCWD, a[0], AT_REMOVEDIR);
	case SYS_symlink: return syscall(SYS_symlinkat, a[0], AT_FDCWD, a[1]);
	case SYS_chmod: return syscall(SYS_fchmodat, AT_FDCWD, a[0], a[1], 0);
	case SYS_utimes:
	case SYS_futimesat_legacy: {
		// utimes(path, tv[2]) and futimesat(dirfd, path, tv[2]): timevals become timespecs
		long dirfd = nr == SYS_utimes ? AT_FDCWD : a[0];
		const char *path = (const char *)(nr == SYS_utimes ? a[0] : a[1]);
		const struct timeval { long s, us; } *tv = (const void *)(nr == SYS_utimes ? a[1] : a[2]);
		if (tv) {
			for (int i = 0; i < 2; i++) {
				ts[i].tv_sec = tv[i].s;
				ts[i].tv_nsec = tv[i].us * 1000;
			}
		}
		return syscall(SYS_utimensat, dirfd, path, tv ? ts : NULL, 0);
	}
	case SYS_rename: return syscall(SYS_renameat, AT_FDCWD, a[0], AT_FDCWD, a[1]);
	case SYS_mkdir: return syscall(SYS_mkdirat, AT_FDCWD, a[0], a[1]);
	case SYS_dup2:
		if (a[0] == a[1])
			return syscall(SYS_fcntl, a[0], F_GETFD) < 0 ? -1 : a[1];
		return syscall(SYS_dup3, a[0], a[1], 0);
	case SYS_fork: return syscall(SYS_clone, SIGCHLD, 0, 0, 0, 0);
	}
	return syscall(nr, a[0], a[1], a[2], a[3], a[4], a[5]);
}
#define syscall pd_syscall
#endif

#endif
