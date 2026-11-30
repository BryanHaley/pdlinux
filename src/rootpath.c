// rootpath.c - guest paths looked up inside the PureDarwin root, links resolved as if the root were the host's /
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0
// openat2 with RESOLVE_IN_ROOT does the lookup when the kernel has it, a walk of our own follows the links otherwise and
// for the store links of a merged root: an absolute link target is a guest path, so it can't lead out of the root

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "rootpath.h"

#ifndef SYS_openat2
#define SYS_openat2 437
#endif

struct how {
	uint64_t flags, mode, resolve;
};

#define RESOLVE_NO_MAGICLINKS 0x02
#define RESOLVE_IN_ROOT 0x10

static _Atomic int have_openat2 = 1;

// the host path a descriptor is open on
static int fd_path(int fd, char *out, size_t size)
{
	char link[48];
	ssize_t n;

	snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
	n = readlink(link, out, size - 1);
	if (n <= 0 || (size_t)n >= size - 1)
		return -1;
	out[n] = 0;
	return 0;
}

// a store path is the same file to every root: a merged root links each of its files into the tier that holds it
static int store_target(const char *t)
{
	return !strncmp(t, "/nix/store/", 11);
}

// the walk: one component at a time, links put back into the guest path, ".." never above the root
static int walk(const char *root, const char *guest, int nofollow, char *out, size_t size)
{
	char path[4096], done[4096], host[8192], target[4096];
	int links = 0;

	snprintf(path, sizeof(path), "%s", guest);
restart:
	done[0] = 0;
	for (const char *p = path;;) {
		while (*p == '/')
			p++;
		if (!*p)
			break;
		const char *e = strchrnul(p, '/');
		size_t n = (size_t)(e - p), dl = strlen(done);
		if (n == 1 && p[0] == '.') {
			p = e;
			continue;
		}
		if (n == 2 && p[0] == '.' && p[1] == '.') {
			char *s = strrchr(done, '/');
			if (s)
				*s = 0;
			p = e;
			continue;
		}
		if (dl + n + 2 >= sizeof(done))
			return -ENAMETOOLONG;
		done[dl] = '/';
		memcpy(done + dl + 1, p, n);
		done[dl + 1 + n] = 0;
		p = e;
		snprintf(host, sizeof(host), "%s%s", root, done);
		struct stat st;
		if (lstat(host, &st) != 0) {
			if (!links)
				return -ENOENT;
			// a link led here: the missing file is the root's, the kernel answers for it
			snprintf(out, size, "%s%s", host, p);
			return 1;
		}
		if (!S_ISLNK(st.st_mode) || (nofollow && !*p))
			continue;
		ssize_t tl = readlink(host, target, sizeof(target) - 1);
		if (tl <= 0)
			return -EIO;
		target[tl] = 0;
		if (++links > 40)
			return -ELOOP;
		char next[4096];
		if (store_target(target)) {
			// the rest of the way is in the store, whose links stay inside it
			if (snprintf(out, size, "%s%s", target, p) >= (int)size)
				return -ENAMETOOLONG;
			return faccessat(AT_FDCWD, out, F_OK, nofollow ? AT_SYMLINK_NOFOLLOW : 0) == 0 ? 0 : 1;
		}
		if (target[0] == '/')
			snprintf(next, sizeof(next), "%s%s", target, p);
		else {
			*strrchr(done, '/') = 0;
			snprintf(next, sizeof(next), "%s/%s%s", done, target, p);
		}
		snprintf(path, sizeof(path), "%s", next);
		goto restart;
	}
	snprintf(out, size, "%s%s", root, done[0] ? done : "");
	return 0;
}

int pd_root_resolve(const char *root, const char *guest, int nofollow, char *out, size_t size)
{
	if (!root || !guest || guest[0] != '/')
		return -EINVAL;
	// the root is opened for each lookup: a program may close any descriptor, a kept one could change under us
	int fd = atomic_load(&have_openat2) ? open(root, O_PATH | O_DIRECTORY | O_CLOEXEC) : -1;
	if (fd >= 0) {
		struct how how = { O_PATH | O_CLOEXEC | (nofollow ? O_NOFOLLOW : 0), 0, RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS };
		const char *rel = guest + strspn(guest, "/");
		int f = (int)syscall(SYS_openat2, fd, *rel ? rel : ".", &how, sizeof(how)), err = errno;
		close(fd);
		if (f >= 0) {
			int r = fd_path(f, out, size);
			close(f);
			if (r == 0)
				return 0;
		} else if (err == ENOSYS || err == EPERM || err == E2BIG)
			// an old kernel, or a seccomp profile without openat2: the walk does it all
			atomic_store(&have_openat2, 0);
		else if (err != ENOENT && err != ELOOP && err != ENOTDIR)
			return -err;
	}
	return walk(root, guest, nofollow, out, size);
}
