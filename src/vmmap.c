// vmmap.c - memory mapping with the Darwin side's page size, and the lowering of code that is mapped executable
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "arch.h"
#include "vmmap.h"

static long raw3(long nr, long a, long b, long c, long d, long e, long f)
{
	long r = syscall(nr, a, b, c, d, e, f);

	return r == -1 ? -errno : r;
}

#ifndef PD_ARM64
// A Darwin x86_64 process has nothing below 4 GB, its page zero covers that, and the Swift and Objective-C runtimes
// count on it: a pointer there is no object (Swift keeps enum cases in those values). Linux places mappings far
// above, but elftrans on macOS keeps the low 4 GB for what may hold a thread pointer and puts small mappings there:
// a mapping the host placed that low is asked for again above the Mach-O range
#define DARWIN_FLOOR 0x100000000ul
#define DARWIN_HINT 0x1000000000ul

long pd_mmap(void *addr, size_t len, int prot, int flags, int fd, off_t off, int jit)
{
	(void)jit;
	long r = raw3(SYS_mmap, (long)addr, (long)len, prot, flags, fd, off);

	if (addr == NULL && !(flags & (MAP_FIXED | MAP_FIXED_NOREPLACE)) && r > 0 && (unsigned long)r < DARWIN_FLOOR) {
		long q = raw3(SYS_mmap, (long)DARWIN_HINT, (long)len, prot, flags, fd, off);

		if (q > 0 && (unsigned long)q >= DARWIN_FLOOR) {
			raw3(SYS_munmap, r, (long)len, 0, 0, 0, 0);
			return q;
		}
		if (q > 0)
			raw3(SYS_munmap, q, (long)len, 0, 0, 0, 0);
	}
	return r;
}

long pd_mprotect(void *addr, size_t len, int prot)
{
	return raw3(SYS_mprotect, (long)addr, (long)len, prot, 0, 0, 0);
}

long pd_munmap(void *addr, size_t len)
{
	return raw3(SYS_munmap, (long)addr, (long)len, 0, 0, 0, 0);
}

void pd_note_lowered(uint64_t addr, uint64_t len)
{
	(void)addr, (void)len;
}

void pd_jit_exec(void)
{
}
#else

// ranges whose code has been lowered, and the MAP_JIT regions that are lowered again when they turn executable
#define MAX_RANGES 8192
struct range { uint64_t lo, hi; };
static struct range lowered[MAX_RANGES], jitregs[256];
static int nlowered, njit;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;

static void forget(struct range *t, int *n, uint64_t lo, uint64_t hi)
{
	for (int i = 0; i < *n;) {
		struct range *r = &t[i];

		if (r->hi <= lo || r->lo >= hi) {
			i++;
			continue;
		}
		if (r->lo < lo && r->hi > hi) {
			if (*n < (t == lowered ? MAX_RANGES : 256)) {
				t[(*n)++] = (struct range){ hi, r->hi };
			}
			r->hi = lo;
			i++;
		} else if (r->lo < lo) {
			r->hi = lo;
			i++;
		} else if (r->hi > hi) {
			r->lo = hi;
			i++;
		} else {
			t[i] = t[--*n];
		}
	}
}

static void add(struct range *t, int *n, int max, uint64_t lo, uint64_t hi)
{
	forget(t, n, lo, hi);
	if (*n < max)
		t[(*n)++] = (struct range){ lo, hi };
}

static int covered(uint64_t lo, uint64_t hi)
{
	for (int i = 0; i < nlowered; i++)
		if (lowered[i].lo <= lo && lowered[i].hi >= hi)
			return 1;
	return 0;
}

void pd_note_lowered(uint64_t addr, uint64_t len)
{
	pthread_mutex_lock(&lock);
	add(lowered, &nlowered, MAX_RANGES, addr, addr + len);
	pthread_mutex_unlock(&lock);
}

static uint64_t down(uint64_t v) { return v & ~PD_PAGE_MASK; }
static uint64_t up(uint64_t v) { return (v + PD_PAGE_MASK) & ~PD_PAGE_MASK; }

long pd_munmap(void *addr, size_t len)
{
	uint64_t lo = down((uint64_t)addr), hi = up((uint64_t)addr + len);

	pthread_mutex_lock(&lock);
	forget(lowered, &nlowered, lo, hi);
	forget(jitregs, &njit, lo, hi);
	pthread_mutex_unlock(&lock);
	return raw3(SYS_munmap, (long)lo, (long)(hi - lo), 0, 0, 0, 0);
}

// a range turns executable: lowered once, in place, the pages stay as they were otherwise
static long make_exec(uint64_t lo, uint64_t hi, int prot)
{
	long r;

	pthread_mutex_lock(&lock);
	int done = covered(lo, hi);
	pthread_mutex_unlock(&lock);
	if (!done) {
		// code that did not come from a Mach-O section list: everything in it is an instruction
		r = raw3(SYS_mprotect, (long)lo, (long)(hi - lo), PROT_READ | PROT_WRITE, 0, 0, 0);
		if (r < 0)
			return r;
		arch_lower_range((void *)lo, hi - lo, 0, -1, 0);
		pthread_mutex_lock(&lock);
		add(lowered, &nlowered, MAX_RANGES, lo, hi);
		pthread_mutex_unlock(&lock);
	}
	return raw3(SYS_mprotect, (long)lo, (long)(hi - lo), prot, 0, 0, 0);
}

long pd_mprotect(void *addr, size_t len, int prot)
{
	uint64_t lo = down((uint64_t)addr), hi = up((uint64_t)addr + len);

	if (prot & PROT_EXEC)
		return make_exec(lo, hi, prot);
	return raw3(SYS_mprotect, (long)lo, (long)(hi - lo), prot, 0, 0, 0);
}

// a Darwin mapping sits on a 16 KiB boundary and covers whole 16 KiB pages, the host only guarantees 4 KiB
static long map_region(void *addr, size_t len, int prot, int flags, int fd, off_t off, int jit, int cfd)
{
	int fixed = (flags & (MAP_FIXED | MAP_FIXED_NOREPLACE)) != 0;
	int file = !(flags & MAP_ANONYMOUS);
	int exec = (prot & PROT_EXEC) != 0;
	int lower_file = exec && file && !(flags & MAP_SHARED);
	int mprot = lower_file && cfd < 0 ? (prot | PROT_READ | PROT_WRITE) : prot;
	int srcfd = fd;

	// a lowered copy of the file was made once and is shared: map it where the file was asked for
	if (cfd >= 0) {
		fd = cfd;
		lower_file = 0;
	}
	uint64_t want = up(len);
	long p;

	if (len == 0)
		return -EINVAL;
	if (fixed) {
		uint64_t a = down((uint64_t)addr);

		if (a != (uint64_t)addr && file)
			off -= (off_t)((uint64_t)addr - a);
		pthread_mutex_lock(&lock);
		forget(lowered, &nlowered, a, a + want);
		forget(jitregs, &njit, a, a + want);
		pthread_mutex_unlock(&lock);
		p = raw3(SYS_mmap, (long)a, (long)want, mprot, flags, fd, off);
	} else {
		// room for the slack that aligning takes off: 12 KiB on a 4 KiB host
		long extra = (long)PD_PAGE_SIZE - sysconf(_SC_PAGESIZE);

		if (extra < 0)
			extra = 0; // a 64 KiB host maps in bigger units than the guest wants, nothing to trim
		p = raw3(SYS_mmap, (long)addr, (long)(want + extra), mprot, flags, fd, off);
		if (p < 0 && p > -4096)
			return p;
		uint64_t base = (uint64_t)p, al = up(base);

		if (al != base || extra) {
			// a file mapping cannot slide, it is redone at the aligned address over the slack
			uint64_t end = base + want + extra;

			if (file) {
				long q = raw3(SYS_mmap, (long)al, (long)want, mprot, (flags & ~MAP_FIXED_NOREPLACE) | MAP_FIXED, fd, off);
				if (q < 0 && q > -4096) {
					raw3(SYS_munmap, (long)base, (long)(want + extra), 0, 0, 0, 0);
					return q;
				}
				if (al > base)
					raw3(SYS_munmap, (long)base, (long)(al - base), 0, 0, 0, 0);
				if (end > al + want)
					raw3(SYS_munmap, (long)(al + want), (long)(end - al - want), 0, 0, 0, 0);
			} else {
				if (al > base)
					raw3(SYS_munmap, (long)base, (long)(al - base), 0, 0, 0, 0);
				if (end > al + want)
					raw3(SYS_munmap, (long)(al + want), (long)(end - al - want), 0, 0, 0, 0);
			}
		}
		p = (long)al;
	}
	if (p < 0 && p > -4096)
		return p;
	(void)srcfd;
	if (cfd >= 0) {
		pd_note_lowered((uint64_t)p, want);
	} else if (lower_file) {
		arch_lower_range((void *)p, want, 1, fd, (uint64_t)off);
		pd_note_lowered((uint64_t)p, want);
		raw3(SYS_mprotect, p, (long)want, prot, 0, 0, 0);
	} else if (jit) {
		pthread_mutex_lock(&lock);
		add(jitregs, &njit, 256, (uint64_t)p, (uint64_t)p + want);
		pthread_mutex_unlock(&lock);
	}
	return p;
}

long pd_mmap(void *addr, size_t len, int prot, int flags, int fd, off_t off, int jit)
{
	int lower_file = (prot & PROT_EXEC) && !(flags & MAP_ANONYMOUS) && !(flags & MAP_SHARED);
	int cfd = lower_file ? pdlinux_lowered_file(fd) : -1;
	long r = map_region(addr, len, prot, flags, fd, off, jit, cfd);

	// the lowered copy was only needed for the mapping, whatever came of it
	if (cfd >= 0)
		close(cfd);
	return r;
}

void pd_jit_exec(void)
{
	struct range copy[256];
	int n;

	pthread_mutex_lock(&lock);
	n = njit;
	memcpy(copy, jitregs, sizeof(copy));
	pthread_mutex_unlock(&lock);
	for (int i = 0; i < n; i++)
		arch_lower_range((void *)copy[i].lo, copy[i].hi - copy[i].lo, 0, -1, 0);
}
#endif
