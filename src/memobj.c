// memobj.c - memory entries: a port that stands for a piece of shared memory, which any task holding a send right can map
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0
//
// A memory entry is a broker port whose memory is a file in /dev/shm named by the port's number. The file is
// removed by the broker when the last name for the port goes, as the memory goes with the last right on Darwin.
// This is what IOSurface is built on: a surface's pages are an entry and its port is what other processes are given.

#define _GNU_SOURCE
#include <errno.h>
#include <linux/udmabuf.h>
#include <string.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "darwin_syscalls.h"
#include "machc.h"
#include "machd.h"
#include "memobj.h"
#include "vmmap.h"

#define KERN_INVALID_ARGUMENT 4
#define KERN_NO_SPACE 3
#define KERN_INVALID_RIGHT 17
#define KERN_RESOURCE_SHORTAGE 6
#define VM_FLAGS_ANYWHERE 1

static int entry_path(char *path, size_t size, uint32_t port)
{
	uint32_t broker = machc_broker_pid();

	if (!broker)
		return -1;
	machd_entry_path(path, size, broker, port);
	return 0;
}

int memobj_create(uint64_t size, uint32_t *name)
{
	char path[96];
	uint32_t id, n;
	int fd, kr;

	if (size == 0 || size > (1ull << 40))
		return KERN_INVALID_ARGUMENT;
	if ((kr = machc_alloc(1, &n)) != 0)
		return kr;
	if ((kr = machc_port_id(n, &id)) != 0) {
		machc_destruct(n, 1);
		return kr;
	}
	if (entry_path(path, sizeof(path), id) != 0) {
		machc_destruct(n, 1);
		return KERN_RESOURCE_SHORTAGE;
	}
	unlink(path);
	fd = open(path, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
	if (fd < 0 || ftruncate(fd, (off_t)size) != 0) {
		if (fd >= 0)
			close(fd);
		unlink(path);
		machc_destruct(n, 1);
		return KERN_RESOURCE_SHORTAGE;
	}
	close(fd);
	// only the send right stays: the entry lives while anyone holds one
	machc_mod_refs(n, 1, -1);
	*name = n;
	return 0;
}

// an entry for memory already mapped from an entry (Chromium makes a read-only entry of a shared region this way):
// a second name for the same file, so both see the same pages
int memobj_share(uint64_t address, uint64_t size, int prot, uint32_t *name)
{
	char line[512], prefix[96], src[96], dst[96];
	uint32_t id, n;
	int found = 0, kr;
	FILE *f = fopen("/proc/self/maps", "r");

	if (!f)
		return KERN_INVALID_ARGUMENT;
	if (entry_path(prefix, sizeof(prefix), 0) != 0) {
		fclose(f);
		return KERN_RESOURCE_SHORTAGE;
	}
	prefix[strlen(prefix) - 1] = 0; // the port number is the end of the name
	while (!found && fgets(line, sizeof(line), f)) {
		unsigned long lo, hi, off;
		int at = 0;

		if (sscanf(line, "%lx-%lx %*s %lx %*s %*s %n", &lo, &hi, &off, &at) < 3 || at == 0)
			continue;
		if (address < lo || address + size > hi || off + (address - lo) != 0)
			continue;
		line[strcspn(line, "\n")] = 0;
		char *path = line + at;
		char *deleted = strstr(path, " (deleted)");
		if (deleted)
			*deleted = 0;
		if (strncmp(path, prefix, strlen(prefix)) != 0)
			continue;
		snprintf(src, sizeof(src), "%s", path);
		found = 1;
	}
	fclose(f);
	if (!found)
		return KERN_INVALID_ARGUMENT;
	if ((kr = machc_alloc(1, &n)) != 0)
		return kr;
	if ((kr = machc_port_id(n, &id)) != 0 || entry_path(dst, sizeof(dst), id) != 0) {
		machc_destruct(n, 1);
		return kr ? kr : KERN_RESOURCE_SHORTAGE;
	}
	unlink(dst);
	if (link(src, dst) != 0) {
		machc_destruct(n, 1);
		return KERN_RESOURCE_SHORTAGE;
	}
	if (!(prot & 2)) { // an entry without write permission can not be mapped writable, as on Darwin
		char mark[104];
		int fd;

		snprintf(mark, sizeof(mark), "%s.ro", dst);
		if ((fd = open(mark, O_WRONLY | O_CREAT | O_CLOEXEC, 0600)) >= 0)
			close(fd);
	}
	machc_mod_refs(n, 1, -1);
	*name = n;
	return 0;
}

// a memfd of the size made a dma-buf by udmabuf: system memory the CPU maps and the GPU imports
static int make_dmabuf(uint64_t size)
{
	struct udmabuf_create create;
	int memfd, ud, dmabuf;

	if ((memfd = (int)syscall(SYS_memfd_create, "pdlinux-gpu", 3u /* MFD_CLOEXEC | MFD_ALLOW_SEALING */)) < 0)
		return -1;
	if (ftruncate(memfd, (off_t)size) != 0 || fcntl(memfd, F_ADD_SEALS, F_SEAL_SHRINK) != 0) {
		close(memfd);
		return -1;
	}
	// PDLINUX_NO_UDMABUF=1 acts as a host without /dev/udmabuf, for trying the fallback
	if (getenv("PDLINUX_NO_UDMABUF") != NULL || (ud = open("/dev/udmabuf", O_RDWR | O_CLOEXEC)) < 0) {
		close(memfd);
		return -1;
	}
	memset(&create, 0, sizeof(create));
	create.memfd = (uint32_t)memfd;
	create.flags = UDMABUF_FLAGS_CLOEXEC;
	create.offset = 0;
	create.size = size;
	dmabuf = ioctl(ud, UDMABUF_CREATE, &create);
	close(ud);
	close(memfd);
	return dmabuf;
}

#define KERN_NOT_SUPPORTED 46

int memobj_create_gpu(uint64_t size, uint32_t *name)
{
	uint32_t n;
	int dmabuf, kr;

	if (size == 0 || size > (1ull << 36))
		return KERN_INVALID_ARGUMENT;
	size = (size + 4095) & ~4095ull;
	if ((dmabuf = make_dmabuf(size)) < 0)
		return KERN_NOT_SUPPORTED;
	if ((kr = machc_alloc(1, &n)) != 0) {
		close(dmabuf);
		return kr;
	}
	kr = machc_memfd_put(n, dmabuf);
	close(dmabuf);
	if (kr != 0) {
		machc_destruct(n, 1);
		return kr;
	}
	machc_mod_refs(n, 1, -1);
	*name = n;
	return 0;
}

int memobj_dmabuf(uint32_t name)
{
	int fd = -1;

	return machc_memfd_get(name, &fd) == 0 ? fd : -1;
}

int memobj_open_path(const char *path)
{
	if (strncmp(path, "/dev/pdmem/", 11) != 0)
		return -2;
	return memobj_dmabuf((uint32_t)strtoul(path + 11, NULL, 16));
}

int memobj_map(uint32_t name, uint64_t *address, uint64_t size, int flags, uint64_t offset, int prot, int max_prot)
{
	char path[96];
	uint32_t id;
	int fd, mflags = MAP_SHARED;
	void *p;

	if (name == 0) {
		mflags = MAP_PRIVATE | MAP_ANONYMOUS;
		fd = -1;
	} else {
		if (machc_port_id(name, &id) != 0) {
			pd_log("pdlinux: map of entry %x: the broker knows no such name\n", name);
			return KERN_INVALID_ARGUMENT;
		}
		if (entry_path(path, sizeof(path), id) != 0) {
			pd_log("pdlinux: map of entry %x: no broker\n", name);
			return KERN_INVALID_ARGUMENT;
		}
		if ((prot | max_prot) & 2) {
			char mark[104];

			snprintf(mark, sizeof(mark), "%s.ro", path);
			if (access(mark, F_OK) == 0)
				return KERN_INVALID_RIGHT;
		}
		// a GPU entry has no file, its pages are the dma-buf the broker keeps
		if ((fd = open(path, O_RDWR | O_CLOEXEC)) < 0 && (fd = memobj_dmabuf(name)) < 0) {
			pd_log("pdlinux: [%d] map of entry %x (port %u): no memory behind it, %s said %s\n", (int)getpid(), name, id, path, strerror(errno));
			return KERN_INVALID_ARGUMENT;
		}
	}
	if (!(flags & VM_FLAGS_ANYWHERE))
		mflags |= MAP_FIXED_NOREPLACE;
	long q = pd_mmap(flags & VM_FLAGS_ANYWHERE ? NULL : (void *)*address, (size_t)size, prot & 7, mflags, fd, (off_t)offset, 0);
	if (fd >= 0)
		close(fd);
	if (q < 0 && q > -4096) {
		pd_log("pdlinux: map of entry %x: mmap of %llu bytes at offset %llu said %s\n", name, (unsigned long long)size,
		       (unsigned long long)offset, strerror((int)-q));
		return q == -ENOMEM ? KERN_NO_SPACE : KERN_INVALID_ARGUMENT;
	}
	p = (void *)q;
	*address = (uint64_t)p;
	return 0;
}

#define VM_FLAGS_OVERWRITE 0x4000

// the protection the mapping at address has now, PROT_ bits
static int mapped_prot(uint64_t address)
{
	char line[512];
	int prot = PROT_READ | PROT_WRITE;
	FILE *f = fopen("/proc/self/maps", "r");

	while (f && fgets(line, sizeof(line), f)) {
		unsigned long lo, hi;
		char perm[8];

		if (sscanf(line, "%lx-%lx %7s", &lo, &hi, perm) == 3 && address >= lo && address < hi) {
			prot = (perm[0] == 'r' ? PROT_READ : 0) | (perm[1] == 'w' ? PROT_WRITE : 0) | (perm[2] == 'x' ? PROT_EXEC : 0);
			break;
		}
	}
	if (f)
		fclose(f);
	return prot;
}

int memobj_remap(uint64_t source, uint64_t *address, uint64_t size, int flags, int copy)
{
	int anywhere = flags & VM_FLAGS_ANYWHERE;
	long q;

	if (size == 0 || (source & 4095))
		return KERN_INVALID_ARGUMENT;
	size = (size + 4095) & ~4095ull;
#ifndef PD_ARM64
	if (!copy && (anywhere || (flags & VM_FLAGS_OVERWRITE))) {
		// a duplicate of a shared mapping, which Linux makes of an old size of 0
		q = syscall(SYS_mremap, (void *)source, 0, (size_t)size, MREMAP_MAYMOVE | (anywhere ? 0 : MREMAP_FIXED),
		            anywhere ? NULL : (void *)*address);
		if (q != -1) {
			*address = (uint64_t)q;
			return 0;
		}
	}
#endif
	int mflags = MAP_PRIVATE | MAP_ANONYMOUS;
	if (!anywhere)
		mflags |= (flags & VM_FLAGS_OVERWRITE) ? MAP_FIXED : MAP_FIXED_NOREPLACE;
	q = pd_mmap(anywhere ? NULL : (void *)*address, (size_t)size, PROT_READ | PROT_WRITE, mflags, -1, 0, 0);
	if (q < 0 && q > -4096)
		return q == -ENOMEM ? KERN_NO_SPACE : KERN_INVALID_ARGUMENT;
	memcpy((void *)q, (const void *)source, (size_t)size);
	// the copy has the protection of what it copies: V8 remaps its builtins, which run from the new place
	int prot = mapped_prot(source);
	if (prot != (PROT_READ | PROT_WRITE))
		pd_mprotect((void *)q, (size_t)size, prot);
	*address = (uint64_t)q;
	return 0;
}
