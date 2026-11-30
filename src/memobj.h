// memobj.h - memory entries, see memobj.c
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#ifndef PDLINUX_MEMOBJ_H
#define PDLINUX_MEMOBJ_H

#include <stdint.h>

// a new entry of size bytes: the name of a send right to it, or a Mach error
int memobj_create(uint64_t size, uint32_t *name);
// a new entry for pages this process has mapped from an entry, from the start of that entry: the same pages, and
// mappable writable only if prot has write
int memobj_share(uint64_t address, uint64_t size, int prot, uint32_t *name);
// a new entry whose pages are a dma-buf (one the GPU can use, from /dev/udmabuf): the same, or a Mach error, KERN_NOT_SUPPORTED when
// the host has no udmabuf
int memobj_create_gpu(uint64_t size, uint32_t *name);
// a new descriptor of the dma-buf behind a GPU entry, -1 for other entries
int memobj_dmabuf(uint32_t name);
// open("/dev/pdmem/<name in hex>"): the dma-buf of a GPU entry as a descriptor, for the host's GL to import. -2 for paths that are not this
int memobj_open_path(const char *path);
// maps an entry, or anonymous memory for a null name, into this process; a Mach error or 0
int memobj_map(uint32_t name, uint64_t *address, uint64_t size, int flags, uint64_t offset, int prot, int max_prot);

// mach_vm_remap within this process: size bytes at source appear at *address too. A shared mapping gives the same
// pages, other memory is copied. A Mach error or 0
int memobj_remap(uint64_t source, uint64_t *address, uint64_t size, int flags, int copy);

#endif
