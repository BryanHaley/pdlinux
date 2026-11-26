// memobj.h - memory entries, see memobj.c
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause

#ifndef PDLINUX_MEMOBJ_H
#define PDLINUX_MEMOBJ_H

#include <stdint.h>

// a new entry of size bytes: the name of a send right to it, or a Mach error
int memobj_create(uint64_t size, uint32_t *name);
// maps an entry, or anonymous memory for a null name, into this process; a Mach error or 0
int memobj_map(uint32_t name, uint64_t *address, uint64_t size, int flags, uint64_t offset, int prot);

#endif
