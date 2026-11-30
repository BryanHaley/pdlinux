// vmmap.h - memory mapping with the Darwin side's page size, and the lowering of code that is mapped executable
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#ifndef PDLINUX_VMMAP_H
#define PDLINUX_VMMAP_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define PD_MAP_JIT 0x800

// like the mmap system call, address or -errno, with Linux protection and flags, lengths in Darwin pages
long pd_mmap(void *addr, size_t len, int prot, int flags, int fd, off_t off, int jit);
long pd_mprotect(void *addr, size_t len, int prot);
long pd_munmap(void *addr, size_t len);
// memory the loader filled and lowered itself
void pd_note_lowered(uint64_t addr, uint64_t len);
// pthread_jit_write_protect_np: the JIT regions are code again, lower what was written
void pd_jit_exec(void);

#endif
