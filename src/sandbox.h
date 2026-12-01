// sandbox.h - sandbox_init's profiles enforced in the loader
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#ifndef PDLINUX_SANDBOX_H
#define PDLINUX_SANDBOX_H

#include <stddef.h>
#include <stdint.h>

// the operations of a compiled profile, as libsandbox's sandbox_profile.h numbers them
#define SB_READ_DATA 0x001
#define SB_READ_METADATA 0x002
#define SB_WRITE_DATA 0x004
#define SB_WRITE_CREATE 0x008
#define SB_WRITE_UNLINK 0x010
#define SB_WRITE_SETUGID 0x020
#define SB_WRITE_ATTR 0x040
#define SB_PROCESS_EXEC 0x080
#define SB_NET_OUTBOUND 0x100
#define SB_NET_INBOUND 0x200
#define SB_MACH_LOOKUP 0x800
// the filter type of a mach-lookup check of an XPC service, libxpc's lookup of a service by its name
#define SB_CHECK_XPC 12

// a compiled profile from __mac_syscall("Sandbox", 0): 0, -EPERM when one is already in force, -EINVAL when malformed
long sandbox_load(const void *data, size_t size);
int sandbox_active(void);
// 0 when the profile allows every operation in ops on the guest path, -EPERM otherwise
long sandbox_check_path(uint32_t ops, const char *guest);
long sandbox_check_net(uint32_t ops, int ip, int loopback, int protocol, const char *unix_path);
// sandbox_check() for a host pid, 0 for this process: *answer is 1 when the operation is refused, or with no
// operation when the process is sandboxed
long sandbox_query(int pid, long guest_pid, const char *operation, int type, const char *name, uint32_t flags, uint64_t *answer);
// the profile across an exec: a descriptor for the new loader, and the loader taking it in
int sandbox_export_fd(void);
void sandbox_import_fd(int fd);

#endif
