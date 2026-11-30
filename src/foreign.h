// foreign.h - task ports for other processes, their threads and the processor set, answered from /proc
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#ifndef PDLINUX_FOREIGN_H
#define PDLINUX_FOREIGN_H

#include <stddef.h>
#include <stdint.h>

// the processor set's name and control ports, fixed names like the task, thread and host ports
#define FOREIGN_PSET_NAME 0x603
#define FOREIGN_PSET_PRIV 0x703

int foreign_is_name(uint32_t name);
// whether a request to remote with this ID is answered here
int foreign_handles(uint32_t remote, int32_t id);
// buf holds the request on entry and the reply on return
uint32_t foreign_message(void *buf, uint32_t remote, uint32_t local, int32_t id);
long foreign_task_for_pid(long dpid, uint32_t *out);
long foreign_pid_for_task(uint32_t name, int *dpid);
long foreign_mod_refs(uint32_t name, int32_t delta);
long foreign_proc_cputype(long dpid, void *oldp, size_t *oldlenp);

#endif
