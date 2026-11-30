// mach_kernel.h - MIG requests to the task, thread and host ports, answered in the process
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#ifndef PDLINUX_MACH_KERNEL_H
#define PDLINUX_MACH_KERNEL_H

#include <stdint.h>

// buf holds the request on entry and the reply on return; the result is a mach_msg_return_t
// the header comes from mach_msg2's registers: bits and size, remote and local ports, voucher and message ID
uint32_t mach_kernel_message(void *buf, uint64_t bits_size, uint64_t remote_local, uint64_t voucher_id, int trace);

#endif
