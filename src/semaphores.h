// semaphores.h - Mach semaphores in the process
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause

#ifndef PDLINUX_SEMAPHORES_H
#define PDLINUX_SEMAPHORES_H

#include <stdint.h>

int semaphore_new(int32_t value, uint32_t *name);
int semaphore_is_name(uint32_t name);
int semaphore_signal_name(uint32_t name, int all);
int semaphore_wait_name(uint32_t name, int64_t timeout_ns);

#endif
