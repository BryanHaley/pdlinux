// semaphores.h - Mach semaphores in the process
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#ifndef PDLINUX_SEMAPHORES_H
#define PDLINUX_SEMAPHORES_H

#include <stdint.h>

int semaphore_new(int32_t value, uint32_t *name);
int semaphore_destroy_name(uint32_t name);
int semaphore_is_name(uint32_t name);
int semaphore_signal_name(uint32_t name, int all);
int semaphore_wait_name(uint32_t name, int64_t timeout_ns);

long psynch_mutexwait(uint64_t mutex, uint32_t mgen);
long psynch_mutexdrop(uint64_t mutex);
long psynch_rwwait(uint64_t rwlock, uint32_t lgen, int flags, int exclusive);
long psynch_rwunlock(uint64_t rwlock, int flags);

long psynch_cvwait(uint64_t cv, uint64_t lsgen, uint64_t mutex, uint64_t mugen, int64_t sec, int32_t nsec);
long psynch_cvsignal(uint64_t cv, uint64_t lsgen, int all);

#endif
