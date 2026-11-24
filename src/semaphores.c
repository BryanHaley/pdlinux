// semaphores.c - Mach semaphores in the process: a counter per semaphore port, waits and wakes on a futex
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause

#define _GNU_SOURCE
#include <errno.h>
#include <linux/futex.h>
#include <stdatomic.h>
#include <stdint.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include "semaphores.h"

#define MAX_SEMAPHORES 4096
#define FIRST_NAME 0x100003u
#define KERN_SUCCESS 0
#define KERN_INVALID_ARGUMENT 4
#define KERN_RESOURCE_SHORTAGE 6
#define KERN_OPERATION_TIMED_OUT 49

// names are handed out in order, the slot is the name's index
static _Atomic int32_t values[MAX_SEMAPHORES];
static _Atomic uint32_t used;

static _Atomic int32_t *slot(uint32_t name)
{
	uint32_t i = (name - FIRST_NAME) >> 8;

	if (name < FIRST_NAME || ((name - FIRST_NAME) & 0xff) || i >= atomic_load(&used))
		return NULL;
	return &values[i];
}

int semaphore_new(int32_t value, uint32_t *name)
{
	uint32_t i = atomic_fetch_add(&used, 1);

	if (i >= MAX_SEMAPHORES)
		return KERN_RESOURCE_SHORTAGE;
	atomic_store(&values[i], value);
	*name = FIRST_NAME + (i << 8);
	return KERN_SUCCESS;
}

int semaphore_is_name(uint32_t name)
{
	return slot(name) != NULL;
}

int semaphore_signal_name(uint32_t name, int all)
{
	_Atomic int32_t *v = slot(name);

	if (v == NULL)
		return KERN_INVALID_ARGUMENT;
	atomic_fetch_add(v, 1);
	syscall(SYS_futex, (int32_t *)v, FUTEX_WAKE_PRIVATE, all ? 0x7fffffff : 1, NULL, NULL, 0);
	return KERN_SUCCESS;
}

// take one count, sleeping while there is none; timeout_ns < 0 waits forever
int semaphore_wait_name(uint32_t name, int64_t timeout_ns)
{
	_Atomic int32_t *v = slot(name);
	struct timespec end;

	if (v == NULL)
		return KERN_INVALID_ARGUMENT;
	if (timeout_ns >= 0) {
		clock_gettime(CLOCK_MONOTONIC, &end);
		end.tv_sec += timeout_ns / 1000000000, end.tv_nsec += timeout_ns % 1000000000;
		if (end.tv_nsec >= 1000000000)
			end.tv_sec++, end.tv_nsec -= 1000000000;
	}
	for (;;) {
		int32_t cur = atomic_load(v);
		if (cur > 0 && atomic_compare_exchange_weak(v, &cur, cur - 1))
			return KERN_SUCCESS;
		if (cur > 0)
			continue;
		struct timespec rel, now, *wait = NULL;
		if (timeout_ns >= 0) {
			clock_gettime(CLOCK_MONOTONIC, &now);
			rel.tv_sec = end.tv_sec - now.tv_sec, rel.tv_nsec = end.tv_nsec - now.tv_nsec;
			if (rel.tv_nsec < 0)
				rel.tv_sec--, rel.tv_nsec += 1000000000;
			if (rel.tv_sec < 0)
				return KERN_OPERATION_TIMED_OUT;
			wait = &rel;
		}
		syscall(SYS_futex, (int32_t *)v, FUTEX_WAIT_PRIVATE, cur, wait, NULL, 0);
	}
}
