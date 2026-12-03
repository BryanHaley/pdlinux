// semaphores.c - Mach semaphores in the process: a counter per semaphore port, waits and wakes on a futex
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#define _GNU_SOURCE
#include <errno.h>
#include <linux/futex.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#include "darwin_syscalls.h"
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

// destroyed semaphores wait here for the next one made; a lock is enough, creation is not a hot path
static pthread_mutex_t free_lock = PTHREAD_MUTEX_INITIALIZER;
static uint32_t free_slots[MAX_SEMAPHORES];
static uint32_t nfree;

int semaphore_new(int32_t value, uint32_t *name)
{
	uint32_t i;

	pthread_mutex_lock(&free_lock);
	if (nfree) {
		i = free_slots[--nfree];
		pthread_mutex_unlock(&free_lock);
	} else {
		pthread_mutex_unlock(&free_lock);
		i = atomic_fetch_add(&used, 1);
		if (i >= MAX_SEMAPHORES) {
			pd_log("pdlinux: out of semaphores, %u made and none freed\n", (unsigned)MAX_SEMAPHORES);
			return KERN_RESOURCE_SHORTAGE;
		}
	}
	atomic_store(&values[i], value);
	*name = FIRST_NAME + (i << 8);
	return KERN_SUCCESS;
}

int semaphore_destroy_name(uint32_t name)
{
	_Atomic int32_t *v = slot(name);

	if (v == NULL)
		return KERN_INVALID_ARGUMENT;
	uint32_t i = (uint32_t)(v - values);
	// sleepers are let go, the slot goes back to the pool
	atomic_store(v, 0x40000000);
	syscall(SYS_futex, (int32_t *)v, FUTEX_WAKE_PRIVATE, 0x7fffffff, NULL, NULL, 0);
	pthread_mutex_lock(&free_lock);
	if (nfree < MAX_SEMAPHORES)
		free_slots[nfree++] = i;
	pthread_mutex_unlock(&free_lock);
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

// psynch mutexes in first-fit mode: a waiter only needs waking, it then retries the lock in user space.
// waits are keyed by the mutex address on a counter that each drop bumps; a short timeout covers a drop that
// lands between the failed acquire and the wait
#define PSYNCH_SLOTS 1024
static _Atomic int32_t psynch_seq[PSYNCH_SLOTS];

static _Atomic int32_t *psynch_slot(uint64_t addr)
{
	return &psynch_seq[(addr >> 3) % PSYNCH_SLOTS];
}

long psynch_mutexwait(uint64_t mutex, uint32_t mgen)
{
	_Atomic int32_t *c = psynch_slot(mutex);
	int32_t seen = atomic_load(c);
	struct timespec ts = { 0, 2000000 };

	syscall(SYS_futex, (int32_t *)c, FUTEX_WAIT_PRIVATE, seen, &ts, NULL, 0);
	return mgen;
}

long psynch_mutexdrop(uint64_t mutex)
{
	_Atomic int32_t *c = psynch_slot(mutex);

	atomic_fetch_add(c, 1);
	syscall(SYS_futex, (int32_t *)c, FUTEX_WAKE_PRIVATE, 0x7fffffff, NULL, NULL, 0);
	return 0;
}

#define PTHRW_INC 0x100
#define PTHRW_COUNT_MASK 0xffffff00u
// Darwin's LP64 pthread_rwlock_s places L, S and U at the first 16-byte boundary
// at or after rw_seq (offset 32). S counts grants and U counts releases.
#define RWLOCK_SEQ_OFFSET 32
#define RWLOCK_PROCESS_SHARED 0x10
#define RWLOCK_KERNEL 0x01
#define RWLOCK_EXCLUSIVE 0x02
#define RWLOCK_HANDOFF 0x02

static uintptr_t rwlock_seq_word(uint64_t rwlock)
{
	return ((rwlock + RWLOCK_SEQ_OFFSET + 15) & ~(uintptr_t)15) + sizeof(uint32_t);
}

long psynch_rwwait(uint64_t rwlock, uint32_t lgen, int flags, int exclusive)
{
	uint32_t ticket = lgen & PTHRW_COUNT_MASK;
	uintptr_t seq = rwlock_seq_word(rwlock);
	int wait = flags & RWLOCK_PROCESS_SHARED ? FUTEX_WAIT : FUTEX_WAIT_PRIVATE;

	if (rwlock == 0 || seq < rwlock)
		return -EFAULT;

	for (;;) {
		uint32_t words[2];
		struct iovec local = { words, sizeof(words) };
		struct iovec remote = { (void *)seq, sizeof(words) };
		ssize_t n = syscall(SYS_process_vm_readv, getpid(), &local, 1, &remote, 1, 0);

		if (n != sizeof(words))
			return n < 0 ? -errno : -EFAULT;

		// Grant one queued ticket per handoff. Even for a reader keep K set so
		// new readers cannot skip the queue in libpthread's fast path.
		if ((words[0] & RWLOCK_HANDOFF) && (words[0] & PTHRW_COUNT_MASK) == words[1] &&
		    words[1] + PTHRW_INC == ticket)
			return PTHRW_INC | RWLOCK_KERNEL | (exclusive ? RWLOCK_EXCLUSIVE : 0);

		if (syscall(SYS_futex, (void *)seq, wait, words[0], NULL, NULL, 0) < 0 && errno != EAGAIN)
			return -errno;
	}
}

long psynch_rwunlock(uint64_t rwlock, int flags)
{
	uintptr_t seq = rwlock_seq_word(rwlock);
	int wake = flags & RWLOCK_PROCESS_SHARED ? FUTEX_WAKE : FUTEX_WAKE_PRIVATE;

	if (rwlock == 0 || seq < rwlock)
		return -EFAULT;
	return syscall(SYS_futex, (void *)seq, wake, 0x7fffffff, NULL, NULL, 0) < 0 ? -errno : 0;
}

// psynch condition variables, as libpthread uses them: each waiter registers in user space with a ticket, the cv's L
// count after its own increment, and then makes the system call; a signal passes the L count as the signaller sees it,
// which includes waiters that have not reached the system call yet. The kernel side keeps S, how far the signals have
// come: a waiter is satisfied once S has reached its ticket, so a signal that lands before the wait is not lost, and a
// broadcast takes S to L. The tickets and S count in PTHRW_INC steps and wrap
#define CV_SLOTS 4096

static struct cv_state {
	_Atomic uint64_t addr;
	_Atomic int32_t s;
} cv_table[CV_SLOTS];

static struct cv_state *cv_state(uint64_t cv)
{
	for (unsigned probe = 0; probe < CV_SLOTS; probe++) {
		struct cv_state *e = &cv_table[((cv >> 3) + probe) % CV_SLOTS];
		uint64_t a = atomic_load(&e->addr);

		if (a == cv)
			return e;
		if (a == 0 && atomic_compare_exchange_strong(&e->addr, &a, cv))
			return e;
		if (atomic_load(&e->addr) == cv)
			return e;
	}
	return &cv_table[(cv >> 3) % CV_SLOTS];
}

static int cv_reached(int32_t s, uint32_t ticket)
{
	return (int32_t)(((uint32_t)s & PTHRW_COUNT_MASK) - ticket) >= 0;
}

long psynch_cvwait(uint64_t cv, uint64_t lsgen, uint64_t mutex, uint64_t mugen, int64_t sec, int32_t nsec)
{
	struct cv_state *c = cv_state(cv);
	uint32_t ticket = (uint32_t)lsgen & PTHRW_COUNT_MASK;
	struct timespec now, end;
	int timed = sec > 0 || nsec > 0;

	// the mutex was given up in user space, its waiters are told here
	if (mutex && mugen)
		psynch_mutexdrop(mutex);
	if (timed) {
		clock_gettime(CLOCK_MONOTONIC, &end);
		end.tv_sec += sec, end.tv_nsec += nsec;
		if (end.tv_nsec >= 1000000000)
			end.tv_sec++, end.tv_nsec -= 1000000000;
	}
	for (;;) {
		int32_t s = atomic_load(&c->s);
		struct timespec rel, *wait = NULL;

		// S far ahead of the ticket is what a condition variable reused at this address leaves behind: start over
		if (cv_reached(s, ticket) && (int32_t)(((uint32_t)s & PTHRW_COUNT_MASK) - ticket) > 0x100000) {
			atomic_compare_exchange_strong(&c->s, &s, (int32_t)(ticket - PTHRW_INC));
			continue;
		}
		if (cv_reached(s, ticket))
			return PTHRW_INC;
		if (timed) {
			clock_gettime(CLOCK_MONOTONIC, &now);
			rel.tv_sec = end.tv_sec - now.tv_sec, rel.tv_nsec = end.tv_nsec - now.tv_nsec;
			if (rel.tv_nsec < 0)
				rel.tv_sec--, rel.tv_nsec += 1000000000;
			if (rel.tv_sec < 0)
				return -ETIMEDOUT;
			wait = &rel;
		}
		syscall(SYS_futex, (int32_t *)&c->s, FUTEX_WAIT_PRIVATE, s, wait, NULL, 0);
	}
}

// lsgen is the signaller's S and L, L in the low half
long psynch_cvsignal(uint64_t cv, uint64_t lsgen, int all)
{
	struct cv_state *c = cv_state(cv);
	uint32_t l = (uint32_t)lsgen & PTHRW_COUNT_MASK;
	int32_t s = atomic_load(&c->s), n;

	do {
		// no waiter the signaller knows of is left to signal
		if ((int32_t)(l - ((uint32_t)s & PTHRW_COUNT_MASK)) <= 0)
			return 0;
		n = all ? (int32_t)l : (int32_t)(((uint32_t)s & PTHRW_COUNT_MASK) + PTHRW_INC);
	} while (!atomic_compare_exchange_weak(&c->s, &s, n));
	syscall(SYS_futex, (int32_t *)&c->s, FUTEX_WAKE_PRIVATE, 0x7fffffff, NULL, NULL, 0);
	return 0;
}
