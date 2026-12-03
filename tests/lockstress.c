// lockstress.c - the locking patterns OpenSSL and libdispatch clients lean on, under contention: pthread_once,
// dispatch_once, os_unfair_lock, mutexes, and a read-mostly table of heap strings behind a rwlock whose writers free
// and replace entries while readers copy them
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause

#include <dispatch/dispatch.h>
#include <os/lock.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define THREADS 12
#define ONCES 256
#define SLOTS 64
#define ROUNDS 20000

static pthread_once_t once[ONCES];
static dispatch_once_t donce[ONCES];
static atomic_int once_runs[ONCES], donce_runs[ONCES], bad;
static __thread int once_index;
static os_unfair_lock ul = OS_UNFAIR_LOCK_INIT;
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static long ul_count, mu_count;
static pthread_rwlock_t rw = PTHREAD_RWLOCK_INITIALIZER;
static char *table[SLOTS];
static atomic_int arrived;

// everyone starts together, Darwin has no pthread barriers
static void start_together(void)
{
	atomic_fetch_add(&arrived, 1);
	while (atomic_load(&arrived) < THREADS)
		;
}

static void once_init(void)
{
	atomic_fetch_add(&once_runs[once_index], 1);
}

static void donce_init(void *p)
{
	atomic_fetch_add(&donce_runs[(long)p], 1);
}

// an entry is "slot:generation:" repeated, so a reader can tell a torn or freed one
static char *entry(int slot, long gen)
{
	char *s = malloc(64);
	snprintf(s, 64, "%d:%ld:%d:%ld:", slot, gen, slot, gen);
	return s;
}

static int intact(const char *s)
{
	int a, c;
	long b, d;
	return sscanf(s, "%d:%ld:%d:%ld:", &a, &b, &c, &d) == 4 && a == c && b == d;
}

static void *worker(void *p)
{
	long me = (long)p;
	unsigned seed = (unsigned)me * 7919u + 1;

	start_together();
	for (int i = 0; i < ONCES; i++) {
		pthread_mutex_lock(&mu);
		pthread_mutex_unlock(&mu);
		dispatch_once_f(&donce[i], (void *)(long)i, donce_init);
	}
	for (int i = 0; i < ROUNDS; i++) {
		os_unfair_lock_lock(&ul);
		ul_count++;
		os_unfair_lock_unlock(&ul);
		pthread_mutex_lock(&mu);
		mu_count++;
		pthread_mutex_unlock(&mu);

		int slot = (int)(rand_r(&seed) % SLOTS);
		pthread_rwlock_rdlock(&rw);
		char *s = table[slot];
		char *copy = s ? strdup(s) : NULL;
		pthread_rwlock_unlock(&rw);
		if (copy) {
			if (!intact(copy))
				atomic_fetch_add(&bad, 1);
			free(copy);
		} else {
			// missing: take the write lock and fill it if still empty, as OpenSSL's caches do
			pthread_rwlock_wrlock(&rw);
			if (table[slot] == NULL)
				table[slot] = entry(slot, i);
			pthread_rwlock_unlock(&rw);
		}
		if (rand_r(&seed) % 16 == 0) {
			pthread_rwlock_wrlock(&rw);
			char *old = table[slot];
			table[slot] = entry(slot, i);
			pthread_rwlock_unlock(&rw);
			free(old);
		}
	}
	return NULL;
}

static void *once_worker(void *p)
{
	start_together();
	for (int i = 0; i < ONCES; i++) {
		once_index = i;
		pthread_once(&once[i], once_init);
	}
	return p;
}

int main(void)
{
	pthread_t t[THREADS];

	alarm(100);
	for (int i = 0; i < ONCES; i++)
		once[i] = (pthread_once_t)PTHREAD_ONCE_INIT;
	for (long i = 0; i < THREADS; i++)
		pthread_create(&t[i], NULL, i % 3 == 0 ? once_worker : worker, (void *)i);
	for (int i = 0; i < THREADS; i++)
		pthread_join(t[i], NULL);
	long want = (long)(THREADS - (THREADS + 2) / 3) * ROUNDS;
	for (int i = 0; i < ONCES; i++)
		if (atomic_load(&once_runs[i]) != 1 || donce_runs[i] != 1)
			atomic_fetch_add(&bad, 1);
	if (bad || ul_count != want || mu_count != want) {
		printf("lockstress: FAIL bad %d unfair %ld mutex %ld want %ld\n", atomic_load(&bad), ul_count, mu_count, want);
		return 1;
	}
	printf("lockstress: ok\n");
	return 0;
}
