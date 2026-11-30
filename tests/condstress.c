// condstress2.c - threads passing a token round with the condition signalled after the mutex is dropped, for default
// and recursive mutexes (the second kind makes libpthread use psynch condition variables), no timeouts anywhere
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

#define N 4
static pthread_mutex_t mu;
static pthread_cond_t cv[N], bcast;
static int turn;
static long rounds, limit;
static atomic_long progress;
static int done, kind;

static void *worker(void *p)
{
	int me = (int)(long)p;

	for (;;) {
		pthread_mutex_lock(&mu);
		while (turn != me && !done)
			pthread_cond_wait(&cv[me], &mu);
		if (done) {
			pthread_mutex_unlock(&mu);
			break;
		}
		rounds++;
		atomic_fetch_add(&progress, 1);
		int next = (me + 1) % N;
		turn = next;
		if (rounds >= limit)
			done = 1;
		pthread_mutex_unlock(&mu);
		// signalled after the unlock: the next thread may be between its unlock in the wait and the sleep
		pthread_cond_signal(&cv[next]);
		if (rounds % 5 == 0)
			pthread_cond_broadcast(&bcast);
		if (done)
			for (int i = 0; i < N; i++)
				pthread_cond_broadcast(&cv[i]);
	}
	return NULL;
}

int main(int argc, char **argv)
{
	pthread_t t[N];
	pthread_mutexattr_t a;
	struct timespec t0, t1;

	kind = argc > 1 ? atoi(argv[1]) : 0;
	limit = argc > 2 ? atol(argv[2]) : 100000;
	pthread_mutexattr_init(&a);
	if (kind == 1)
		pthread_mutexattr_settype(&a, PTHREAD_MUTEX_RECURSIVE);
	pthread_mutex_init(&mu, &a);
	for (int i = 0; i < N; i++)
		pthread_cond_init(&cv[i], NULL);
	pthread_cond_init(&bcast, NULL);
	clock_gettime(CLOCK_MONOTONIC, &t0);
	for (int i = 0; i < N; i++)
		pthread_create(&t[i], NULL, worker, (void *)(long)i);
	long last = -1;
	int stalled = 0;
	for (;;) {
		usleep(200000);
		long p = atomic_load(&progress);
		pthread_mutex_lock(&mu);
		int d = done;
		pthread_mutex_unlock(&mu);
		if (d)
			break;
		if (p == last) {
			if (++stalled >= 25) {
				printf("condstress2 kind %d: HUNG after %ld rounds\n", kind, p);
				return 1;
			}
		} else
			stalled = 0;
		last = p;
	}
	for (int i = 0; i < N; i++)
		pthread_join(t[i], NULL);
	clock_gettime(CLOCK_MONOTONIC, &t1);
	printf("condstress2 kind %d: ok, %ld rounds in %.2f s\n", kind, rounds, (t1.tv_sec - t0.tv_sec) + (t1.tv_nsec - t0.tv_nsec) * 1e-9);
	return 0;
}
