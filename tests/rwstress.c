// rwstress.c - readers and writers on one rwlock, contended so libpthread takes the psynch_rw calls, with a check that
// no reader sees a writer's half-done update and no two writers overlap
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause

#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#define READERS 6
#define WRITERS 3
#define ROUNDS 20000
static pthread_rwlock_t rw = PTHREAD_RWLOCK_INITIALIZER;
static long a, b;
static atomic_int writers_in, bad;

static void *reader(void *p)
{
	for (int i = 0; i < ROUNDS; i++) {
		pthread_rwlock_rdlock(&rw);
		if (a != b || atomic_load(&writers_in))
			atomic_fetch_add(&bad, 1);
		pthread_rwlock_unlock(&rw);
	}
	return p;
}

static void *writer(void *p)
{
	for (int i = 0; i < ROUNDS / 4; i++) {
		pthread_rwlock_wrlock(&rw);
		if (atomic_fetch_add(&writers_in, 1) != 0)
			atomic_fetch_add(&bad, 1);
		a++;
		if (i % 64 == 0)
			usleep(1);
		b++;
		atomic_fetch_sub(&writers_in, 1);
		pthread_rwlock_unlock(&rw);
	}
	return p;
}

int main(void)
{
	pthread_t t[READERS + WRITERS];

	alarm(60);
	for (int i = 0; i < READERS + WRITERS; i++)
		pthread_create(&t[i], NULL, i < READERS ? reader : writer, NULL);
	for (int i = 0; i < READERS + WRITERS; i++)
		pthread_join(t[i], NULL);
	if (bad || a != (long)WRITERS * (ROUNDS / 4) || a != b) {
		printf("rwstress: FAIL bad %d a %ld b %ld\n", atomic_load(&bad), a, b);
		return 1;
	}
	printf("rwstress: ok, %ld writes\n", a);
	return 0;
}
