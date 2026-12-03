// tsdstress.c - thread-specific data stays per thread: pthread keys and __thread variables, on plain threads and on
// libdispatch's worker threads, with threads coming and going, as OpenSSL keeps its error state
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause

#include <dispatch/dispatch.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#define ROUNDS 2000
static pthread_key_t key;
static __thread long tls_value;
static atomic_int bad, destroyed;

static void destroy(void *p)
{
	atomic_fetch_add(&destroyed, 1);
	free(p);
}

// each user stores a marker of its own and checks it is still there after other threads ran
static void use(long me)
{
	long *mine = pthread_getspecific(key);
	if (mine == NULL) {
		mine = malloc(sizeof *mine);
		*mine = (long)pthread_self();
		pthread_setspecific(key, mine);
	}
	tls_value = me;
	for (int i = 0; i < 50; i++)
		sched_yield();
	if (*mine != (long)pthread_self() || pthread_getspecific(key) != mine || tls_value != me)
		atomic_fetch_add(&bad, 1);
}

static void *thread_main(void *p)
{
	use((long)p);
	return NULL;
}

int main(void)
{
	alarm(100);
	pthread_key_create(&key, destroy);
	dispatch_queue_t q = dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0);
	dispatch_group_t g = dispatch_group_create();
	for (long i = 0; i < ROUNDS; i++)
		dispatch_group_async(g, q, ^{ use(i + 1000000); });
	for (int r = 0; r < 20; r++) {
		pthread_t t[16];
		for (long i = 0; i < 16; i++)
			pthread_create(&t[i], NULL, thread_main, (void *)(r * 16 + i));
		for (int i = 0; i < 16; i++)
			pthread_join(t[i], NULL);
	}
	dispatch_group_wait(g, DISPATCH_TIME_FOREVER);
	if (bad || destroyed < 320) {
		printf("tsdstress: FAIL bad %d destroyed %d\n", atomic_load(&bad), atomic_load(&destroyed));
		return 1;
	}
	printf("tsdstress: ok\n");
	return 0;
}
