// hello_dispatch.c - libdispatch on the global queues: async blocks of work in a group, a semaphore and dispatch_apply
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

// declared by hand: the test builds without an SDK
typedef void *dispatch_queue_t, *dispatch_group_t, *dispatch_semaphore_t;
typedef void (*dispatch_function_t)(void *);
dispatch_queue_t dispatch_get_global_queue(long, unsigned long);
dispatch_group_t dispatch_group_create(void);
void dispatch_group_async_f(dispatch_group_t, dispatch_queue_t, void *, dispatch_function_t);
long dispatch_group_wait(dispatch_group_t, unsigned long long);
dispatch_semaphore_t dispatch_semaphore_create(long);
long dispatch_semaphore_signal(dispatch_semaphore_t);
long dispatch_semaphore_wait(dispatch_semaphore_t, unsigned long long);
void dispatch_async_f(dispatch_queue_t, void *, dispatch_function_t);
void dispatch_apply_f(unsigned long, dispatch_queue_t, void *, void (*)(void *, unsigned long));
int printf(const char *, ...);

static long hits, applied;
static dispatch_semaphore_t sem;

static void add(void *ctx) { __atomic_fetch_add(&hits, (long)ctx, __ATOMIC_SEQ_CST); }
static void ping(void *ctx) { (void)ctx; dispatch_semaphore_signal(sem); }
static void each(void *ctx, unsigned long i) { (void)ctx; __atomic_fetch_add(&applied, (long)i, __ATOMIC_SEQ_CST); }

int main(void)
{
	dispatch_queue_t q = dispatch_get_global_queue(0, 0);
	dispatch_group_t g = dispatch_group_create();

	for (long i = 1; i <= 100; i++)
		dispatch_group_async_f(g, q, (void *)i, add);
	dispatch_group_wait(g, ~0ull);
	sem = dispatch_semaphore_create(0);
	dispatch_async_f(q, 0, ping);
	long w = dispatch_semaphore_wait(sem, ~0ull);
	dispatch_apply_f(64, q, 0, each);
	printf("group sum %ld (want 5050), semaphore %ld (want 0), apply sum %ld (want 2016)\n", hits, w, applied);
	return hits == 5050 && w == 0 && applied == 2016 ? 0 : 2;
}
