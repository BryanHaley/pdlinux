// hello_timer.c - libdispatch timers: dispatch_after_f and a repeating timer source, both on the global queue
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

// declared by hand: the test builds without an SDK
typedef void *dispatch_queue_t, *dispatch_semaphore_t, *dispatch_source_t, *dispatch_object_t;
typedef unsigned long long dispatch_time_t;
typedef void (*dispatch_function_t)(void *);
extern const struct dispatch_source_type_s _dispatch_source_type_timer;
dispatch_queue_t dispatch_get_global_queue(long, unsigned long);
dispatch_semaphore_t dispatch_semaphore_create(long);
long dispatch_semaphore_signal(dispatch_semaphore_t);
long dispatch_semaphore_wait(dispatch_semaphore_t, dispatch_time_t);
dispatch_time_t dispatch_time(dispatch_time_t, long long);
void dispatch_after_f(dispatch_time_t, dispatch_queue_t, void *, dispatch_function_t);
dispatch_source_t dispatch_source_create(const void *, unsigned long, unsigned long, dispatch_queue_t);
void dispatch_source_set_timer(dispatch_source_t, dispatch_time_t, unsigned long long, unsigned long long);
void dispatch_set_context(dispatch_object_t, void *);
void dispatch_source_set_event_handler_f(dispatch_source_t, dispatch_function_t);
void dispatch_source_cancel(dispatch_source_t);
void dispatch_resume(dispatch_object_t);
int printf(const char *, ...);

static dispatch_semaphore_t sem;
static int ticks;

static void after(void *ctx) { (void)ctx; dispatch_semaphore_signal(sem); }
static void tick(void *ctx)
{
	(void)ctx;
	if (++ticks == 5)
		dispatch_semaphore_signal(sem);
}

int main(void)
{
	dispatch_queue_t q = dispatch_get_global_queue(0, 0);

	sem = dispatch_semaphore_create(0);
	dispatch_after_f(dispatch_time(0, 100000000), q, 0, after);
	long a = dispatch_semaphore_wait(sem, dispatch_time(0, 3000000000ll));
	dispatch_source_t t = dispatch_source_create(&_dispatch_source_type_timer, 0, 0, q);
	dispatch_source_set_event_handler_f(t, tick);
	dispatch_source_set_timer(t, dispatch_time(0, 0), 20000000, 0);
	dispatch_resume(t);
	long b = dispatch_semaphore_wait(sem, dispatch_time(0, 3000000000ll));
	dispatch_source_cancel(t);
	printf("dispatch_after %s, timer source %s with %d ticks\n", a == 0 ? "fired" : "timed out", b == 0 ? "fired" : "timed out", ticks);
	return a == 0 && b == 0 ? 0 : 2;
}
