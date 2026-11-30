// hello_threads.c - four pthreads through libSystem, a shared counter, joins and a mutex
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

// declared by hand: the test builds without an SDK
typedef struct _opaque_pthread_t *pthread_t;
typedef struct { long sig; char opaque[56]; } pthread_mutex_t;
int pthread_create(pthread_t *, const void *, void *(*)(void *), void *);
int pthread_join(pthread_t, void **);
int pthread_mutex_lock(pthread_mutex_t *);
int pthread_mutex_unlock(pthread_mutex_t *);
pthread_t pthread_self(void);
int printf(const char *, ...);

static pthread_mutex_t lock = { 0x32AAABA7, { 0 } };
static long counter;

static void *work(void *arg)
{
	long id = (long)arg;
	for (int i = 0; i < 100000; i++) {
		pthread_mutex_lock(&lock);
		counter++;
		pthread_mutex_unlock(&lock);
	}
	printf("thread %ld done, self %p\n", id, (void *)pthread_self());
	return (void *)(id * 10);
}

int main(void)
{
	pthread_t t[4];
	long sum = 0;

	for (long i = 0; i < 4; i++)
		if (pthread_create(&t[i], 0, work, (void *)i) != 0)
			return 1;
	for (int i = 0; i < 4; i++) {
		void *r;
		pthread_join(t[i], &r);
		sum += (long)r;
	}
	printf("counter %ld (want 400000), joined sum %ld (want 60)\n", counter, sum);
	return counter == 400000 && sum == 60 ? 0 : 2;
}
