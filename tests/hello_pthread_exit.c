// hello_pthread_exit.c - threads that end with pthread_exit, which calls __disable_threadsignal on the way out
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

// declared by hand: the test builds without an SDK
typedef struct _opaque_pthread_t *pthread_t;
int pthread_create(pthread_t *, const void *, void *(*)(void *), void *);
int pthread_join(pthread_t, void **);
void pthread_exit(void *);
int printf(const char *, ...);

static void *work(void *arg)
{
	pthread_exit(arg);
	return 0;
}

int main(void)
{
	pthread_t t[4];
	long sum = 0;

	for (long i = 0; i < 4; i++)
		pthread_create(&t[i], 0, work, (void *)(i + 1));
	for (int i = 0; i < 4; i++) {
		void *r = 0;

		pthread_join(t[i], &r);
		sum += (long)r;
	}
	printf("pthread_exit joined, sum %ld\n", sum);
	return sum == 10 ? 0 : 1;
}
