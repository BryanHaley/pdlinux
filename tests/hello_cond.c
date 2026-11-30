// hello_cond.c - a producer and two consumers on a condition variable, plus a timed wait that expires
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

// declared by hand: the test builds without an SDK
typedef struct _opaque_pthread_t *pthread_t;
typedef struct { long sig; char opaque[56]; } pthread_mutex_t;
typedef struct { long sig; char opaque[40]; } pthread_cond_t;
struct timespec { long tv_sec, tv_nsec; };
int pthread_create(pthread_t *, const void *, void *(*)(void *), void *);
int pthread_join(pthread_t, void **);
int pthread_mutex_lock(pthread_mutex_t *);
int pthread_mutex_unlock(pthread_mutex_t *);
int pthread_cond_wait(pthread_cond_t *, pthread_mutex_t *);
int pthread_cond_signal(pthread_cond_t *);
int pthread_cond_broadcast(pthread_cond_t *);
int pthread_cond_timedwait_relative_np(pthread_cond_t *, pthread_mutex_t *, const struct timespec *);
int printf(const char *, ...);

static pthread_mutex_t lock = { 0x32AAABA7, { 0 } };
static pthread_cond_t ready = { 0x3CB0B1BB, { 0 } };
static int queue, done, taken[2];

static void *consumer(void *arg)
{
	long id = (long)arg;
	pthread_mutex_lock(&lock);
	for (;;) {
		while (queue == 0 && !done)
			pthread_cond_wait(&ready, &lock);
		if (queue == 0 && done)
			break;
		queue--;
		taken[id]++;
	}
	pthread_mutex_unlock(&lock);
	return 0;
}

int main(void)
{
	pthread_t c[2];
	struct timespec ts = { 0, 50000000 };

	for (long i = 0; i < 2; i++)
		pthread_create(&c[i], 0, consumer, (void *)i);
	for (int i = 0; i < 1000; i++) {
		pthread_mutex_lock(&lock);
		queue++;
		pthread_cond_signal(&ready);
		pthread_mutex_unlock(&lock);
	}
	pthread_mutex_lock(&lock);
	done = 1;
	pthread_cond_broadcast(&ready);
	pthread_mutex_unlock(&lock);
	for (int i = 0; i < 2; i++)
		pthread_join(c[i], 0);
	pthread_mutex_lock(&lock);
	int r = pthread_cond_timedwait_relative_np(&ready, &lock, &ts);
	pthread_mutex_unlock(&lock);
	printf("consumed %d + %d = %d (want 1000), timed wait returned %d (want 60, ETIMEDOUT)\n", taken[0], taken[1],
	       taken[0] + taken[1], r);
	return taken[0] + taken[1] == 1000 && r == 60 ? 0 : 2;
}
