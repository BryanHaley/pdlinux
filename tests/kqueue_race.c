// kqueue_race.c - threads making and closing kqueues side by side: a new kqueue must answer kevent whatever the others close
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#include <pthread.h>
#include <stdio.h>
#include <sys/event.h>
#include <sys/time.h>
#include <unistd.h>

static int failures;

static void *worker(void *arg)
{
	(void)arg;
	for (int i = 0; i < 20000; i++) {
		int kq = kqueue();
		struct timespec zero = { 0, 0 };
		struct kevent ev;

		if (kq < 0)
			continue;
		if (kevent(kq, NULL, 0, &ev, 1, &zero) < 0) {
			__sync_fetch_and_add(&failures, 1);
			close(kq);
			return NULL;
		}
		close(kq);
	}
	return NULL;
}

int main(void)
{
	pthread_t t[4];

	for (int i = 0; i < 4; i++)
		pthread_create(&t[i], NULL, worker, NULL);
	for (int i = 0; i < 4; i++)
		pthread_join(t[i], NULL);
	printf("kqueue_race: %d failures\n", failures);
	return failures != 0;
}
