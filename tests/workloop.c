// workloop.c - serial dispatch queues under load, the workloop thread request's state check, memory pressure sources
// and the delete of a process knote after its exit event
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#include <dispatch/dispatch.h>
#include <errno.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/event.h>
#include <unistd.h>

struct kevent_qos {
	uint64_t ident;
	int16_t filter;
	uint16_t flags;
	int32_t qos;
	uint64_t udata;
	uint32_t fflags;
	uint32_t xflags;
	int64_t data;
	uint64_t ext[4];
};
int kevent_id(uint64_t id, const struct kevent_qos *changes, int nchanges, struct kevent_qos *events, int nevents,
              void *data_out, size_t *data_available, unsigned int flags);
int kevent_qos(int kq, const struct kevent_qos *changes, int nchanges, struct kevent_qos *events, int nevents,
               void *data_out, size_t *data_available, unsigned int flags);

#define EVFILT_WORKLOOP (-17)
#define EVFILT_MEMORYSTATUS (-14)
#define NOTE_WL_THREAD_REQUEST 0x01
#define NOTE_WL_IGNORE_ESTALE 0x100
#define KEVENT_FLAG_IMMEDIATE 0x001
#define KEVENT_FLAG_ERROR_EVENTS 0x002
#define KEVENT_FLAG_WORKLOOP 0x400

static int failures;

static void fail(const char *what, long v)
{
	printf("workloop: FAIL %s %ld\n", what, v);
	failures++;
}

static atomic_int done;

static void bump(void *ctx)
{
	(void)ctx;
	atomic_fetch_add(&done, 1);
}

// items pushed at serial queues while their workloop threads come and go: every one must run
static void stress(void)
{
	dispatch_qos_class_t qos[] = { QOS_CLASS_UNSPECIFIED, QOS_CLASS_UTILITY, QOS_CLASS_USER_INITIATED };

	for (int round = 0; round < 60; round++) {
		dispatch_queue_attr_t attr = dispatch_queue_attr_make_with_qos_class(DISPATCH_QUEUE_SERIAL, qos[round % 3], 0);
		dispatch_queue_t q = dispatch_queue_create("workloop.serial", attr);
		dispatch_group_t g = dispatch_group_create();

		atomic_store(&done, 0);
		for (int i = 0; i < 200; i++) {
			dispatch_group_async_f(g, q, NULL, bump);
			if (i % 7 == 0)
				usleep(10);
		}
		if (dispatch_group_wait(g, dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC)) != 0) {
			fail("serial queue stalled, items done", atomic_load(&done));
			return;
		}
		dispatch_release(g);
		dispatch_release(q);
	}
}

// a thread request whose state no longer matches fails with ESTALE and reports the state it found
static void stale(void)
{
	static volatile uint64_t state = 1;
	struct kevent_qos ke, out;

	memset(&ke, 0, sizeof(ke));
	ke.ident = (uint64_t)(uintptr_t)&state;
	ke.filter = EVFILT_WORKLOOP;
	ke.flags = EV_ADD | EV_DELETE | EV_ENABLE;
	ke.fflags = NOTE_WL_THREAD_REQUEST;
	ke.ext[1] = (uint64_t)(uintptr_t)&state;
	ke.ext[2] = 1;
	ke.ext[3] = 0;
	unsigned flags = KEVENT_FLAG_WORKLOOP | KEVENT_FLAG_ERROR_EVENTS | KEVENT_FLAG_IMMEDIATE;
	int n = kevent_id(ke.ident, &ke, 1, &out, 1, NULL, NULL, flags);
	if (n != 1 || !(out.flags & EV_ERROR) || out.data != ESTALE || out.ext[3] != 1)
		fail("stale thread request not refused", n == 1 ? (long)out.data : n);
	ke.fflags |= NOTE_WL_IGNORE_ESTALE;
	n = kevent_id(ke.ident, &ke, 1, &out, 1, NULL, NULL, flags);
	if (n != 0)
		fail("ignored stale thread request reported", n);
	ke.fflags &= ~NOTE_WL_IGNORE_ESTALE;
	ke.ext[3] = 1;
	n = kevent_id(ke.ident, &ke, 1, &out, 1, NULL, NULL, flags);
	if (n != 0)
		fail("current thread request refused", (long)out.data);
}

// libdispatch's memory pressure sources register on the workqueue kqueue and must be taken
static void memorystatus(void)
{
	struct kevent_qos ke, out;

	memset(&ke, 0, sizeof(ke));
	ke.filter = EVFILT_MEMORYSTATUS;
	ke.flags = EV_ADD | EV_DISPATCH | 0x0100; // EV_UDATA_SPECIFIC
	ke.fflags = 0x7;
	ke.udata = 0x1234;
	int n = kevent_qos(-1, &ke, 1, &out, 1, NULL, NULL, KEVENT_FLAG_ERROR_EVENTS | KEVENT_FLAG_IMMEDIATE);
	if (n != 0)
		fail("memorystatus refused", n == 1 ? (long)out.data : n);
	ke.flags = EV_DELETE | 0x0100;
	n = kevent_qos(-1, &ke, 1, &out, 1, NULL, NULL, KEVENT_FLAG_ERROR_EVENTS | KEVENT_FLAG_IMMEDIATE);
	if (n != 0)
		fail("memorystatus delete", n == 1 ? (long)out.data : n);
}

// a dispatch-style process knote stays after its oneshot exit event until its owner deletes it
static void proc_exit(void)
{
	int kq = kqueue();
	pid_t pid = fork();
	struct kevent64_s ke, out;
	struct timespec ts = { 5, 0 };

	if (pid == 0)
		_exit(0);
	if (kq < 0 || pid < 0) {
		fail("kqueue or fork", errno);
		return;
	}
	EV_SET64(&ke, pid, EVFILT_PROC, EV_ADD | EV_CLEAR | EV_DISPATCH | 0x0100, NOTE_EXIT, 0, 0x55, 0, 0);
	int n = kevent64(kq, &ke, 1, &out, 1, 0, &ts);
	if (n != 1 || (out.flags & EV_ERROR) || !(out.fflags & NOTE_EXIT) || !(out.flags & EV_EOF)) {
		fail("no exit event", n);
		return;
	}
	ke.flags = EV_DELETE | 0x0100;
	n = kevent64(kq, &ke, 1, &out, 1, KEVENT_FLAG_IMMEDIATE, NULL);
	if (n != 0)
		fail("delete after exit", n == 1 ? (long)out.data : n);
	close(kq);
}

int main(void)
{
	stress();
	stale();
	memorystatus();
	proc_exit();
	if (failures)
		return 1;
	printf("workloop: ok\n");
	return 0;
}
