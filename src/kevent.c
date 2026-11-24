// kevent.c - the workqueue kqueue libdispatch registers on: timers, user events and file readiness, delivered to
// kevent worker threads the way the kernel hands them over
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause

#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>

#include "kevent.h"
#include "machc.h"
#include "threads.h"

#define EVFILT_READ (-1)
#define EVFILT_WRITE (-2)
#define EVFILT_TIMER (-7)
#define EVFILT_USER (-10)
#define EVFILT_MACHPORT (-8)

#define EV_ADD 0x0001
#define EV_DELETE 0x0002
#define EV_ENABLE 0x0004
#define EV_DISABLE 0x0008
#define EV_ONESHOT 0x0010
#define EV_CLEAR 0x0020
#define EV_RECEIPT 0x0040
#define EV_DISPATCH 0x0080
#define EV_UDATA_SPECIFIC 0x0100
#define EV_ERROR 0x4000

#define NOTE_SECONDS 0x01
#define NOTE_USECONDS 0x02
#define NOTE_NSECONDS 0x04
#define NOTE_ABSOLUTE 0x08
#define NOTE_MACHTIME 0x100
#define NOTE_TRIGGER 0x01000000
#define NOTE_FFCTRLMASK 0xc0000000u
#define NOTE_FFLAGSMASK 0x00ffffffu
#define NOTE_FFAND 0x40000000u
#define NOTE_FFOR 0x80000000u
#define NOTE_FFCOPY 0xc0000000u

#define KEVENT_FLAG_ERROR_EVENTS 0x02

#define MAX_KNOTES 1024

struct knote {
	int used, enabled, fired;
	int kq; // 0 is the workqueue kqueue, the rest come from kqueue()
	struct kevent_qos_s ev;
	uint64_t deadline, interval; // timers, in nanoseconds on the mach_absolute_time clock
	uint64_t fires;
};

static struct knote knotes[MAX_KNOTES];
static pthread_mutex_t kq_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t kq_cond = PTHREAD_COND_INITIALIZER;
static int engine_started;

// mach_absolute_time here is CLOCK_MONOTONIC_RAW nanoseconds, as the commpage clock is calibrated against it
static uint64_t now_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static uint64_t wall_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_REALTIME, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static uint64_t to_ns(int64_t v, uint32_t fflags)
{
	if (fflags & NOTE_SECONDS)
		return (uint64_t)v * 1000000000ull;
	if (fflags & NOTE_USECONDS)
		return (uint64_t)v * 1000ull;
	if (fflags & (NOTE_NSECONDS | NOTE_MACHTIME))
		return (uint64_t)v;
	return (uint64_t)v * 1000000ull; // milliseconds by default
}

static void arm_timer(struct knote *k)
{
	uint64_t v = to_ns(k->ev.data, k->ev.fflags);

	if (k->ev.fflags & NOTE_ABSOLUTE) {
		// an absolute mach time is on our clock already, an absolute wall time is moved onto it
		if (k->ev.fflags & NOTE_MACHTIME)
			k->deadline = v;
		else {
			uint64_t w = wall_ns(), n = now_ns();
			k->deadline = v > w ? n + (v - w) : n;
		}
		k->interval = 0;
	} else {
		k->deadline = now_ns() + v;
		k->interval = (k->ev.flags & EV_ONESHOT) ? 0 : (v ? v : 1);
	}
	k->fires = 0;
}

static struct knote *find(int kq, const struct kevent_qos_s *e)
{
	for (int i = 0; i < MAX_KNOTES; i++) {
		struct knote *k = &knotes[i];
		if (k->used && k->kq == kq && k->ev.ident == e->ident && k->ev.filter == e->filter &&
		    (!(e->flags & EV_UDATA_SPECIFIC) || k->ev.udata == e->udata))
			return k;
	}
	return NULL;
}

static void user_fflags(struct knote *k, uint32_t f)
{
	uint32_t v = f & NOTE_FFLAGSMASK;

	switch (f & NOTE_FFCTRLMASK) {
	case NOTE_FFAND: k->ev.fflags &= v; break;
	case NOTE_FFOR: k->ev.fflags |= v; break;
	case NOTE_FFCOPY: k->ev.fflags = v; break;
	default: break;
	}
	if (f & NOTE_TRIGGER)
		k->fired = 1;
}

// one change: 0 or a positive errno for an EV_ERROR event
static int apply(int kq, const struct kevent_qos_s *e)
{
	struct knote *k = find(kq, e);
	int known = e->filter == EVFILT_TIMER || e->filter == EVFILT_USER || e->filter == EVFILT_READ || e->filter == EVFILT_WRITE ||
	            e->filter == EVFILT_MACHPORT;

	// the workqueue kqueue refuses what it cannot deliver, as libdispatch expects; a kqueue() kqueue keeps the
	// registration (signals, processes, files, Mach ports) and it simply never fires yet
	if (!known && kq == 0)
		return ENOTSUP;
	if (e->flags & EV_DELETE) {
		if (!k)
			return ENOENT;
		k->used = 0;
		return 0;
	}
	if (!k && !(e->flags & EV_ADD))
		return ENOENT;
	if (!k) {
		for (int i = 0; i < MAX_KNOTES && !k; i++)
			if (!knotes[i].used)
				k = &knotes[i];
		if (!k)
			return ENOMEM;
		memset(k, 0, sizeof(*k));
		k->used = 1;
		k->kq = kq;
		k->ev = *e;
		k->ev.fflags = 0;
		k->enabled = 1;
	}
	if (e->flags & EV_ADD) {
		k->ev.flags = e->flags & ~(EV_ADD | EV_RECEIPT);
		k->ev.udata = e->udata;
		k->ev.qos = e->qos;
		if (e->filter == EVFILT_TIMER) {
			k->ev.fflags = e->fflags;
			k->ev.data = e->data;
			memcpy(k->ev.ext, e->ext, sizeof(k->ev.ext));
			arm_timer(k);
			k->fired = 0;
		}
		k->enabled = 1;
	}
	if (e->filter == EVFILT_USER)
		user_fflags(k, e->fflags);
	if (e->flags & EV_ENABLE)
		k->enabled = 1;
	if (e->flags & EV_DISABLE)
		k->enabled = 0;
	return 0;
}

// what is ready now; fills out, returns the count, the earliest pending timer in *next
static int collect(int kq, struct kevent_qos_s *out, int max, uint64_t *next)
{
	uint64_t now = now_ns();
	int n = 0;

	*next = UINT64_MAX;
	for (int i = 0; i < MAX_KNOTES && n < max; i++) {
		struct knote *k = &knotes[i];
		if (!k->used || !k->enabled || k->kq != kq)
			continue;
		int ready = 0;
		int64_t data = 0;
		if (k->ev.filter == EVFILT_TIMER) {
			if (now >= k->deadline) {
				uint64_t count = 1;
				if (k->interval) {
					count += (now - k->deadline) / k->interval;
					k->deadline += count * k->interval;
				}
				data = (int64_t)count;
				ready = 1;
			} else if (k->deadline < *next)
				*next = k->deadline;
		} else if (k->ev.filter == EVFILT_USER) {
			ready = k->fired;
			data = 0;
		} else if (k->ev.filter == EVFILT_MACHPORT) {
			// the broker says whether the port or set has a message; the waits poll it like a descriptor
			int n = machc_peek((uint32_t)k->ev.ident);
			if (n > 0) {
				ready = 1;
				data = 0;
			} else {
				uint64_t soon = now + 10000000ull;
				if (soon < *next)
					*next = soon;
			}
		} else if (k->ev.filter == EVFILT_READ || k->ev.filter == EVFILT_WRITE) {
			struct pollfd p = { (int)k->ev.ident, k->ev.filter == EVFILT_READ ? POLLIN : POLLOUT, 0 };
			if (poll(&p, 1, 0) == 1 && p.revents) {
				int avail = 0;
				if (k->ev.filter == EVFILT_READ)
					ioctl((int)k->ev.ident, FIONREAD, &avail);
				data = avail;
				ready = 1;
			} else {
				uint64_t soon = now + 20000000ull;
				if (soon < *next)
					*next = soon;
			}
		}
		if (!ready)
			continue;
		out[n] = k->ev;
		out[n].data = data;
		n++;
		if (k->ev.filter == EVFILT_USER && (k->ev.flags & EV_CLEAR))
			k->fired = 0;
		if (k->ev.flags & EV_ONESHOT)
			k->used = 0;
		else if (k->ev.flags & EV_DISPATCH)
			k->enabled = 0;
		else if (k->ev.filter == EVFILT_TIMER && !k->interval)
			k->enabled = 0;
	}
	return n;
}

// the engine: waits for the next deadline or a change, hands ready events to kevent workers in batches
static void *engine(void *unused)
{
	struct kevent_qos_s batch[16];

	(void)unused;
	pthread_mutex_lock(&kq_lock);
	for (;;) {
		uint64_t next;
		int n = collect(0, batch, 16, &next);
		if (n > 0) {
			pthread_mutex_unlock(&kq_lock);
			darwin_workq_kevent(batch, n);
			pthread_mutex_lock(&kq_lock);
			continue;
		}
		struct timespec ts;
		if (next == UINT64_MAX)
			next = now_ns() + 1000000000ull;
		uint64_t wait = next - now_ns();
		if ((int64_t)wait < 0)
			wait = 0;
		clock_gettime(CLOCK_REALTIME, &ts);
		uint64_t abs = (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec + wait;
		ts.tv_sec = (time_t)(abs / 1000000000ull);
		ts.tv_nsec = (long)(abs % 1000000000ull);
		pthread_cond_timedwait(&kq_cond, &kq_lock, &ts);
	}
	return NULL;
}

static void start_engine(void)
{
	pthread_attr_t attr;
	pthread_t t;
	sigset_t all, old;

	if (engine_started)
		return;
	engine_started = 1;
	pthread_attr_init(&attr);
	pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
	sigfillset(&all);
	pthread_sigmask(SIG_SETMASK, &all, &old);
	pthread_create(&t, &attr, engine, NULL);
	pthread_sigmask(SIG_SETMASK, &old, NULL);
	pthread_attr_destroy(&attr);
}

// changes in, errors out as EV_ERROR events when the caller has room for them
long darwin_kevent_changes(const struct kevent_qos_s *changes, int nchanges, struct kevent_qos_s *out, int nout,
                           unsigned flags)
{
	int nerr = 0;

	pthread_mutex_lock(&kq_lock);
	start_engine();
	for (int i = 0; i < nchanges; i++) {
		int err = apply(0, &changes[i]);
		if (getenv("PDLINUX_TRACE"))
			fprintf(stderr, "pdlinux:   kevent ident %llx filter %d flags %x fflags %x data %lld qos %x -> %d\n",
			        (unsigned long long)changes[i].ident, changes[i].filter, changes[i].flags, changes[i].fflags,
			        (long long)changes[i].data, changes[i].qos, err);
		if ((err || (changes[i].flags & EV_RECEIPT)) && out && nerr < nout) {
			out[nerr] = changes[i];
			out[nerr].flags |= EV_ERROR;
			out[nerr].data = err;
			nerr++;
		}
	}
	pthread_cond_broadcast(&kq_cond);
	pthread_mutex_unlock(&kq_lock);
	(void)flags;
	return nerr;
}

// kqueue(): an eventfd stands for it, so close, dup and inheritance behave; the engine keys its knotes by it
#define MAX_KQ_FD 4096
static int kq_of_fd[MAX_KQ_FD];
static int next_kq = 1;

long darwin_kqueue(void)
{
	int fd = eventfd(0, EFD_CLOEXEC);

	if (fd < 0)
		return -errno;
	if (fd >= MAX_KQ_FD) {
		close(fd);
		return -EMFILE;
	}
	pthread_mutex_lock(&kq_lock);
	// a reused descriptor number starts a fresh kqueue: the old knotes go
	for (int i = 0; i < MAX_KNOTES; i++)
		if (knotes[i].used && knotes[i].kq && knotes[i].kq == kq_of_fd[fd])
			knotes[i].used = 0;
	kq_of_fd[fd] = next_kq++;
	pthread_mutex_unlock(&kq_lock);
	return fd;
}

// kevent on a kqueue() descriptor: changes, then up to nout events, waiting at most timeout_ns (-1 forever)
long darwin_kevent_fd(int fd, const struct kevent_qos_s *changes, int nchanges, struct kevent_qos_s *out, int nout,
                      int64_t timeout_ns)
{
	int n = 0;

	if (fd < 0 || fd >= MAX_KQ_FD || !kq_of_fd[fd])
		return -EBADF;
	int kq = kq_of_fd[fd];
	uint64_t end = timeout_ns < 0 ? UINT64_MAX : now_ns() + (uint64_t)timeout_ns;
	pthread_mutex_lock(&kq_lock);
	for (int i = 0; i < nchanges; i++) {
		int err = apply(kq, &changes[i]);
		if ((err || (changes[i].flags & EV_RECEIPT)) && n < nout) {
			out[n] = changes[i];
			out[n].flags |= EV_ERROR;
			out[n].data = err;
			n++;
		}
	}
	pthread_cond_broadcast(&kq_cond);
	if (n || nout == 0) {
		pthread_mutex_unlock(&kq_lock);
		return n;
	}
	for (;;) {
		uint64_t next;
		n = collect(kq, out, nout, &next);
		uint64_t now = now_ns();
		if (n > 0 || now >= end)
			break;
		uint64_t until = next < end ? next : end;
		// file readiness is polled: a sleep never runs past 20 ms while a descriptor is watched
		struct timespec ts;
		clock_gettime(CLOCK_REALTIME, &ts);
		uint64_t wait = until == UINT64_MAX ? 1000000000ull : until - now;
		uint64_t abs = (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec + wait;
		ts.tv_sec = (time_t)(abs / 1000000000ull);
		ts.tv_nsec = (long)(abs % 1000000000ull);
		pthread_cond_timedwait(&kq_cond, &kq_lock, &ts);
	}
	pthread_mutex_unlock(&kq_lock);
	return n;
}

// whether a kqueue() descriptor has anything ready, without consuming it: what select and poll report for it
int darwin_kqueue_ready(int fd)
{
	int ready = 0;

	if (fd < 0 || fd >= MAX_KQ_FD || !kq_of_fd[fd])
		return -1;
	int kq = kq_of_fd[fd];
	uint64_t now = now_ns();
	pthread_mutex_lock(&kq_lock);
	for (int i = 0; i < MAX_KNOTES && !ready; i++) {
		struct knote *k = &knotes[i];
		if (!k->used || !k->enabled || k->kq != kq)
			continue;
		if (k->ev.filter == EVFILT_TIMER)
			ready = now >= k->deadline;
		else if (k->ev.filter == EVFILT_USER)
			ready = k->fired;
		else if (k->ev.filter == EVFILT_MACHPORT)
			ready = machc_peek((uint32_t)k->ev.ident) > 0;
		else if (k->ev.filter == EVFILT_READ || k->ev.filter == EVFILT_WRITE) {
			struct pollfd p = { (int)k->ev.ident, k->ev.filter == EVFILT_READ ? POLLIN : POLLOUT, 0 };
			ready = poll(&p, 1, 0) == 1 && p.revents;
		}
	}
	pthread_mutex_unlock(&kq_lock);
	return ready;
}

// a forked child: no engine thread came along and a lock may have been held by it; kqueues are not inherited
// across fork on Darwin, so the child starts without any
void darwin_kevent_after_fork(void)
{
	pthread_mutex_init(&kq_lock, NULL);
	pthread_cond_init(&kq_cond, NULL);
	engine_started = 0;
	memset(knotes, 0, sizeof(knotes));
	memset(kq_of_fd, 0, sizeof(kq_of_fd));
}
