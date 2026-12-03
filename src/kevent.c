// kevent.c - the workqueue kqueue libdispatch registers on: timers, user events and file readiness, delivered to
// kevent worker threads the way the kernel hands them over
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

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
#include <sys/inotify.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "arch.h"
#include "darwin_syscalls.h"
#include "kevent.h"
#include "machc.h"
#include "signals.h"
#include "threads.h"

#define EVFILT_READ (-1)
#define EVFILT_WRITE (-2)
#define EVFILT_TIMER (-7)
#define EVFILT_USER (-10)
#define EVFILT_MACHPORT (-8)
#define EVFILT_WORKLOOP (-17)
#define EVFILT_VNODE (-4)
#define EVFILT_PROC (-5)
#define EVFILT_SIGNAL (-6)
#define NOTE_EXIT 0x80000000u

// EVFILT_WORKLOOP fflags: a thread request for the workloop, and a thread waiting on another's dispatch_sync
#define NOTE_WL_THREAD_REQUEST 0x01
#define NOTE_WL_SYNC_WAIT 0x04
#define NOTE_WL_SYNC_WAKE 0x08
#define NOTE_WL_IGNORE_ESTALE 0x100
#define EVFILT_MEMORYSTATUS (-14)

// errors go back in Darwin's numbering
#define DARWIN_ENOTSUP 45
#define DARWIN_ESTALE 70

#define EV_ADD 0x0001
#define EV_DELETE 0x0002
#define EV_ENABLE 0x0004
#define EV_DISABLE 0x0008
#define EV_ONESHOT 0x0010
#define EV_EOF 0x8000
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

#define KNOTE_CHUNK 1024
#define MAX_CHUNKS 256

struct knote {
	int used, enabled, fired;
	int kq; // 0 is the workqueue kqueue, the rest come from kqueue()
	uint64_t wl; // on the workqueue kqueue: the workloop whose worker gets the event, 0 for any kevent worker
	struct kevent_qos_s ev;
	uint64_t deadline, interval; // timers, in nanoseconds on the mach_absolute_time clock
	uint64_t fires;
	uint64_t sigseen; // EVFILT_SIGNAL: arrivals already reported
	long host_pid; // EVFILT_PROC: the watched process on the host, once the pid map has it
	int wd; // EVFILT_VNODE: the inotify watch, -1 when there is none
	uint32_t vnfired; // EVFILT_VNODE: NOTE_* bits seen since the last report
};

// the table grows by chunks that never move, so a pointer held across a wait stays good
static struct knote *knote_chunks[MAX_CHUNKS];
static int nchunks;
#define NKNOTES (nchunks * KNOTE_CHUNK)
#define KN(i) knote_chunks[(i) / KNOTE_CHUNK][(i) % KNOTE_CHUNK]
// the kqueue each kqueue() descriptor stands for, 0 for none
#define MAX_KQ_FD 4096
static int kq_of_fd[MAX_KQ_FD];
static int kq_ready_locked(int kq, uint64_t now, int depth);

static void vn_release(struct knote *k);

static void knote_free(struct knote *k)
{
	if (k->ev.filter == EVFILT_VNODE)
		vn_release(k);
	k->used = 0;
}

// a free knote, the table growing when it is full
static struct knote *knote_alloc(void)
{
	for (int i = 0; i < NKNOTES; i++)
		if (!KN(i).used)
			return &KN(i);
	if (nchunks == MAX_CHUNKS)
		return NULL;
	knote_chunks[nchunks] = calloc(KNOTE_CHUNK, sizeof(struct knote));
	if (!knote_chunks[nchunks])
		return NULL;
	return &knote_chunks[nchunks++][0];
}
static pthread_mutex_t kq_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t kq_cond = PTHREAD_COND_INITIALIZER;
static int engine_started;

// workloops: each has at most one worker at a time; a thread request or a ready knote starts one when none runs
#define MAX_WORKLOOPS 1024
static struct workloop {
	uint64_t id;
	int busy, requested;
	uint32_t qos;
	uint64_t hold; // no worker before this time: libdispatch is still setting the loop up
	struct kevent_qos_s req; // the thread request, delivered to the worker as its first event
} workloops[MAX_WORKLOOPS];

static struct workloop *workloop(uint64_t id, int make)
{
	struct workloop *free_slot = NULL;

	for (int i = 0; i < MAX_WORKLOOPS; i++) {
		if (workloops[i].id == id)
			return &workloops[i];
		if (!workloops[i].id && !free_slot)
			free_slot = &workloops[i];
	}
	// a queue's workloop with no worker, request or knote left is gone: its slot takes the new one
	for (int i = 0; i < MAX_WORKLOOPS && make && !free_slot; i++) {
		struct workloop *w = &workloops[i];
		if (w->busy || w->requested)
			continue;
		int knotes = 0;
		for (int j = 0; j < NKNOTES && !knotes; j++)
			knotes = KN(j).used && KN(j).wl == w->id;
		if (!knotes)
			free_slot = w;
	}
	if (!make || !free_slot)
		return NULL;
	memset(free_slot, 0, sizeof(*free_slot));
	free_slot->id = id;
	return free_slot;
}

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

static struct knote *find(int kq, uint64_t wl, const struct kevent_qos_s *e)
{
	for (int i = 0; i < NKNOTES; i++) {
		struct knote *k = &KN(i);
		if (k->used && k->kq == kq && k->wl == wl && k->ev.ident == e->ident && k->ev.filter == e->filter &&
		    (!(e->flags & EV_UDATA_SPECIFIC) || k->ev.udata == e->udata))
			return k;
	}
	return NULL;
}

// EVFILT_VNODE on inotify: one instance for the process, a watch per file or directory, the events folded into NOTE_*
#define NOTE_DELETE 0x01
#define NOTE_WRITE 0x02
#define NOTE_EXTEND 0x04
#define NOTE_ATTRIB 0x08
#define NOTE_LINK 0x10
#define NOTE_RENAME 0x20
#define NOTE_REVOKE 0x40

static int vn_ifd = -1;

static void vn_watch(struct knote *k)
{
	char link[64], path[4096];

	if (vn_ifd < 0)
		vn_ifd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
	if (vn_ifd < 0)
		return;
	snprintf(link, sizeof(link), "/proc/self/fd/%d", (int)k->ev.ident);
	ssize_t n = readlink(link, path, sizeof(path) - 1);
	if (n <= 0)
		return;
	path[n] = 0;
	k->wd = inotify_add_watch(vn_ifd, path, IN_MODIFY | IN_ATTRIB | IN_CREATE | IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO |
	                                           IN_DELETE_SELF | IN_MOVE_SELF | IN_MASK_ADD);
}

// the watch goes with its last knote
static void vn_release(struct knote *k)
{
	int wd = k->wd;

	k->wd = -1;
	if (wd < 0 || vn_ifd < 0)
		return;
	for (int i = 0; i < NKNOTES; i++)
		if (&KN(i) != k && KN(i).used && KN(i).ev.filter == EVFILT_VNODE && KN(i).wd == wd)
			return;
	inotify_rm_watch(vn_ifd, wd);
}

// what has happened to the watched files, folded into each knote's wanted bits
static void vn_drain(void)
{
	char buf[4096] __attribute__((aligned(8)));

	if (vn_ifd < 0)
		return;
	for (;;) {
		ssize_t n = read(vn_ifd, buf, sizeof(buf));
		if (n <= 0)
			return;
		for (char *p = buf; p < buf + n;) {
			struct inotify_event *ev = (struct inotify_event *)p;
			uint32_t note = 0;
			p += sizeof(*ev) + ev->len;
			if (ev->mask & IN_DELETE_SELF)
				note |= NOTE_DELETE;
			if (ev->mask & IN_MODIFY)
				note |= NOTE_WRITE | NOTE_EXTEND;
			if (ev->mask & (IN_CREATE | IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO))
				note |= NOTE_WRITE; // a directory's entries changed
			if (ev->mask & IN_ATTRIB)
				note |= NOTE_ATTRIB;
			if (ev->mask & IN_MOVE_SELF)
				note |= NOTE_RENAME;
			if (ev->mask & IN_UNMOUNT)
				note |= NOTE_REVOKE;
			for (int i = 0; i < NKNOTES; i++)
				if (KN(i).used && KN(i).ev.filter == EVFILT_VNODE && KN(i).wd == ev->wd) {
					uint32_t got = note;
					struct stat st;
					// unlinking a file open here only changes its link count, and the kernel reports a delete then
					if ((ev->mask & IN_ATTRIB) && fstat((int)KN(i).ev.ident, &st) == 0 && st.st_nlink == 0)
						got |= NOTE_DELETE;
					KN(i).vnfired |= got & KN(i).ev.fflags;
				}
		}
	}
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

// a change on a workloop itself. A thread request asks for its worker; ownership and priority updates have
// nothing to track here. A sync wait blocks the caller until a sync wake for the same ident, or its removal
static int apply_workloop(uint64_t wl, struct kevent_qos_s *e)
{
	if (e->fflags & NOTE_WL_THREAD_REQUEST) {
		// the change holds only while the queue state at ext[1] matches ext[3] under the mask in ext[2], so an
		// enqueue that raced a leaving worker keeps its request. ext[3] comes back as the state found
		uint64_t addr = e->ext[1], mask = e->ext[2], want = e->ext[3];
		if (addr && mask) {
			e->ext[3] = __atomic_load_n((uint64_t *)addr, __ATOMIC_SEQ_CST);
			if ((e->ext[3] & mask) != (want & mask))
				return (e->fflags & NOTE_WL_IGNORE_ESTALE) ? 0 : DARWIN_ESTALE;
		}
		struct workloop *w = workloop(wl, !(e->flags & EV_DELETE));
		if (!w)
			return e->flags & EV_DELETE ? 0 : ENOMEM;
		if (e->flags & EV_DELETE)
			w->requested = 0;
		else if (!(e->flags & EV_DISABLE)) {
			w->requested = 1;
			w->req = *e;
			w->req.flags &= ~(EV_ADD | EV_ENABLE | EV_RECEIPT | 0x0200);
			if (e->qos)
				w->qos = e->qos;
		}
		pthread_cond_broadcast(&kq_cond);
		return 0;
	}
	if (e->fflags & (NOTE_WL_SYNC_WAIT | NOTE_WL_SYNC_WAKE)) {
		struct kevent_qos_s key = *e;
		key.flags &= ~EV_UDATA_SPECIFIC;
		struct knote *k = find(0, wl, &key);
		if (e->fflags & NOTE_WL_SYNC_WAKE) {
			if (k)
				k->fired = 1;
			pthread_cond_broadcast(&kq_cond);
			return 0;
		}
		if (!k) {
			k = knote_alloc();
			if (!k)
				return ENOMEM;
			memset(k, 0, sizeof(*k));
			k->used = 1, k->wl = wl, k->ev = *e;
		}
		while (k->used && !k->fired)
			pthread_cond_wait(&kq_cond, &kq_lock);
		k->used = 0;
		return 0;
	}
	if (e->flags & EV_DELETE) {
		struct kevent_qos_s key = *e;
		key.flags &= ~EV_UDATA_SPECIFIC;
		struct knote *k = find(0, wl, &key);
		if (k) {
			knote_free(k);
			pthread_cond_broadcast(&kq_cond);
		}
	}
	return 0;
}

// one change: 0 or a positive errno for an EV_ERROR event
static int apply(int kq, uint64_t wl, struct kevent_qos_s *e)
{
	if (e->filter == EVFILT_WORKLOOP)
		return apply_workloop(wl, e);
	// the kernel makes a workloop when its first event source arrives, and its events start the worker. A direct
	// receive (MACH_RCV_MSG) comes from a loop libdispatch is still setting up: the worker waits a moment
	if (wl && (e->flags & EV_ADD)) {
		int made = !workloop(wl, 0);
		struct workloop *w = workloop(wl, 1);
		if (!w)
			return ENOMEM;
		if (made && e->filter == EVFILT_MACHPORT && (e->fflags & 0x2))
			w->hold = now_ns() + 100000000ull;
	}
	struct knote *k = find(kq, wl, e);
	int known = e->filter == EVFILT_TIMER || e->filter == EVFILT_USER || e->filter == EVFILT_READ || e->filter == EVFILT_WRITE ||
	            e->filter == EVFILT_MACHPORT || e->filter == EVFILT_SIGNAL || e->filter == EVFILT_VNODE ||
	            (e->filter == EVFILT_PROC && e->fflags == NOTE_EXIT) ||
	            e->filter == EVFILT_MEMORYSTATUS; // memory pressure never comes here, so it never fires

	// the workqueue kqueue refuses what it cannot deliver, as libdispatch expects; a kqueue() kqueue keeps the
	// registration (signals, processes, files, Mach ports) and it simply never fires yet
	if (!known && kq == 0)
		return DARWIN_ENOTSUP;
	if (e->flags & EV_DELETE) {
		if (!k)
			return ENOENT;
		knote_free(k);
		return 0;
	}
	if (!k && !(e->flags & EV_ADD))
		return ENOENT;
	if (!k) {
		k = knote_alloc();
		if (!k)
			return ENOMEM;
		memset(k, 0, sizeof(*k));
		k->used = 1;
		k->kq = kq;
		k->wl = wl;
		k->ev = *e;
		k->ev.fflags = 0;
		k->enabled = 1;
		k->wd = -1;
		if (e->filter == EVFILT_SIGNAL) {
			darwin_signal_observe((int)e->ident);
			k->sigseen = darwin_signal_count((int)e->ident);
		}
	}
	if (e->flags & EV_ADD) {
		k->ev.flags = e->flags & ~(EV_ADD | EV_RECEIPT);
		k->ev.udata = e->udata;
		k->ev.qos = e->qos;
		if (e->filter == EVFILT_MACHPORT || e->filter == EVFILT_PROC || e->filter == EVFILT_VNODE)
			k->ev.fflags = e->fflags; // the receive options, the process events wanted
		if (e->filter == EVFILT_MACHPORT)
			memcpy(k->ev.ext, e->ext, sizeof(k->ev.ext)); // the buffer for a direct receive
		if (e->filter == EVFILT_VNODE)
			vn_watch(k);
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

// EVFILT_PROC NOTE_EXIT: whether the watched process has ended. For the watcher's own child, waitid without
// reaping answers; a leader thread that ended while others run also shows Z, so /proc answers only for the rest
static int proc_exited(struct knote *k)
{
	if (k->host_pid <= 0)
		k->host_pid = machc_pid_to_linux((long)k->ev.ident);
	long lp = k->host_pid;
	if (lp <= 0)
		return 0; // not in the pid map yet: just forked
	siginfo_t si;
	memset(&si, 0, sizeof(si));
	int exited;
	if (waitid(P_PID, (id_t)lp, &si, WEXITED | WNOHANG | WNOWAIT) == 0)
		exited = si.si_pid == lp;
	else {
		char path[64], st[256], *paren = NULL;
		snprintf(path, sizeof(path), "/proc/%ld/stat", lp);
		FILE *f = fopen(path, "r");
		if (f) {
			if (fgets(st, sizeof(st), f))
				paren = strrchr(st, ')');
			fclose(f);
		}
		exited = !f || (paren && (paren[2] == 'Z' || paren[2] == 'X'));
	}
	if (exited && getenv("PDLINUX_TRACE_PROC"))
		pd_log("pdlinux: [%d] exit of pid %llu (host %ld)\n", (int)getpid(), (unsigned long long)k->ev.ident, lp);
	return exited;
}

// what is ready now; fills out, returns the count, the earliest pending timer in *next
static int collect(int kq, uint64_t wl, struct kevent_qos_s *out, int max, uint64_t *next)
{
	uint64_t now = now_ns();
	int n = 0;

	vn_drain();
	for (int i = 0; i < NKNOTES && n < max; i++) {
		struct knote *k = &KN(i);
		if (!k->used || !k->enabled || k->kq != kq || k->wl != wl || k->ev.filter == EVFILT_WORKLOOP)
			continue;
		// the event manager runs one worker at a time; its events wait for it to return
		if (!wl && ((uint32_t)k->ev.qos & 0x02000000u) && darwin_workq_manager_busy())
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
		} else if (k->ev.filter == EVFILT_SIGNAL) {
			uint64_t seen = darwin_signal_count((int)k->ev.ident);
			if (seen > k->sigseen) {
				data = (int64_t)(seen - k->sigseen);
				k->sigseen = seen;
				ready = 1;
			} else {
				uint64_t soon = now + 20000000ull;
				if (soon < *next)
					*next = soon;
			}
		} else if (k->ev.filter == EVFILT_VNODE) {
			if (k->vnfired) {
				ready = 1;
				data = 0;
			} else if (k->wd >= 0) {
				uint64_t soon = now + 50000000ull;
				if (soon < *next)
					*next = soon;
			}
		} else if (k->ev.filter == EVFILT_PROC && (k->ev.fflags & NOTE_EXIT)) {
			if (proc_exited(k)) {
				ready = 1;
				data = 0;
			} else {
				uint64_t soon = now + 50000000ull;
				if (soon < *next)
					*next = soon;
			}
		} else if (k->ev.filter == EVFILT_READ && k->ev.ident < MAX_KQ_FD && kq_of_fd[k->ev.ident]) {
			// a kqueue descriptor is readable when its own kqueue has events, which its eventfd does not show
			if (kq_ready_locked(kq_of_fd[k->ev.ident], now, 1)) {
				ready = 1;
				data = 1;
			} else {
				uint64_t soon = now + 20000000ull;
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
		out[n].flags &= ~0x0200; // EV_VANISHED asks to hear of a vanished source, an event has it only then
		// a direct receive (MACH_RCV_MSG in fflags) is answered as too large for no buffer: the worker then receives
		// the message itself from the port named in data, with room for the size in ext[1]
		if (k->ev.filter == EVFILT_VNODE) {
			out[n].fflags = k->vnfired;
			k->vnfired = 0;
		}
		if (k->ev.filter == EVFILT_PROC) {
			// a process exits once: the event says the knote is gone, as the kernel's does, so nobody deletes it again
			out[n].fflags = NOTE_EXIT;
			out[n].flags |= EV_EOF | EV_ONESHOT;
			k->ev.flags |= EV_ONESHOT;
		}
		if (k->ev.filter == EVFILT_MACHPORT && (k->ev.fflags & 0x2) && k->ev.ext[0] && k->ev.ext[1]) {
			// a buffer came with the knote: the message is received into it, as the kernel does, and the
			// result is in fflags, with the size in ext[1]
			uint32_t opt = k->ev.fflags;
			uint32_t *hdr = (uint32_t *)k->ev.ext[0];
			int r = machc_recv((uint32_t)k->ev.ident, hdr, (uint32_t)k->ev.ext[1], 0, (opt >> 24) & 0xf, 1);

			if (r == 0x10004003) // MACH_RCV_TIMED_OUT: another receiver took it
				continue;
			out[n].fflags = (uint32_t)r;
			out[n].data = r == 0x10004004 && (opt & 0x8) ? (int64_t)k->ev.ident : 0; // MACH_RCV_LARGE_IDENTITY
			if (r == 0 || r == 0x10004004)
				out[n].ext[1] = hdr[1];
		} else if (k->ev.filter == EVFILT_MACHPORT && (k->ev.fflags & 0x2)) {
			out[n].fflags = 0x10004004; // MACH_RCV_TOO_LARGE
			out[n].data = (int64_t)k->ev.ident;
			out[n].ext[0] = 0;
			out[n].ext[1] = 65536;
		} else if (k->ev.filter == EVFILT_MACHPORT) {
			out[n].data = (int64_t)k->ev.ident; // no receive asked for: the name of the port that has a message
		}
		n++;
		if (k->ev.filter == EVFILT_USER && (k->ev.flags & EV_CLEAR))
			k->fired = 0;
		// a oneshot EV_DISPATCH|EV_UDATA_SPECIFIC knote stays, disabled, until its owner deletes it, as the
		// kernel defers that drop
		if ((k->ev.flags & EV_ONESHOT) && (k->ev.flags & (EV_DISPATCH | EV_UDATA_SPECIFIC)) == (EV_DISPATCH | EV_UDATA_SPECIFIC))
			k->enabled = 0;
		else if (k->ev.flags & EV_ONESHOT)
			knote_free(k);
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
	PD_THREAD_INIT();
	struct kevent_qos_s batch[16];

	(void)unused;
	pthread_mutex_lock(&kq_lock);
	for (;;) {
		uint64_t next = UINT64_MAX;
		int n = collect(0, 0, batch, 16, &next);
		if (n > 0) {
			pthread_mutex_unlock(&kq_lock);
			darwin_workq_kevent(batch, n);
			pthread_mutex_lock(&kq_lock);
			continue;
		}
		// a workloop with no worker: its ready events, or its thread request, start one
		int started = 0;
		for (int i = 0; i < MAX_WORKLOOPS; i++) {
			struct workloop *w = &workloops[i];
			if (!w->id || w->busy)
				continue;
			if (w->hold) {
				uint64_t t = now_ns();
				if (t < w->hold) {
					if (w->hold < next)
						next = w->hold;
					continue;
				}
				w->hold = 0;
			}
			int req = w->requested;
			if (req)
				batch[0] = w->req;
			n = req + collect(0, w->id, batch + req, 16 - req, &next);
			if (n == 0)
				continue;
			w->busy = 1;
			w->requested = 0;
			uint32_t qos = n ? (uint32_t)batch[0].qos : w->qos;
			uint64_t id = w->id;
			pthread_mutex_unlock(&kq_lock);
			darwin_workq_workloop(id, batch, n, qos ? qos : w->qos);
			pthread_mutex_lock(&kq_lock);
			started = 1;
		}
		if (started)
			continue;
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
static long changes_on(uint64_t wl, const struct kevent_qos_s *changes, int nchanges, struct kevent_qos_s *out, int nout)
{
	int nerr = 0;

	pthread_mutex_lock(&kq_lock);
	start_engine();
	for (int i = 0; i < nchanges; i++) {
		struct kevent_qos_s c = changes[i];
		int err = apply(0, wl, &c);
		if (getenv("PDLINUX_TRACE"))
			pd_log("pdlinux:   kevent wl %llx ident %llx filter %d flags %x fflags %x data %lld qos %x -> %d\n",
			        (unsigned long long)wl, (unsigned long long)changes[i].ident, changes[i].filter, changes[i].flags, changes[i].fflags,
			        (long long)changes[i].data, changes[i].qos, err);
		if ((err || (changes[i].flags & EV_RECEIPT)) && out && nerr < nout) {
			out[nerr] = c;
			out[nerr].flags |= EV_ERROR;
			out[nerr].data = err;
			nerr++;
		}
	}
	pthread_cond_broadcast(&kq_cond);
	pthread_mutex_unlock(&kq_lock);
	return nerr;
}

// a worker has returned: events held back for it may go
void darwin_kevent_wake(void)
{
	pthread_mutex_lock(&kq_lock);
	pthread_cond_broadcast(&kq_cond);
	pthread_mutex_unlock(&kq_lock);
}

long darwin_kevent_changes(const struct kevent_qos_s *changes, int nchanges, struct kevent_qos_s *out, int nout,
                           unsigned flags)
{
	(void)flags;
	return changes_on(0, changes, nchanges, out, nout);
}

// kevent_id: changes on one workloop's knotes and on the workloop itself
long darwin_kevent_id(uint64_t id, const struct kevent_qos_s *changes, int nchanges, struct kevent_qos_s *out, int nout)
{
	return changes_on(id, changes, nchanges, out, nout);
}

// a workloop worker is done: what it hands back goes in as changes, and the workloop may get its next worker.
// Changes that failed come back in errs, and then the worker keeps the workloop and gets them as its events
int darwin_kevent_workloop_return(uint64_t id, const struct kevent_qos_s *changes, int nchanges,
                                  struct kevent_qos_s *errs, int nerrs)
{
	int n = (int)changes_on(id, changes, nchanges, errs, nerrs);
	if (n > 0)
		return n;
	pthread_mutex_lock(&kq_lock);
	struct workloop *w = workloop(id, 0);
	if (w)
		w->busy = 0;
	pthread_cond_broadcast(&kq_cond);
	pthread_mutex_unlock(&kq_lock);
	return 0;
}

// kqueue(): an eventfd stands for it, so close, dup and inheritance behave; the engine keys its knotes by it
static int next_kq = 1;

// a descriptor closed or replaced: its read and write knotes go, in every kqueue, as the kernel drops them
void darwin_kevent_fd_closed(int fd)
{
	pthread_mutex_lock(&kq_lock);
	for (int i = 0; i < NKNOTES; i++)
		if (KN(i).used && KN(i).ev.ident == (uint64_t)fd &&
		    (KN(i).ev.filter == EVFILT_READ || KN(i).ev.filter == EVFILT_WRITE || KN(i).ev.filter == EVFILT_VNODE))
			knote_free(&KN(i));
	// a closed kqueue descriptor is no kqueue any more: its number is the next socket's and poll must not skip it
	// the kqueue lives while a descriptor of it does: a dup of the descriptor is the same kqueue
	if (fd >= 0 && fd < MAX_KQ_FD && kq_of_fd[fd]) {
		int kq = kq_of_fd[fd], others = 0;

		kq_of_fd[fd] = 0;
		for (int f = 0; f < MAX_KQ_FD && !others; f++)
			others = kq_of_fd[f] == kq;
		if (!others)
			for (int i = 0; i < NKNOTES; i++)
				if (KN(i).used && KN(i).kq == kq)
					knote_free(&KN(i));
	}
	pthread_mutex_unlock(&kq_lock);
}

// a descriptor made by dup, dup2 or F_DUPFD of one that may be a kqueue: the same kqueue
void darwin_kevent_fd_dup(int from, int to)
{
	if (from < 0 || from >= MAX_KQ_FD || to < 0 || to >= MAX_KQ_FD)
		return;
	pthread_mutex_lock(&kq_lock);
	kq_of_fd[to] = kq_of_fd[from];
	pthread_mutex_unlock(&kq_lock);
}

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
	for (int i = 0; i < NKNOTES; i++)
		if (KN(i).used && KN(i).kq && KN(i).kq == kq_of_fd[fd])
			knote_free(&KN(i));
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
		struct kevent_qos_s c = changes[i];
		int err = apply(kq, 0, &c);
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
		n = (next = UINT64_MAX, collect(kq, 0, out, nout, &next));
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

// whether kqueue kq has anything ready, without consuming it, kq_lock held; depth bounds kqueues inside kqueues
static int kq_ready_locked(int kq, uint64_t now, int depth)
{
	int ready = 0;

	for (int i = 0; i < NKNOTES && !ready; i++) {
		struct knote *k = &KN(i);
		if (!k->used || !k->enabled || k->kq != kq)
			continue;
		if (k->ev.filter == EVFILT_TIMER)
			ready = now >= k->deadline;
		else if (k->ev.filter == EVFILT_USER)
			ready = k->fired;
		else if (k->ev.filter == EVFILT_MACHPORT)
			ready = machc_peek((uint32_t)k->ev.ident) > 0;
		else if (k->ev.filter == EVFILT_VNODE)
			ready = k->vnfired != 0;
		else if (k->ev.filter == EVFILT_SIGNAL)
			ready = darwin_signal_count((int)k->ev.ident) > k->sigseen;
		else if (k->ev.filter == EVFILT_PROC && (k->ev.fflags & NOTE_EXIT))
			ready = proc_exited(k);
		else if (k->ev.filter == EVFILT_READ && k->ev.ident < MAX_KQ_FD && kq_of_fd[k->ev.ident])
			ready = depth < 4 && kq_ready_locked(kq_of_fd[k->ev.ident], now, depth + 1);
		else if (k->ev.filter == EVFILT_READ || k->ev.filter == EVFILT_WRITE) {
			struct pollfd p = { (int)k->ev.ident, k->ev.filter == EVFILT_READ ? POLLIN : POLLOUT, 0 };
			ready = poll(&p, 1, 0) == 1 && p.revents;
		}
	}
	return ready;
}

// whether a kqueue() descriptor has anything ready, without consuming it: what select and poll report for it
int darwin_kqueue_ready(int fd)
{
	if (fd < 0 || fd >= MAX_KQ_FD || !kq_of_fd[fd])
		return -1;
	pthread_mutex_lock(&kq_lock);
	vn_drain();
	int ready = kq_ready_locked(kq_of_fd[fd], now_ns(), 0);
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
	for (int i = 0; i < nchunks; i++)
		memset(knote_chunks[i], 0, KNOTE_CHUNK * sizeof(struct knote));
	if (vn_ifd >= 0)
		close(vn_ifd); // the inherited one is the parent's instance
	vn_ifd = -1;
	memset(kq_of_fd, 0, sizeof(kq_of_fd));
}
