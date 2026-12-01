// machc.c - the client side of the Mach IPC broker: port traps and messages to any port outside this process
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <time.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <unistd.h>

#include "arch.h"
#include "darwin_syscalls.h"
#include "machc.h"
#include "machd.h"

long uid_out(long uid);
long gid_out(long gid);
int rootless_session(void);

// the task this process is in the broker, 0 until the first Mach call; a forked child starts a task of its own
static uint32_t task_id, parent_task, exec_task, own_dpid;
static __thread int conn = -1;
static __thread uint32_t conn_task;
static pthread_mutex_t init_lock = PTHREAD_MUTEX_INITIALIZER;

int machc_is_broker_name(uint32_t name)
{
	return name && (name & 0xff) == 0x0f;
}

void machc_set_exec_task(uint32_t id)
{
	exec_task = id;
}

static int connection(void);

// the task's id for an exec to carry along; a forked child joins the broker first, as a child of its parent,
// or the program it becomes would start as a task of nobody's
uint32_t machc_task(void)
{
	if (!task_id && parent_task)
		connection();
	return task_id;
}

// the broker runs as this same binary with --machd, started by whichever process needs it first
static int ever_connected;

// the broker is gone for good: its tasks and ports died with it, so this process ends, with one line in the log
static void broker_gone(void)
{
	pd_log("pdlinux: [%d] the Mach broker is gone, exiting\n", (int)getpid());
	syscall(SYS_exit_group, 70);
}

static int open_socket(void)
{
	struct sockaddr_un sa = { .sun_family = AF_UNIX };
	char path[sizeof(sa.sun_path)];

	machd_path(path, sizeof(path));
	memcpy(sa.sun_path, path, sizeof(path));
	for (int attempt = 0; attempt < 100; attempt++) {
		int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
		if (fd < 0)
			return -1;
		if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) == 0) {
			ever_connected = 1;
			return fd;
		}
		close(fd);
		// only the first process starts the broker: after that a missing one stays missing, a new one has no state
		if (ever_connected || exec_task)
			return -1;
		if (attempt == 0) {
			char self[1024];
			ssize_t n = readlink("/proc/self/exe", self, sizeof(self) - 1);
			if (n <= 0)
				return -1;
			self[n] = 0;
			pid_t pid = (pid_t)syscall(SYS_fork);
			if (pid == 0) {
				// a daemon of its own: new session, no inherited descriptors that matter, the loader's --machd mode
				syscall(SYS_setsid);
				if ((pid_t)syscall(SYS_fork) != 0)
					syscall(SYS_exit_group, 0);
				// the socket path goes along: the broker starts with an empty environment
				char *argv[] = { self, "--machd", path, NULL };
				char *env[2] = { getenv("PDLINUX_MACHD_TRACE") ? "PDLINUX_MACHD_TRACE=1" : NULL, NULL };
				execve(self, argv, env);
				syscall(SYS_exit_group, 127);
			}
			if (pid > 0)
				syscall(SYS_wait4, pid, NULL, 0, NULL);
		}
		usleep(10000);
	}
	return -1;
}

// all of an iovec onto the socket, across partial sends and signals
static int send_all(int fd, struct iovec *v, int n)
{
	while (n > 0) {
		ssize_t r = sendmsg(fd, &(struct msghdr){ .msg_iov = v, .msg_iovlen = (size_t)n }, MSG_NOSIGNAL);
		if (r < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		while (n > 0 && (size_t)r >= v->iov_len) {
			r -= (ssize_t)v->iov_len;
			v++, n--;
		}
		if (n > 0) {
			v->iov_base = (uint8_t *)v->iov_base + r;
			v->iov_len -= (size_t)r;
		}
	}
	return 0;
}

// exactly n bytes; a signal before the first byte fails with EINTR when the caller can take it, later ones are retried
static int read_exact(int fd, void *buf, size_t n, int interruptible)
{
	uint8_t *p = buf;
	size_t got = 0;

	while (got < n) {
		ssize_t r = recv(fd, p + got, n - got, 0);
		if (r > 0) {
			got += (size_t)r;
			continue;
		}
		if (r < 0 && errno == EINTR) {
			if (interruptible && !got)
				return -1;
			continue;
		}
		if (r == 0 || errno == EAGAIN)
			errno = ECONNRESET;
		return -1;
	}
	return 0;
}

// a call and its reply; with interruptible, a signal during the wait drops the connection (the broker drops the
// waiter with it) and fails with EINTR, so no reply is left unread on a connection that stays in use
static int call_on(int fd, uint32_t op, const void *a, uint32_t alen, const void *b, uint32_t blen, void *out,
                   uint32_t outmax, uint32_t *outlen, int interruptible)
{
	struct machd_request rq = { op, alen + blen };
	struct iovec v[3] = { { &rq, sizeof(rq) }, { (void *)a, alen }, { (void *)b, blen } };
	struct machd_reply r;

	errno = 0;
	if (send_all(fd, v, 3) != 0)
		return -1;
	if (read_exact(fd, &r, sizeof(r), interruptible) != 0)
		goto fail;
	if (r.len > outmax) {
		// the reply is too big for the caller: take it off the connection
		uint8_t skip[256];
		for (uint32_t left = r.len; left;) {
			uint32_t n = left < sizeof(skip) ? left : (uint32_t)sizeof(skip);
			if (read_exact(fd, skip, n, 0) != 0)
				return -1;
			left -= n;
		}
		return -1;
	}
	if (r.len && read_exact(fd, out, r.len, 0) != 0)
		return -1;
	if (outlen)
		*outlen = r.len;
	return r.status;
fail:
	if (errno == EINTR) {
		close(fd);
		if (fd == conn)
			conn = -1;
		errno = EINTR;
	}
	return -1;
}

// this thread's connection, attached to the task; the first one in a process creates or rejoins the task
static int connection(void)
{
	if (conn >= 0 && conn_task == task_id && task_id)
		return conn;
	if (conn >= 0)
		close(conn);
	conn = open_socket();
	if (conn < 0) {
		broker_gone();
		return -1;
	}
	pthread_mutex_lock(&init_lock);
	if (!task_id) {
		uint32_t id = 0, len, args[2];
		int r;
		if (exec_task) {
			args[0] = exec_task, args[1] = (uint32_t)getpid();
			r = call_on(conn, MACHD_ATTACH, args, 8, NULL, 0, NULL, 0, NULL, 0);
			if (r == 0)
				id = exec_task;
		}
		if (!id) {
			const char *pid1 = getenv("PDLINUX_PID1");
			uint32_t hello[3] = { (uint32_t)getpid(), parent_task, pid1 && atol(pid1) == (long)getpid() };
			uint32_t reply[2] = { 0, 0 };
			r = call_on(conn, MACHD_HELLO, hello, 12, NULL, 0, reply, 8, &len, 0);
			id = r == 0 ? reply[0] : 0;
			own_dpid = r == 0 ? reply[1] : 0;
		}
		task_id = id;
		conn_task = id;
		pthread_mutex_unlock(&init_lock);
		return id ? conn : -1;
	}
	pthread_mutex_unlock(&init_lock);
	uint32_t args[2] = { task_id, (uint32_t)getpid() };
	int attach = call_on(conn, MACHD_ATTACH, args, 8, NULL, 0, NULL, 0, NULL, 0);
	if (attach != 0) {
		if (attach < 0)
			broker_gone();
		pd_log("pdlinux: the Mach broker refused a thread of task %u (%d)\n", task_id, attach);
		return -1;
	}
	conn_task = task_id;
	return conn;
}

// a forked child: its own task, which inherits the parent's special ports
static void timers_after_fork(void);

void machc_after_fork(void)
{
	pthread_mutex_init(&init_lock, NULL);
	timers_after_fork();
	own_dpid = 0;
	parent_task = task_id;
	task_id = 0;
	exec_task = 0;
	if (conn >= 0)
		close(conn);
	conn = -1;
}

uint32_t machc_task_port(void);

static int simple(uint32_t op, const uint32_t *args, int n, uint32_t *out)
{
	int fd = connection();
	uint32_t len;

	if (fd < 0) {
		pd_log("pdlinux: Mach broker call %u: no connection (task %u)\n", op, task_id);
		return MACHD_KERN_RESOURCE_SHORTAGE;
	}
	int r = call_on(fd, op, args, (uint32_t)n * 4, NULL, 0, out, out ? 4 : 0, &len, 0);
	// a dropped connection: attach again once, the broker has to be the same one
	if (r < 0) {
		close(conn);
		conn = -1;
		if ((fd = connection()) < 0 || (r = call_on(fd, op, args, (uint32_t)n * 4, NULL, 0, out, out ? 4 : 0, &len, 0)) < 0)
			broker_gone();
	}
	if (r == MACHD_KERN_RESOURCE_SHORTAGE)
		pd_log("pdlinux: Mach broker call %u: resource shortage\n", op);
	return r < 0 ? MACHD_KERN_RESOURCE_SHORTAGE : r;
}

int machc_alloc(int with_send, uint32_t *name)
{
	uint32_t a = (uint32_t)with_send;
	return simple(MACHD_ALLOC, &a, 1, name);
}

int machc_insert_send(uint32_t name)
{
	return simple(MACHD_INSERT_SEND, &name, 1, NULL);
}

int machc_mod_refs(uint32_t name, uint32_t right, int32_t delta)
{
	uint32_t a[3] = { name, right, (uint32_t)delta };
	return simple(MACHD_MOD_REFS, a, 3, NULL);
}

int machc_dealloc(uint32_t name)
{
	return simple(MACHD_DEALLOC, &name, 1, NULL);
}

int machc_destruct(uint32_t name, int32_t srdelta)
{
	uint32_t a[2] = { name, (uint32_t)srdelta };
	return simple(MACHD_DESTRUCT, a, 2, NULL);
}

int machc_get_special(uint32_t which, uint32_t *name)
{
	return simple(MACHD_GET_SPECIAL, &which, 1, name);
}

int machc_set_special(uint32_t which, uint32_t name)
{
	uint32_t a[2] = { which, name };
	return simple(MACHD_SET_SPECIAL, a, 2, NULL);
}

struct header {
	uint32_t bits, size, remote, local, voucher;
	int32_t id;
};

// a send: the header as the registers gave it, out-of-line regions copied after the body
int machc_send(const struct machc_header *hdr, const void *msg, uint32_t size)
{
	static __thread uint8_t *buf;
	uint32_t ool = 0;
	int fd = connection();

	if (fd < 0)
		return MACHD_SEND_INVALID_DEST;
	if (size < sizeof(struct header) || size > MACHD_MAX_MSG)
		return MACHD_SEND_NO_BUFFER;
	if (!buf && !(buf = malloc(sizeof(struct machd_wire) + MACHD_MAX_MSG + MACHD_MAX_OOL)))
		return MACHD_SEND_NO_BUFFER;
	struct machd_wire *w = (struct machd_wire *)buf;
	memset(w, 0, sizeof(*w));
	memcpy(w->msg, msg, size);
	struct header *h = (struct header *)w->msg;
	h->bits = hdr->bits, h->size = size, h->remote = hdr->remote, h->local = hdr->local;
	h->voucher = hdr->voucher, h->id = hdr->id;
	uint8_t *data = w->msg + size;
	if (h->bits & 0x80000000u) {
		uint32_t count, pos = sizeof(struct header) + 4;
		if (size < pos)
			return MACHD_SEND_INVALID_TYPE;
		memcpy(&count, w->msg + sizeof(struct header), 4);
		if (count > (size - pos) / 12)
			return MACHD_SEND_INVALID_TYPE;
		for (uint32_t i = 0; i < count; i++) {
			uint8_t *d = w->msg + pos;
			if (size - pos < 12)
				return MACHD_SEND_INVALID_TYPE;
			uint8_t type = d[11];
			if (type == 0) {
				// our own task port travels as the broker's port standing for this task
				if (*(uint32_t *)d == MACHD_TASK_SELF)
					*(uint32_t *)d = machc_task_port();
				pos += 12;
				continue;
			}
			if ((type != 1 && type != 2) || size - pos < 16)
				return MACHD_SEND_INVALID_TYPE;
			uint64_t addr = *(uint64_t *)d;
			// an out-of-line port array counts names, 4 bytes each
			uint64_t len = (uint64_t)*(uint32_t *)(d + 12) * (type == 2 ? 4 : 1);
			if (ool + len > MACHD_MAX_OOL)
				return MACHD_SEND_NO_BUFFER;
			if (type == 2)
				for (uint32_t k = 0; k < len / 4; k++)
					if (((uint32_t *)addr)[k] == MACHD_TASK_SELF)
						((uint32_t *)addr)[k] = machc_task_port();
			if (len)
				memcpy(data + ool, (void *)addr, len);
			*(uint64_t *)d = ool;
			if (d[8] && len) // deallocate: the sender gives the memory up
				munmap((void *)(addr & ~4095ull), ((addr & 4095) + len + 4095) & ~4095ull); /* host pages */
			ool += (uint32_t)len;
			pos += 16;
		}
	}
	w->msg_size = size;
	w->ool_size = ool;
	// PDLINUX_TRACE_MSG: the printable bytes of every message sent, to see service names and keys
	if (getenv("PDLINUX_TRACE_MSG")) {
		char text[512];
		size_t n = 0;
		for (uint32_t i = 24; i < size && n < sizeof(text) - 1; i++)
			text[n++] = (w->msg[i] >= 32 && w->msg[i] < 127) ? (char)w->msg[i] : '.';
		text[n] = 0;
		pd_log("pdlinux: [%d] send id %d to %x: %s\n", (int)getpid(), h->id, h->remote, text);
	}
	// the sender launchd and the daemons see is the session user, root, also for a process that shows itself another user
	w->sender_uid = (uint32_t)(rootless_session() ? 0 : uid_out(getuid()));
	w->sender_gid = (uint32_t)(rootless_session() ? 0 : gid_out(getgid()));
	uint32_t total = (uint32_t)sizeof(*w) + size + ool;
	struct machd_request rq = { MACHD_SEND, total };
	struct machd_reply r;
	struct iovec v[2] = { { &rq, sizeof(rq) }, { w, total } };
	errno = 0;
	if (send_all(fd, v, 2) != 0 || read_exact(fd, &r, sizeof(r), 0) != 0) {
		broker_gone();
		return MACHD_SEND_INVALID_DEST;
	}
	return r.status;
}

// a receive into the caller's buffer: out-of-line regions are mapped fresh, the trailer follows the body
int machc_recv(uint32_t name, void *out, uint32_t max, int32_t timeout_ms, uint32_t trailer_elements, int large)
{
	static __thread uint8_t *buf;
	int fd = connection();
	uint32_t args[4] = { name, max, (uint32_t)timeout_ms, trailer_elements }, len = 0;

	if (fd < 0)
		return MACHD_RCV_INVALID_NAME;
	if (!buf && !(buf = malloc(MACHD_MAX_WIRE)))
		return MACHD_RCV_INVALID_NAME;
	int r = call_on(fd, MACHD_RECV, args, 16, NULL, 0, buf, MACHD_MAX_WIRE, &len, 1);
	// the broker dropped this thread's connection: attach again, a run loop cannot take a receive that fails
	if (r < 0 && errno == EINTR)
		return MACHD_RCV_INTERRUPTED;
	if (r < 0) {
		close(conn);
		conn = -1;
		if ((fd = connection()) < 0 || (r = call_on(fd, MACHD_RECV, args, 16, NULL, 0, buf, MACHD_MAX_WIRE, &len, 1)) < 0) {
			if (fd >= 0 && errno == EINTR)
				return MACHD_RCV_INTERRUPTED;
			broker_gone();
		}
	}
	if (r == MACHD_RCV_TOO_LARGE) {
		if (large && max >= sizeof(struct header))
			((struct header *)out)->size = *(uint32_t *)buf;
		return r;
	}
	if (r != 0)
		return r < 0 ? MACHD_RCV_INVALID_NAME : r;
	struct machd_wire *w = (struct machd_wire *)buf;
	if (len < sizeof(*w) || w->msg_size > max || w->trailer_size > max - w->msg_size || w->msg_size > len - sizeof(*w) || w->ool_size > len - sizeof(*w) - w->msg_size ||
	    w->trailer_size > len - sizeof(*w) - w->msg_size - w->ool_size || !machd_msg_fits(w->msg, w->msg_size, w->ool_size))
		return MACHD_RCV_INVALID_NAME;
	uint8_t *ool = w->msg + w->msg_size;
	memcpy(out, w->msg, w->msg_size);
	struct header *h = (struct header *)out;
	if (h->bits & 0x80000000u) {
		uint32_t count = *(uint32_t *)((uint8_t *)out + sizeof(struct header));
		uint8_t *d = (uint8_t *)out + sizeof(struct header) + 4;
		for (uint32_t i = 0; i < count; i++) {
			if (d[11] == 0) {
				d += 12;
				continue;
			}
			uint32_t size = *(uint32_t *)(d + 12) * (d[11] == 2 ? 4 : 1);
			uint64_t off = *(uint64_t *)d;
			void *p = size ? mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) : NULL;
			if (p == MAP_FAILED)
				p = NULL;
			if (p)
				memcpy(p, ool + off, size);
			*(uint64_t *)d = (uint64_t)p;
			d += 16;
		}
	}
	memcpy((uint8_t *)out + w->msg_size, ool + w->ool_size, w->trailer_size);
	return 0;
}

// Mach timers: a receive right in the broker; when an armed deadline passes, a timer thread sends the expiry message
#define MAX_TIMERS 64
static struct { uint32_t name; uint64_t deadline; } timers[MAX_TIMERS];
static pthread_mutex_t timer_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t timer_cond = PTHREAD_COND_INITIALIZER;
static int timer_thread;

static uint64_t mach_now(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static void *timer_loop(void *unused)
{
	PD_THREAD_INIT();
	(void)unused;
	pthread_mutex_lock(&timer_lock);
	for (;;) {
		uint64_t now = mach_now(), next = UINT64_MAX;
		for (int i = 0; i < MAX_TIMERS; i++) {
			if (!timers[i].name || !timers[i].deadline)
				continue;
			if (timers[i].deadline <= now) {
				uint32_t name = timers[i].name;
				timers[i].deadline = 0;
				pthread_mutex_unlock(&timer_lock);
				// mk_timer_expire_msg_t: a header and three words, sent with a copy of the timer's send right
				struct { struct header h; uint64_t unused[3]; } m = { { 0, 0, 0, 0, 0, 0 }, { 0, 0, 0 } };
				struct machc_header h = { 19, name, 0, 0, 0 };
				machc_send(&h, &m, sizeof(m));
				pthread_mutex_lock(&timer_lock);
			} else if (timers[i].deadline < next)
				next = timers[i].deadline;
		}
		struct timespec ts;
		clock_gettime(CLOCK_REALTIME, &ts);
		uint64_t wait = next == UINT64_MAX ? 1000000000ull : next - mach_now();
		if ((int64_t)wait < 0)
			wait = 0;
		uint64_t abs = (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec + wait;
		ts.tv_sec = (time_t)(abs / 1000000000ull);
		ts.tv_nsec = (long)(abs % 1000000000ull);
		pthread_cond_timedwait(&timer_cond, &timer_lock, &ts);
	}
	return NULL;
}

uint32_t machc_timer_create(void)
{
	uint32_t name = 0;

	if (machc_alloc(1, &name) != 0)
		return 0;
	pthread_mutex_lock(&timer_lock);
	for (int i = 0; i < MAX_TIMERS; i++)
		if (!timers[i].name) {
			timers[i].name = name;
			timers[i].deadline = 0;
			break;
		}
	if (!timer_thread) {
		pthread_t t;
		pthread_attr_t attr;
		sigset_t all, old;
		pthread_attr_init(&attr);
		pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
		sigfillset(&all);
		pthread_sigmask(SIG_SETMASK, &all, &old);
		timer_thread = pthread_create(&t, &attr, timer_loop, NULL) == 0;
		pthread_sigmask(SIG_SETMASK, &old, NULL);
		pthread_attr_destroy(&attr);
	}
	pthread_mutex_unlock(&timer_lock);
	return name;
}

// arm with an absolute mach time, cancel returns what was armed; both report whether the timer was armed
int machc_timer_arm(uint32_t name, uint64_t deadline, uint64_t *previous, int cancel)
{
	int found = 0;

	pthread_mutex_lock(&timer_lock);
	for (int i = 0; i < MAX_TIMERS; i++)
		if (timers[i].name == name) {
			if (previous)
				*previous = timers[i].deadline;
			timers[i].deadline = cancel ? 0 : (deadline ? deadline : 1);
			found = 1;
		}
	pthread_cond_signal(&timer_cond);
	pthread_mutex_unlock(&timer_lock);
	return found ? 0 : MACHD_KERN_INVALID_ARGUMENT;
}

int machc_timer_destroy(uint32_t name)
{
	pthread_mutex_lock(&timer_lock);
	for (int i = 0; i < MAX_TIMERS; i++)
		if (timers[i].name == name)
			timers[i].name = 0;
	pthread_mutex_unlock(&timer_lock);
	return machc_destruct(name, -1);
}

int machc_alloc_set(uint32_t *name)
{
	return simple(MACHD_ALLOC_SET, NULL, 0, name);
}

int machc_move_member(uint32_t member, uint32_t set, uint32_t mode)
{
	uint32_t a[3] = { member, set, mode };
	return simple(MACHD_MOVE_MEMBER, a, 3, NULL);
}

// messages waiting on a port or set, -1 for a name the broker does not know
// the receive rights in a port set, by name; the count, or -1
int machc_set_members(uint32_t set, uint32_t *names, int max)
{
	int fd = connection();
	uint32_t len = 0;

	if (fd < 0 || call_on(fd, MACHD_SET_MEMBERS, &set, 4, NULL, 0, names, (uint32_t)max * 4, &len, 0) != 0)
		return -1;
	return (int)(len / 4);
}

// the live processes as pairs of Darwin pid and Linux pid; the number of pairs, or -1
int machc_list_pids(uint32_t *pairs, int max)
{
	int fd = connection();
	uint32_t len = 0;

	if (fd < 0 || call_on(fd, MACHD_LIST_PIDS, NULL, 0, NULL, 0, pairs, (uint32_t)max * 8, &len, 0) != 0)
		return -1;
	return (int)(len / 8);
}

// the rights this task holds under a name, in the broker's RIGHT_ bits
int machc_type(uint32_t name, uint32_t *rights)
{
	return simple(MACHD_TYPE, &name, 1, rights);
}

// the broker's number for the port a name stands for, equal in every task that holds a right to it
// the broker's process id, which names the files behind its memory entries; 0 when it cannot be told
uint32_t machc_broker_pid(void)
{
	static uint32_t pid;
	struct ucred uc;
	socklen_t n = sizeof(uc);
	int fd;

	if (!pid && (fd = connection()) >= 0 && getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &uc, &n) == 0)
		pid = (uint32_t)uc.pid;
	return pid;
}

int machc_port_id(uint32_t name, uint32_t *id)
{
	return simple(MACHD_PORT_ID, &name, 1, id);
}

// mach_port_request_notification: a notification of kind id for the port a name stands for, sent to the port
// notify names (0 cancels); previous gets a name for the send-once right to the port that had the request before
int machc_request_notification(uint32_t name, uint32_t id, uint32_t sync, uint32_t notify, uint32_t disp, uint32_t *previous)
{
	uint32_t a[5] = { name, id, sync, notify, disp };
	return simple(MACHD_REQUEST_NOTIFY, a, 5, previous);
}

int machc_memfd_put(uint32_t name, int fd)
{
	int c = connection(), got;
	struct machd_request rq = { MACHD_MEMFD_PUT, 4 };
	struct iovec v[2] = { { &rq, sizeof(rq) }, { &name, 4 } };
	char one = 0, ctl[CMSG_SPACE(sizeof(int))];
	struct iovec v1 = { &one, 1 };
	struct msghdr m = { .msg_iov = &v1, .msg_iovlen = 1, .msg_control = ctl, .msg_controllen = sizeof(ctl) };
	struct machd_reply r;

	if (c < 0)
		return MACHD_KERN_RESOURCE_SHORTAGE;
	memset(ctl, 0, sizeof(ctl));
	struct cmsghdr *h = CMSG_FIRSTHDR(&m);
	h->cmsg_level = SOL_SOCKET;
	h->cmsg_type = SCM_RIGHTS;
	h->cmsg_len = CMSG_LEN(sizeof(int));
	memcpy(CMSG_DATA(h), &fd, sizeof(int));
	if (sendmsg(c, &(struct msghdr){ .msg_iov = v, .msg_iovlen = 2 }, MSG_NOSIGNAL) != (ssize_t)(sizeof(rq) + 4) || sendmsg(c, &m, MSG_NOSIGNAL) != 1)
		return MACHD_KERN_RESOURCE_SHORTAGE;
	got = (int)recv(c, &r, sizeof(r), MSG_WAITALL);
	return got == (int)sizeof(r) ? r.status : MACHD_KERN_RESOURCE_SHORTAGE;
}

int machc_memfd_get(uint32_t name, int *fd)
{
	int c = connection();
	struct machd_request rq = { MACHD_MEMFD_GET, 4 };
	struct iovec v[2] = { { &rq, sizeof(rq) }, { &name, 4 } };
	struct machd_reply r;
	char ctl[CMSG_SPACE(sizeof(int))];
	struct iovec rv = { &r, sizeof(r) };
	struct msghdr m = { .msg_iov = &rv, .msg_iovlen = 1, .msg_control = ctl, .msg_controllen = sizeof(ctl) };

	if (c < 0)
		return MACHD_KERN_RESOURCE_SHORTAGE;
	if (sendmsg(c, &(struct msghdr){ .msg_iov = v, .msg_iovlen = 2 }, MSG_NOSIGNAL) != (ssize_t)(sizeof(rq) + 4))
		return MACHD_KERN_RESOURCE_SHORTAGE;
	if (recvmsg(c, &m, MSG_CMSG_CLOEXEC | MSG_WAITALL) != (ssize_t)sizeof(r))
		return MACHD_KERN_RESOURCE_SHORTAGE;
	if (r.status != 0)
		return r.status;
	*fd = -1;
	for (struct cmsghdr *h = CMSG_FIRSTHDR(&m); h; h = CMSG_NXTHDR(&m, h))
		if (h->cmsg_level == SOL_SOCKET && h->cmsg_type == SCM_RIGHTS)
			memcpy(fd, CMSG_DATA(h), sizeof(int));
	return *fd >= 0 ? 0 : MACHD_KERN_RESOURCE_SHORTAGE;
}

int machc_set_registered(const uint32_t names[3])
{
	return simple(MACHD_SET_REGISTERED, names, 3, NULL);
}

int machc_get_registered(uint32_t names[3])
{
	int fd = connection(), r;
	uint32_t len = 0;

	if (fd < 0)
		return MACHD_KERN_RESOURCE_SHORTAGE;
	r = call_on(fd, MACHD_GET_REGISTERED, NULL, 0, NULL, 0, names, 12, &len, 0);
	return r < 0 ? MACHD_KERN_RESOURCE_SHORTAGE : r;
}

int machc_peek(uint32_t name)
{
	uint32_t n = 0;

	return simple(MACHD_PEEK, &name, 1, &n) == 0 ? (int)n : -1;
}

// pids between the two systems; the process's own Darwin pid is fixed when it first connects
long machc_pid_to_darwin(long linux_pid)
{
	uint32_t d = 0, a = (uint32_t)linux_pid;

	if (linux_pid <= 0)
		return linux_pid;
	if (linux_pid == (long)getpid()) {
		if (!own_dpid && connection() < 0)
			return linux_pid;
		if (own_dpid)
			return own_dpid;
	}
	return simple(MACHD_PID_TO_DARWIN, &a, 1, &d) == 0 && d ? (long)d : linux_pid;
}

long machc_pid_to_linux(long darwin_pid)
{
	uint32_t l = 0, a = (uint32_t)darwin_pid;

	if (darwin_pid <= 0)
		return darwin_pid;
	if (own_dpid && darwin_pid == own_dpid)
		return getpid();
	return simple(MACHD_PID_TO_LINUX, &a, 1, &l) == 0 && l ? (long)l : -1;
}

// this task's task port as a broker name, made on first use
uint32_t machc_task_port(void)
{
	static uint32_t name;

	if (!name && simple(MACHD_TASK_PORT, NULL, 0, &name) != 0)
		name = 0;
	return name;
}

int machc_pid_for_task(uint32_t name, int *pid)
{
	uint32_t p = 0;
	int r = simple(MACHD_PID_FOR_TASK, &name, 1, &p);

	*pid = (int)p;
	return r;
}

int machc_set_child_special(uint32_t which, uint32_t name)
{
	uint32_t a[2] = { which, name };
	return simple(MACHD_SET_CHILD_SPECIAL, a, 2, NULL);
}

// the timers were the parent's ports, and its timer thread did not come along
static void timers_after_fork(void)
{
	pthread_mutex_init(&timer_lock, NULL);
	pthread_cond_init(&timer_cond, NULL);
	timer_thread = 0;
	memset(timers, 0, sizeof(timers));
}

// right before a fork: the broker keeps the special ports as they are, for the child to take when it connects
void machc_before_fork(void)
{
	if (task_id)
		simple(MACHD_FORK_SNAPSHOT, NULL, 0, NULL);
}
