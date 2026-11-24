// machd.c - the Mach IPC broker every pdlinux process talks to: tasks, port names and rights, message queues,
// blocking receives and special ports, kept the way the kernel keeps them, over a Unix socket
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause

#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "machd.h"

#define MAX_TASKS 512
#define MAX_PORTS 16384
#define MAX_NAMES 4096
#define MAX_CONNS 1024

#define RIGHT_SEND 1
#define RIGHT_RECEIVE 2
#define RIGHT_SEND_ONCE 4
#define RIGHT_PORT_SET 8

struct msg {
	struct msg *next;
	uint32_t len;
	uint8_t data[]; // the wire form, with port fields holding port ids and the right each carries
};

struct port {
	int used, receiver; // receiver task, -1 once the receive right is gone
	int is_set, set; // a port set, or the set a port belongs to
	int kobject; // a task port: the task it stands for (index + 1); messages to it are kernel calls, dropped here
	int qlen;
	struct msg *head, *tail;
};

struct entry {
	uint32_t name;
	int port, rights, send_refs;
};

struct task {
	int used, pid, dpid;
	uint32_t next_index;
	struct entry names[MAX_NAMES];
	int special[8]; // port ids, a send right each
	int task_port; // the port standing for this task, made when it is first sent
	int child_special[8]; // special ports for the next child, from posix_spawn's port actions
};

struct waiter {
	int conn, task;
	uint32_t name, max, trailer;
	uint64_t deadline; // 0 forever
};

static struct task tasks[MAX_TASKS];
static struct port ports[MAX_PORTS];
static struct waiter waiters[MAX_CONNS];
static int nwaiters;
static int root_task;
// the bootstrap port pid 1 published: launchd sets its own afterwards back to null and hands it to what it starts
static int root_bootstrap;

static uint64_t now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

static int new_port(int receiver)
{
	for (int i = 1; i < MAX_PORTS; i++)
		if (!ports[i].used) {
			memset(&ports[i], 0, sizeof(ports[i]));
			ports[i].used = 1;
			ports[i].receiver = receiver;
			return i;
		}
	return 0;
}

static struct entry *by_name(struct task *t, uint32_t name)
{
	for (int i = 0; i < MAX_NAMES; i++)
		if (t->names[i].port && t->names[i].name == name)
			return &t->names[i];
	return NULL;
}

static struct entry *by_port(struct task *t, int port)
{
	for (int i = 0; i < MAX_NAMES; i++)
		if (t->names[i].port == port && (t->names[i].rights & (RIGHT_SEND | RIGHT_RECEIVE)))
			return &t->names[i];
	return NULL;
}

// a fresh name in this task: an index, then generation bits 0x0f, apart from the in-process task, thread and host ports
static struct entry *new_entry(struct task *t, int port)
{
	for (int i = 0; i < MAX_NAMES; i++)
		if (!t->names[i].port) {
			memset(&t->names[i], 0, sizeof(t->names[i]));
			t->names[i].name = ((0x1000 + t->next_index++) << 8) | 0x0f;
			t->names[i].port = port;
			return &t->names[i];
		}
	return NULL;
}


static void free_queue(struct port *p)
{
	while (p->head) {
		struct msg *m = p->head;
		p->head = m->next;
		free(m);
	}
	p->tail = NULL;
	p->qlen = 0;
}

// a right arriving in a task: the name it gets there; send rights to a port it already names share that name
static uint32_t insert(struct task *t, int port, int disposition)
{
	struct entry *e;

	if (!port)
		return 0;
	if (disposition == MACHD_PORT_SEND_ONCE) {
		e = new_entry(t, port);
		if (!e)
			return 0;
		e->rights = RIGHT_SEND_ONCE;
		return e->name;
	}
	e = by_port(t, port);
	if (!e) {
		e = new_entry(t, port);
		if (!e)
			return 0;
	}
	if (disposition == MACHD_PORT_RECEIVE) {
		e->rights |= RIGHT_RECEIVE;
		ports[port].receiver = (int)(t - tasks);
	} else {
		e->rights |= RIGHT_SEND;
		e->send_refs++;
	}
	return e->name;
}

// a right leaving a sender under a disposition: the port id and what the receiver gets, or 0 for a bad right
static int take(struct task *t, uint32_t name, int disp, int *result)
{
	struct entry *e = by_name(t, name);

	if (!e)
		return 0;
	int port = e->port;
	switch (disp) {
	case 19: // COPY_SEND
		if (!(e->rights & RIGHT_SEND))
			return 0;
		*result = MACHD_PORT_SEND;
		return port;
	case 17: // MOVE_SEND
		if (!(e->rights & RIGHT_SEND))
			return 0;
		if (--e->send_refs <= 0) {
			e->rights &= ~RIGHT_SEND;
			if (!e->rights)
				e->port = 0;
		}
		*result = MACHD_PORT_SEND;
		return port;
	case 20: // MAKE_SEND
		if (!(e->rights & RIGHT_RECEIVE))
			return 0;
		*result = MACHD_PORT_SEND;
		return port;
	case 21: // MAKE_SEND_ONCE
		if (!(e->rights & RIGHT_RECEIVE))
			return 0;
		*result = MACHD_PORT_SEND_ONCE;
		return port;
	case 18: // MOVE_SEND_ONCE
		if (!(e->rights & RIGHT_SEND_ONCE))
			return 0;
		e->port = 0;
		*result = MACHD_PORT_SEND_ONCE;
		return port;
	case 16: // MOVE_RECEIVE
		if (!(e->rights & RIGHT_RECEIVE))
			return 0;
		e->rights &= ~RIGHT_RECEIVE;
		if (!e->rights)
			e->port = 0;
		ports[port].receiver = -1;
		*result = MACHD_PORT_RECEIVE;
		return port;
	}
	return 0;
}

// the header is the Darwin one; bits: remote disposition in 0-4, local in 8-12, complex 0x80000000
struct header {
	uint32_t bits, size, remote, local, voucher;
	int32_t id;
};

static int send_reply(int fd, int32_t status, const void *data, uint32_t len)
{
	struct machd_reply r = { status, len };
	struct iovec v[2] = { { &r, sizeof(r) }, { (void *)data, len } };
	struct msghdr m = { .msg_iov = v, .msg_iovlen = len ? 2 : 1 };

	return sendmsg(fd, &m, MSG_NOSIGNAL) < 0 ? -1 : 0;
}

// fills the receiver's view of a queued message into out and dequeues it; the trailer follows the body
static uint32_t deliver(struct task *t, struct port *p, uint32_t local_name, uint8_t *out, uint32_t max, uint32_t elements,
                        int *too_large)
{
	struct msg *m = p->head;
	uint32_t body = m->len - (uint32_t)sizeof(struct machd_wire);
	struct machd_wire *w = (struct machd_wire *)m->data;
	uint32_t trailer = elements >= 5 ? 68 : elements == 4 ? 60 : elements == 3 ? 52 : elements == 2 ? 20 : elements == 1 ? 12 : 8;

	*too_large = 0;
	if (w->msg_size + trailer > max) {
		*too_large = 1;
		return w->msg_size + trailer;
	}
	memcpy(out, m->data, m->len);
	struct machd_wire *o = (struct machd_wire *)out;
	struct header *h = (struct header *)o->msg;
	// the reply right becomes the receiver's remote port, the destination its local one
	uint32_t reply = insert(t, (int)h->local, o->reply_disp);
	h->remote = reply;
	h->local = local_name;
	h->bits = (h->bits & ~0x1f1fu) | (reply ? o->reply_disp : 0) | ((uint32_t)o->dest_disp << 8);
	// port descriptors: each port id becomes a name here, the right as the descriptor's disposition
	if (h->bits & 0x80000000u) {
		uint8_t *d = o->msg + sizeof(struct header) + 4;
		uint32_t count = *(uint32_t *)(o->msg + sizeof(struct header));
		for (uint32_t i = 0; i < count; i++) {
			uint8_t type = d[11];
			if (type == 0) {
				uint32_t *name = (uint32_t *)d;
				*name = insert(t, (int)*name, d[10]);
				d += 12;
			} else
				d += 16;
		}
	}
	uint8_t *tr = o->msg + w->msg_size + w->ool_size;
	memset(tr, 0, trailer);
	*(uint32_t *)(tr + 4) = trailer;
	if (trailer >= 52) {
		uint32_t *audit = (uint32_t *)(tr + 20);
		audit[0] = w->sender_uid;
		audit[1] = w->sender_uid;
		audit[2] = w->sender_gid;
		audit[3] = w->sender_uid;
		audit[4] = w->sender_gid;
		audit[5] = w->sender_pid;
		audit[7] = 1;
	}
	if (trailer >= 20) {
		*(uint32_t *)(tr + 12) = w->sender_uid;
		*(uint32_t *)(tr + 16) = w->sender_gid;
	}
	o->trailer_size = trailer;
	p->head = m->next;
	if (!p->head)
		p->tail = NULL;
	p->qlen--;
	(void)body;
	uint32_t total = m->len + trailer;
	free(m);
	return total;
}

// where a receive on this port or set finds its next message, 0 when nothing is queued
static int ready_port(int port)
{
	if (!ports[port].is_set)
		return ports[port].head ? port : 0;
	for (int i = 1; i < MAX_PORTS; i++)
		if (ports[i].used && ports[i].set == port && ports[i].head)
			return i;
	return 0;
}

static int queued(int port)
{
	int n = 0;

	if (!ports[port].is_set)
		return ports[port].qlen;
	for (int i = 1; i < MAX_PORTS; i++)
		if (ports[i].used && ports[i].set == port)
			n += ports[i].qlen;
	return n;
}

// the receiving task's name for a member port
static uint32_t member_name(struct task *t, int port)
{
	struct entry *e = by_port(t, port);

	return e ? e->name : 0;
}

// a waiting receive that can complete now
static void wake_waiters(int port_id)
{
	for (int i = 0; i < nwaiters; i++) {
		struct waiter *w = &waiters[i];
		struct task *t = &tasks[w->task];
		struct entry *e = by_name(t, w->name);
		if (!e || !ports[port_id].head || (e->port != port_id && !(ports[e->port].is_set && ports[port_id].set == e->port)))
			continue;
		static uint8_t buf[MACHD_MAX_MSG];
		int big;
		uint32_t local = e->port == port_id ? w->name : member_name(t, port_id);
		uint32_t n = deliver(t, &ports[port_id], local, buf, w->max, w->trailer, &big);
		if (big)
			send_reply(w->conn, MACHD_RCV_TOO_LARGE, &n, 4);
		else
			send_reply(w->conn, 0, buf, n);
		waiters[i] = waiters[--nwaiters];
		i--;
	}
}

static int32_t do_send(struct task *t, struct machd_wire *w, uint32_t len)
{
	struct header *h = (struct header *)w->msg;
	int dresult = 0, rresult = 0;
	int dest = take(t, h->remote, (int)(h->bits & 0x1f), &dresult);

	if (!dest)
		return MACHD_SEND_INVALID_DEST;
	if (ports[dest].kobject)
		return 0; // a call on another task's task port: not carried out here, the message is consumed
	if (ports[dest].receiver < 0)
		return MACHD_SEND_INVALID_DEST;
	int reply = 0;
	if (h->local && (h->bits >> 8 & 0x1f)) {
		reply = take(t, h->local, (int)(h->bits >> 8 & 0x1f), &rresult);
		if (!reply)
			return MACHD_SEND_INVALID_REPLY;
	}
	if (h->bits & 0x80000000u) {
		uint8_t *d = w->msg + sizeof(struct header) + 4;
		uint32_t count = *(uint32_t *)(w->msg + sizeof(struct header));
		for (uint32_t i = 0; i < count; i++) {
			uint8_t type = d[11];
			if (type == 0) {
				int res = 0;
				uint32_t *name = (uint32_t *)d;
				int port = *name ? take(t, *name, d[10], &res) : 0;
				// a null port still carries the right type it would have had, as the kernel reports it
				if (!*name)
					res = d[10] == 16 ? MACHD_PORT_RECEIVE : (d[10] == 18 || d[10] == 21) ? MACHD_PORT_SEND_ONCE : MACHD_PORT_SEND;
				*name = (uint32_t)port;
				d[10] = (uint8_t)res;
				d += 12;
			} else if (type == 1) {
				d += 16;
			} else
				return MACHD_SEND_INVALID_TYPE;
		}
	}
	h->remote = (uint32_t)dest;
	h->local = (uint32_t)reply;
	w->dest_disp = dresult == MACHD_PORT_SEND_ONCE ? MACHD_PORT_SEND_ONCE : MACHD_PORT_SEND;
	w->reply_disp = (uint8_t)rresult;
	w->sender_pid = (uint32_t)t->dpid; // the audit token carries the Darwin pid
	struct msg *m = malloc(sizeof(*m) + len);
	if (!m)
		return MACHD_SEND_NO_BUFFER;
	m->next = NULL;
	m->len = len;
	memcpy(m->data, w, len);
	struct port *p = &ports[dest];
	if (p->tail)
		p->tail->next = m;
	else
		p->head = m;
	p->tail = m;
	p->qlen++;
	wake_waiters(dest);
	return 0;
}

static void destroy_receive(struct task *t, struct entry *e)
{
	struct port *p = &ports[e->port];

	p->receiver = -1;
	free_queue(p);
	e->rights &= ~RIGHT_RECEIVE;
	if (!e->rights)
		e->port = 0;
	(void)t;
}

static int conn_task[MAX_CONNS];

// Darwin pids, 1 to 99999 as on macOS (launchd refuses anything larger), against the Linux pids they stand for.
// A parent asking about a child it just forked reserves the child's number, the child claims it when it connects;
// a Linux pid that comes back for a new process gets a fresh number
#define MAX_DPID 100000
static int dpid_linux[MAX_DPID];
static unsigned char dpid_claimed[MAX_DPID];
static int next_dpid = 100;

static int dpid_find(int linux_pid)
{
	for (int d = 1; d < MAX_DPID; d++)
		if (dpid_linux[d] == linux_pid)
			return d;
	return 0;
}

static int dpid_new(int linux_pid)
{
	for (int tries = 0; tries < MAX_DPID; tries++) {
		int d = next_dpid++;
		if (next_dpid >= MAX_DPID)
			next_dpid = 100;
		if (!dpid_linux[d]) {
			dpid_linux[d] = linux_pid;
			dpid_claimed[d] = 0;
			return d;
		}
	}
	return 0;
}

// the Darwin pid for a Linux pid; claim says the process itself is connecting, pid1 that it plays pid 1
static int dpid_for(int linux_pid, int claim, int pid1)
{
	int d = dpid_find(linux_pid);

	if (pid1) {
		if (d && d != 1)
			dpid_linux[d] = 0;
		dpid_linux[1] = linux_pid;
		dpid_claimed[1] = 1;
		return 1;
	}
	if (d && claim && dpid_claimed[d]) {
		// an earlier process with this Linux pid: its number is retired
		dpid_linux[d] = 0;
		d = 0;
	}
	if (!d)
		d = dpid_new(linux_pid);
	if (d && claim)
		dpid_claimed[d] = 1;
	return d;
}

static void handle(int fd, struct machd_request *rq, uint8_t *payload)
{
	int ti = conn_task[fd];
	struct task *t = ti >= 0 ? &tasks[ti] : NULL;
	uint32_t *a = (uint32_t *)payload;

	if (!t && rq->op != MACHD_HELLO && rq->op != MACHD_ATTACH && rq->op != MACHD_PID_TO_DARWIN && rq->op != MACHD_PID_TO_LINUX) {
		send_reply(fd, MACHD_KERN_INVALID_TASK, NULL, 0);
		return;
	}
	switch (rq->op) {
	case MACHD_HELLO: { // pid, parent task (fork: special ports carried over), 0 for a new one
		int i;
		for (i = 1; i < MAX_TASKS && tasks[i].used; i++)
			;
		if (i == MAX_TASKS) {
			send_reply(fd, MACHD_KERN_RESOURCE_SHORTAGE, NULL, 0);
			return;
		}
		memset(&tasks[i], 0, sizeof(tasks[i]));
		tasks[i].used = 1;
		tasks[i].pid = (int)a[0];
		tasks[i].dpid = dpid_for((int)a[0], 1, (int)a[2]);
		int parent = (int)a[1];
		// a[2]: this task plays pid 1. A task with no parent is like any process on a real system, a descendant
		// of launchd: it starts with pid 1's special ports
		if (a[2])
			root_task = i;
		if (parent > 0 && parent < MAX_TASKS && tasks[parent].used) {
			memcpy(tasks[i].special, tasks[parent].special, sizeof(tasks[i].special));
			for (int w = 0; w < 8; w++)
				if (tasks[parent].child_special[w]) {
					// -1 is a snapshot of an empty slot
					tasks[i].special[w] = tasks[parent].child_special[w] > 0 ? tasks[parent].child_special[w] : 0;
					tasks[parent].child_special[w] = 0;
				}
		}
		else if (root_task && root_task != i && tasks[root_task].used) {
			memcpy(tasks[i].special, tasks[root_task].special, sizeof(tasks[i].special));
			if (root_bootstrap && ports[root_bootstrap].receiver >= 0)
				tasks[i].special[4] = root_bootstrap;
		}
		conn_task[fd] = i;
		uint32_t id[2] = { (uint32_t)i, (uint32_t)tasks[i].dpid };
		send_reply(fd, 0, id, 8);
		return;
	}
	case MACHD_ATTACH: // another thread of the task, or the same task after exec
		if (a[0] > 0 && a[0] < MAX_TASKS && tasks[a[0]].used) {
			conn_task[fd] = (int)a[0];
			tasks[a[0]].pid = (int)a[1];
			send_reply(fd, 0, NULL, 0);
		} else
			send_reply(fd, MACHD_KERN_INVALID_TASK, NULL, 0);
		return;
	case MACHD_ALLOC: { // with_send
		int port = new_port(ti);
		struct entry *e = port ? new_entry(t, port) : NULL;
		if (!e) {
			send_reply(fd, MACHD_KERN_RESOURCE_SHORTAGE, NULL, 0);
			return;
		}
		e->rights = RIGHT_RECEIVE;
		if (a[0]) {
			e->rights |= RIGHT_SEND;
			e->send_refs = 1;
		}
		send_reply(fd, 0, &e->name, 4);
		return;
	}
	case MACHD_INSERT_SEND: { // name: a send right made from the receive right under the same name
		struct entry *e = by_name(t, a[0]);
		if (!e || !(e->rights & RIGHT_RECEIVE)) {
			send_reply(fd, MACHD_KERN_INVALID_RIGHT, NULL, 0);
			return;
		}
		e->rights |= RIGHT_SEND;
		e->send_refs++;
		send_reply(fd, 0, NULL, 0);
		return;
	}
	case MACHD_MOD_REFS: { // name, right (0 send, 1 receive, 2 send-once), delta
		struct entry *e = by_name(t, a[0]);
		int delta = (int)a[2];
		if (!e) {
			send_reply(fd, MACHD_KERN_INVALID_NAME, NULL, 0);
			return;
		}
		if (a[1] == 1 && delta < 0 && (e->rights & RIGHT_RECEIVE))
			destroy_receive(t, e);
		else if (a[1] == 0) {
			e->send_refs += delta;
			if (e->send_refs <= 0) {
				e->send_refs = 0;
				e->rights &= ~RIGHT_SEND;
			} else
				e->rights |= RIGHT_SEND;
			if (!e->rights)
				e->port = 0;
		} else if (a[1] == 2 && delta < 0)
			e->port = 0;
		send_reply(fd, 0, NULL, 0);
		return;
	}
	case MACHD_DEALLOC: { // a send or send-once right
		struct entry *e = by_name(t, a[0]);
		if (!e) {
			send_reply(fd, MACHD_KERN_INVALID_NAME, NULL, 0);
			return;
		}
		if (e->rights & RIGHT_SEND_ONCE)
			e->port = 0;
		else if (e->rights & RIGHT_SEND) {
			if (--e->send_refs <= 0) {
				e->rights &= ~RIGHT_SEND;
				if (!e->rights)
					e->port = 0;
			}
		}
		send_reply(fd, 0, NULL, 0);
		return;
	}
	case MACHD_DESTRUCT: { // name, send refs to drop
		struct entry *e = by_name(t, a[0]);
		if (!e || !(e->rights & RIGHT_RECEIVE)) {
			send_reply(fd, MACHD_KERN_INVALID_RIGHT, NULL, 0);
			return;
		}
		e->send_refs += (int)a[1];
		if (e->send_refs <= 0)
			e->rights &= ~RIGHT_SEND;
		destroy_receive(t, e);
		send_reply(fd, 0, NULL, 0);
		return;
	}
	case MACHD_TYPE: { // name: the rights held
		struct entry *e = by_name(t, a[0]);
		uint32_t r = 0;
		if (e)
			r = (uint32_t)e->rights;
		send_reply(fd, e ? 0 : MACHD_KERN_INVALID_NAME, &r, 4);
		return;
	}
	case MACHD_GET_SPECIAL: { // which: a send right in this task's names
		uint32_t which = a[0], name = 0;
		if (which < 8 && t->special[which] && ports[t->special[which]].receiver >= 0)
			name = insert(t, t->special[which], MACHD_PORT_SEND);
		send_reply(fd, 0, &name, 4);
		return;
	}
	case MACHD_SET_SPECIAL: { // which, name
		uint32_t which = a[0];
		struct entry *e = a[1] ? by_name(t, a[1]) : NULL;
		if (which >= 8 || (a[1] && !e)) {
			send_reply(fd, MACHD_KERN_INVALID_ARGUMENT, NULL, 0);
			return;
		}
		t->special[which] = e ? e->port : 0;
		if (ti == root_task && which == 4 && e)
			root_bootstrap = e->port;
		send_reply(fd, 0, NULL, 0);
		return;
	}
	case MACHD_SEND:
		send_reply(fd, do_send(t, (struct machd_wire *)payload, rq->len), NULL, 0);
		return;
	case MACHD_ALLOC_SET: {
		int port = new_port(ti);
		struct entry *e = port ? new_entry(t, port) : NULL;
		if (!e) {
			send_reply(fd, MACHD_KERN_RESOURCE_SHORTAGE, NULL, 0);
			return;
		}
		ports[port].is_set = 1;
		e->rights = RIGHT_PORT_SET;
		send_reply(fd, 0, &e->name, 4);
		return;
	}
	case MACHD_MOVE_MEMBER: { // member, set (0 takes it out of any set)
		struct entry *m = by_name(t, a[0]), *set = a[1] ? by_name(t, a[1]) : NULL;
		if (!m || !(m->rights & RIGHT_RECEIVE) || (a[1] && (!set || !(set->rights & RIGHT_PORT_SET)))) {
			send_reply(fd, MACHD_KERN_INVALID_RIGHT, NULL, 0);
			return;
		}
		ports[m->port].set = set ? set->port : 0;
		send_reply(fd, 0, NULL, 0);
		if (set)
			wake_waiters(m->port);
		return;
	}
	case MACHD_PID_TO_DARWIN: { // a Linux pid, e.g. a child just forked: its Darwin pid, reserved if new
		uint32_t d = (uint32_t)dpid_for((int)a[0], 0, 0);
		send_reply(fd, 0, &d, 4);
		return;
	}
	case MACHD_PID_TO_LINUX: { // a Darwin pid: the Linux one, 0 if none
		uint32_t l = a[0] < MAX_DPID ? (uint32_t)dpid_linux[a[0]] : 0;
		send_reply(fd, 0, &l, 4);
		return;
	}
	case MACHD_TASK_PORT: { // the caller's own task port as a broker name holding a send right
		if (!t->task_port) {
			int port = new_port(-1);
			if (!port) {
				send_reply(fd, MACHD_KERN_RESOURCE_SHORTAGE, NULL, 0);
				return;
			}
			ports[port].kobject = ti + 1;
			ports[port].receiver = MAX_TASKS; // held by the kernel, never by a task
			t->task_port = port;
		}
		uint32_t name = insert(t, t->task_port, MACHD_PORT_SEND);
		send_reply(fd, 0, &name, 4);
		return;
	}
	case MACHD_PID_FOR_TASK: { // a task port name: the Darwin pid of the task it stands for
		struct entry *e = by_name(t, a[0]);
		uint32_t pid = 0;
		if (e && ports[e->port].kobject)
			pid = (uint32_t)tasks[ports[e->port].kobject - 1].dpid;
		send_reply(fd, pid ? 0 : MACHD_KERN_INVALID_ARGUMENT, &pid, 4);
		return;
	}
	case MACHD_FORK_SNAPSHOT: // about to fork: the child gets the special ports as they are now, as a fork copies them
		for (int w = 0; w < 8; w++)
			if (!t->child_special[w])
				t->child_special[w] = t->special[w] ? t->special[w] : -1;
		send_reply(fd, 0, NULL, 0);
		return;
	case MACHD_SET_CHILD_SPECIAL: { // which, name: given to the next child this task starts
		struct entry *e = a[1] ? by_name(t, a[1]) : NULL;
		if (a[0] >= 8) {
			send_reply(fd, MACHD_KERN_INVALID_ARGUMENT, NULL, 0);
			return;
		}
		t->child_special[a[0]] = e ? e->port : 0;
		send_reply(fd, 0, NULL, 0);
		return;
	}
	case MACHD_PEEK: { // name: how many messages wait on the port or set
		struct entry *e = by_name(t, a[0]);
		uint32_t n = e && (e->rights & (RIGHT_RECEIVE | RIGHT_PORT_SET)) ? (uint32_t)queued(e->port) : 0;
		send_reply(fd, e ? 0 : MACHD_KERN_INVALID_NAME, &n, 4);
		return;
	}
	case MACHD_RECV: { // name, max size, timeout ms (-1 forever), trailer elements
		struct entry *e = by_name(t, a[0]);
		if (!e || !(e->rights & (RIGHT_RECEIVE | RIGHT_PORT_SET))) {
			send_reply(fd, MACHD_RCV_INVALID_NAME, NULL, 0);
			return;
		}
		int from = ready_port(e->port);
		if (from) {
			static uint8_t buf[MACHD_MAX_MSG];
			int big;
			uint32_t local = from == e->port ? a[0] : member_name(t, from);
			uint32_t n = deliver(t, &ports[from], local, buf, a[1], a[3], &big);
			if (big)
				send_reply(fd, MACHD_RCV_TOO_LARGE, &n, 4);
			else
				send_reply(fd, 0, buf, n);
			return;
		}
		if ((int32_t)a[2] == 0) {
			send_reply(fd, MACHD_RCV_TIMED_OUT, NULL, 0);
			return;
		}
		if (nwaiters == MAX_CONNS) {
			send_reply(fd, MACHD_KERN_RESOURCE_SHORTAGE, NULL, 0);
			return;
		}
		waiters[nwaiters++] = (struct waiter){ fd, ti, a[0], a[1], a[3],
		                                       (int32_t)a[2] < 0 ? 0 : now_ms() + (uint64_t)(int32_t)a[2] };
		return;
	}
	}
	send_reply(fd, MACHD_KERN_INVALID_ARGUMENT, NULL, 0);
}

static int read_full(int fd, void *buf, size_t n)
{
	uint8_t *p = buf;

	while (n) {
		ssize_t r = read(fd, p, n);
		if (r <= 0)
			return -1;
		p += r;
		n -= (size_t)r;
	}
	return 0;
}

static void drop_conn(int fd, struct pollfd *pfds, int *npfds)
{
	for (int i = 0; i < nwaiters; i++)
		if (waiters[i].conn == fd)
			waiters[i--] = waiters[--nwaiters];
	for (int i = 0; i < *npfds; i++)
		if (pfds[i].fd == fd) {
			pfds[i] = pfds[--*npfds];
			break;
		}
	conn_task[fd] = -1;
	close(fd);
}

void machd_path(char *buf, size_t size)
{
	const char *dir = getenv("XDG_RUNTIME_DIR");

	if (dir)
		snprintf(buf, size, "%s/pdlinux-machd.sock", dir);
	else
		snprintf(buf, size, "/tmp/pdlinux-machd-%d.sock", (int)getuid());
}

// the broker's loop; it exits once it has had clients and the last one is gone
int machd_main(const char *given)
{
	char path[256];
	struct sockaddr_un sa = { .sun_family = AF_UNIX };
	static struct pollfd pfds[MAX_CONNS];
	static uint8_t payload[MACHD_MAX_MSG + 64];
	int npfds = 0, had_clients = 0;

	signal(SIGPIPE, SIG_IGN);
	for (int i = 0; i < MAX_CONNS; i++)
		conn_task[i] = -1;
	if (given)
		snprintf(path, sizeof(path), "%s", given);
	else
		machd_path(path, sizeof(path));
	snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", path);
	int ls = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	unlink(path);
	if (ls < 0 || bind(ls, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(ls, 64) != 0) {
		perror("pdlinux-machd");
		return 1;
	}
	chmod(path, 0600);
	pfds[npfds++] = (struct pollfd){ ls, POLLIN, 0 };
	for (;;) {
		int timeout = -1;
		uint64_t now = now_ms();
		for (int i = 0; i < nwaiters; i++)
			if (waiters[i].deadline) {
				int left = waiters[i].deadline > now ? (int)(waiters[i].deadline - now) : 0;
				if (timeout < 0 || left < timeout)
					timeout = left;
			}
		if (had_clients && npfds == 1)
			break;
		poll(pfds, (nfds_t)npfds, timeout);
		now = now_ms();
		for (int i = 0; i < nwaiters; i++)
			if (waiters[i].deadline && waiters[i].deadline <= now) {
				send_reply(waiters[i].conn, MACHD_RCV_TIMED_OUT, NULL, 0);
				waiters[i--] = waiters[--nwaiters];
			}
		for (int i = 0; i < npfds; i++) {
			if (!pfds[i].revents)
				continue;
			int fd = pfds[i].fd;
			if (fd == ls) {
				int c = accept4(ls, NULL, NULL, SOCK_CLOEXEC);
				if (c >= 0 && c < MAX_CONNS && npfds < MAX_CONNS) {
					pfds[npfds++] = (struct pollfd){ c, POLLIN, 0 };
					had_clients = 1;
				} else if (c >= 0)
					close(c);
				continue;
			}
			struct machd_request rq;
			if (read_full(fd, &rq, sizeof(rq)) != 0 || rq.len > sizeof(payload) || read_full(fd, payload, rq.len) != 0) {
				drop_conn(fd, pfds, &npfds);
				i--;
				continue;
			}
			handle(fd, &rq, payload);
		}
	}
	unlink(path);
	return 0;
}
