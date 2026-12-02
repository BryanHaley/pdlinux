// machd.c - the Mach IPC broker every pdlinux process talks to: tasks, port names and rights, message queues,
// blocking receives and special ports, kept the way the kernel keeps them, over a Unix socket
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/resource.h>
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

#define RIGHT_SEND 1
#define RIGHT_RECEIVE 2
#define RIGHT_SEND_ONCE 4
#define RIGHT_PORT_SET 8

struct msg {
	struct msg *next;
	uint32_t len;
	uint8_t data[]; // the wire form, with port fields holding port ids and the right each carries
};

enum { RECEIVE_DEAD = -1, RECEIVE_IN_TRANSIT = -2 };

struct port {
	int used, receiver; // task that owns the receive right, or one of the states above
	int is_set;
	int *sets;
	int nsets, sets_cap;
	int notify_dead; // a port that gets a dead name notification when this one loses its receiver, 0 for none
	int dead_task; // the task that asked for it: it hears of the name going away first
	int notify_nosenders, notify_destroyed; // ports for no-senders and port-destroyed notifications, 0 for none
	int nsend, mscount; // send rights alive, in names and in queued messages, and how many were ever made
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
	int registered[3]; // mach_ports_register: ports a task and its children can look up
};

struct waiter {
	int conn, task;
	uint32_t name, max, trailer;
	uint64_t deadline; // 0 forever
};

static struct task tasks[MAX_TASKS];
static struct port ports[MAX_PORTS];
// the descriptor a memory entry of the GPU kind keeps, for whoever maps it
static int memfds[MAX_PORTS];
static char has_memfd[MAX_PORTS];
static struct waiter *waiters;
static int nwaiters, waiters_cap;
static int root_task;
static int btrace; // PDLINUX_MACHD_TRACE: sends and receives, one line each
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
	fprintf(stderr, "machd: out of ports\n");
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
	fprintf(stderr, "machd: pid %d is out of port names\n", t->dpid);
	return NULL;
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

// a right made here rather than carried by a message: a send right counts as one more
static uint32_t insert_new(struct task *t, int port, int disposition)
{
	uint32_t name = insert(t, port, disposition);

	if (name && disposition == MACHD_PORT_SEND)
		ports[port].nsend++;
	return name;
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
		ports[port].nsend++; // the copy travels with the message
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
		ports[port].nsend++;
		ports[port].mscount++;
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
		ports[port].receiver = RECEIVE_IN_TRANSIT;
		ports[port].nsets = 0;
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
			} else {
				if (type == 2) {
					uint32_t *names = (uint32_t *)(o->msg + o->msg_size + *(uint64_t *)d);
					for (uint32_t k = 0; k < *(uint32_t *)(d + 12); k++)
						names[k] = names[k] ? insert(t, (int)names[k], d[10]) : 0;
				}
				d += 16;
			}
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

static int set_index(const struct port *p, int set)
{
	for (int i = 0; i < p->nsets; i++)
		if (p->sets[i] == set)
			return i;
	return -1;
}

static int in_set(int port, int set)
{
	return set_index(&ports[port], set) >= 0;
}

static void remove_set(struct port *p, int set)
{
	int i = set_index(p, set);
	if (i < 0)
		return;
	p->nsets--;
	memmove(&p->sets[i], &p->sets[i + 1], (size_t)(p->nsets - i) * sizeof(*p->sets));
}

// where a receive on this port or set finds its next message, 0 when nothing is queued
static int ready_port(int port)
{
	if (!ports[port].is_set)
		return ports[port].head ? port : 0;
	for (int i = 1; i < MAX_PORTS; i++)
		if (ports[i].used && in_set(i, port) && ports[i].head)
			return i;
	return 0;
}

static int queued(int port)
{
	int n = 0;

	if (!ports[port].is_set)
		return ports[port].qlen;
	for (int i = 1; i < MAX_PORTS; i++)
		if (ports[i].used && in_set(i, port))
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
		if (btrace && (!e || e->port != port_id))
			fprintf(stderr, "machd: waiter pid %d name %x (port %d) not for port %d\n", t->dpid, w->name, e ? e->port : -1, port_id);
		if (!e || !ports[port_id].head || (e->port != port_id && !(ports[e->port].is_set && in_set(port_id, e->port))))
			continue;
		static uint8_t buf[MACHD_MAX_WIRE];
		int big;
		uint32_t local = e->port == port_id ? w->name : member_name(t, port_id);
		uint32_t n = deliver(t, &ports[port_id], local, buf, w->max, w->trailer, &big);
		if (btrace)
			fprintf(stderr, "machd: woke pid %d on port %d: %s %u bytes\n", t->dpid, port_id, big ? "too large," : "", n);
		if (big)
			send_reply(w->conn, MACHD_RCV_TOO_LARGE, &n, 4);
		else
			send_reply(w->conn, 0, buf, n);
		waiters[i] = waiters[--nwaiters];
		i--;
	}
}

// a notification the kernel would queue on a port: the header with the given id and a body after it
static void queue_msg(int dest, int32_t id, const void *body, uint32_t blen, int complex)
{
	uint32_t len = (uint32_t)(sizeof(struct machd_wire) + sizeof(struct header) + blen);
	struct msg *m = calloc(1, sizeof(*m) + len);

	if (!m)
		return;
	m->len = len;
	struct machd_wire *w = (struct machd_wire *)m->data;
	struct header *h = (struct header *)w->msg;
	w->msg_size = (uint32_t)sizeof(struct header) + blen;
	w->dest_disp = MACHD_PORT_SEND_ONCE;
	h->bits = complex ? 0x80000000u : 0;
	h->size = w->msg_size;
	h->remote = (uint32_t)dest;
	h->id = id;
	if (blen)
		memcpy(w->msg + sizeof(struct header), body, blen);
	struct port *p = &ports[dest];
	if (p->tail)
		p->tail->next = m;
	else
		p->head = m;
	p->tail = m;
	p->qlen++;
	wake_waiters(dest);
}

static int live_port(int port)
{
	return port > 0 && port < MAX_PORTS && ports[port].used && ports[port].receiver >= 0;
}

// MACH_NOTIFY_NO_SENDERS: the last send right is gone, the body carries the make-send count
static void send_dropped(int port)
{
	struct port *p = &ports[port];

	if (p->nsend > 0)
		return;
	p->nsend = 0;
	// a memory entry with no receive right and no send right left has no one to map it: its memory goes now
	if (p->receiver < 0 && port < MAX_PORTS) {
		char path[96];

		machd_entry_unlink((uint32_t)getpid(), (uint32_t)port);
		if (has_memfd[port]) {
			close(memfds[port]);
			has_memfd[port] = 0;
		}
	}
	if (p->receiver < 0 || !p->notify_nosenders)
		return;
	int n = p->notify_nosenders;
	p->notify_nosenders = 0;
	if (!live_port(n))
		return;
	uint8_t body[12] = { 0, 0, 0, 0, 1, 0, 0, 0 };
	memcpy(body + 8, &p->mscount, 4);
	if (btrace)
		fprintf(stderr, "machd: no senders of port %d to port %d, make-send count %d\n", port, n, p->mscount);
	queue_msg(n, 70, body, sizeof(body), 0);
}

static void unref_sends(int port, int n)
{
	if (port <= 0 || n <= 0)
		return;
	ports[port].nsend -= n;
	send_dropped(port);
}

// MACH_NOTIFY_SEND_ONCE: a send-once right was destroyed without being used, the port it points at is told
static void send_once_dropped(int port)
{
	if (!live_port(port))
		return;
	if (btrace)
		fprintf(stderr, "machd: send-once right to port %d destroyed\n", port);
	queue_msg(port, 71, NULL, 0, 0);
}

// MACH_NOTIFY_PORT_DELETED: the task that asked for a dead name notification dropped its name before the port died
static void name_deleted(int ti, int port, uint32_t name)
{
	struct port *p = &ports[port];

	if (!p->notify_dead || p->dead_task != ti || p->receiver < 0)
		return;
	int n = p->notify_dead;
	p->notify_dead = 0;
	if (!live_port(n))
		return;
	uint8_t body[12] = { 0, 0, 0, 0, 1, 0, 0, 0 };
	memcpy(body + 8, &name, 4);
	queue_msg(n, 65, body, sizeof(body), 0);
}

static void free_queue(struct port *p);
static void send_dead_name(int dead);

static void drop_receive_in_transit(int port)
{
	struct port *p = &ports[port];

	if (p->receiver != RECEIVE_IN_TRANSIT)
		return;
	p->receiver = RECEIVE_DEAD;
	if (p->notify_dead)
		send_dead_name(port);
	free_queue(p);
}

// the rights a message that is thrown away was carrying
static void drop_msg_rights(const struct msg *m)
{
	const struct machd_wire *w = (const struct machd_wire *)m->data;
	const struct header *h = (const struct header *)w->msg;

	if (h->local > 0 && h->local < MAX_PORTS) {
		if (w->reply_disp == MACHD_PORT_SEND)
			unref_sends((int)h->local, 1);
		else if (w->reply_disp == MACHD_PORT_SEND_ONCE)
			send_once_dropped((int)h->local);
	}
	if (h->bits & 0x80000000u) {
		const uint8_t *d = w->msg + sizeof(struct header) + 4;
		uint32_t count = *(const uint32_t *)(w->msg + sizeof(struct header));
		for (uint32_t i = 0; i < count; i++) {
			if (d[11] == 0) {
				uint32_t id = *(const uint32_t *)d;
				if (id > 0 && id < MAX_PORTS) {
					if (d[10] == MACHD_PORT_SEND)
						unref_sends((int)id, 1);
					else if (d[10] == MACHD_PORT_SEND_ONCE)
						send_once_dropped((int)id);
					else if (d[10] == MACHD_PORT_RECEIVE)
						drop_receive_in_transit((int)id);
				}
				d += 12;
			} else
				d += 16;
		}
	}
}

static void free_queue(struct port *p)
{
	while (p->head) {
		struct msg *m = p->head;
		p->head = m->next;
		p->qlen--;
		drop_msg_rights(m);
		free(m);
	}
	p->tail = NULL;
	p->qlen = 0;
}

// a MIG call on another task's task port: the broker answers for the kernel. The calls launchd makes on its jobs'
// task ports (exception ports, special ports, policies) succeed without effect here; anything else is MIG_BAD_ID.
// The reply goes to the request's reply port the way a kernel reply would: header, NDR record, return code
static int32_t kobject_reply(struct task *t, struct machd_wire *w, int dest)
{
	struct header *h = (struct header *)w->msg;
	int rresult = 0;
	uint32_t disp = h->bits >> 8 & 0x1f;

	(void)dest;
	if (!h->local || !disp)
		return 0;
	int reply = take(t, h->local, (int)disp, &rresult);
	if (!reply || ports[reply].receiver < 0)
		return 0;
	int32_t id = h->id;
	// task.defs 3400s: set exception ports, set special port, policy, info calls, suspend and resume
	int ok = (id >= 3400 && id < 3500) || (id >= 3600 && id < 3700) || (id >= 2400 && id < 2500);
	struct {
		struct machd_wire w;
		struct header h;
		uint8_t ndr[8];
		int32_t ret;
	} r;
	memset(&r, 0, sizeof(r));
	r.w.msg_size = sizeof(struct header) + 12;
	r.w.sender_pid = 0;
	r.w.dest_disp = (uint8_t)rresult;
	r.h.bits = 0;
	r.h.size = r.w.msg_size;
	r.h.remote = (uint32_t)reply;
	r.h.local = 0;
	r.h.id = id + 100;
	r.ndr[4] = 1; // NDR int representation: little endian
	r.ret = ok ? 0 : -303; // KERN_SUCCESS or MIG_BAD_ID
	struct msg *m = malloc(sizeof(*m) + sizeof(r));
	if (!m)
		return 0;
	m->next = NULL;
	m->len = sizeof(r);
	memcpy(m->data, &r, sizeof(r));
	struct port *p = &ports[reply];
	if (p->tail)
		p->tail->next = m;
	else
		p->head = m;
	p->tail = m;
	p->qlen++;
	wake_waiters(reply);
	return 0;
}

// whether take would succeed, without taking anything
static int can_take(struct task *t, uint32_t name, int disp)
{
	struct entry *e = by_name(t, name);

	if (!e)
		return 0;
	switch (disp) {
	case 19: case 17:
		return (e->rights & RIGHT_SEND) != 0;
	case 20: case 21: case 16:
		return (e->rights & RIGHT_RECEIVE) != 0;
	case 18:
		return (e->rights & RIGHT_SEND_ONCE) != 0;
	}
	return 0;
}

static int32_t do_send(struct task *t, struct machd_wire *w, uint32_t len)
{
	struct header *h = (struct header *)w->msg;
	int dresult = 0, rresult = 0;

	// the sizes and descriptors come from the guest: they have to fit the request before anything reads them
	if (len < sizeof(*w) || w->msg_size < sizeof(struct header) || w->msg_size > MACHD_MAX_MSG || w->ool_size > MACHD_MAX_OOL ||
	    len - sizeof(*w) != (uint64_t)w->msg_size + w->ool_size)
		return MACHD_SEND_NO_BUFFER;
	if (!machd_msg_fits(w->msg, w->msg_size, w->ool_size))
		return MACHD_SEND_INVALID_TYPE;
	// both rights are checked before either is taken, so a refused send leaves them as they were
	if (!can_take(t, h->remote, (int)(h->bits & 0x1f))) {
		if (btrace)
			fprintf(stderr, "machd: pid %d send id %d refused at name %x disposition %u\n",
			        t->dpid, h->id, h->remote, h->bits & 0x1f);
		return MACHD_SEND_INVALID_DEST;
	}
	if (h->local && (h->bits >> 8 & 0x1f) && !can_take(t, h->local, (int)(h->bits >> 8 & 0x1f)))
		return MACHD_SEND_INVALID_REPLY;
	int dest = take(t, h->remote, (int)(h->bits & 0x1f), &dresult);

	if (!dest)
		return MACHD_SEND_INVALID_DEST;
	if (ports[dest].kobject) {
		int32_t kr = kobject_reply(t, w, dest);
		if (dresult == MACHD_PORT_SEND)
			unref_sends(dest, 1);
		return kr;
	}
	// a receive right carried by a queued message can still have messages sent to it
	if (ports[dest].receiver == RECEIVE_DEAD) {
		if (btrace)
			fprintf(stderr, "machd: pid %d send id %d refused at port %d with no receiver\n",
			        t->dpid, h->id, dest);
		if (dresult == MACHD_PORT_SEND)
			unref_sends(dest, 1);
		return MACHD_SEND_INVALID_DEST;
	}
	int reply = 0;
	if (h->local && (h->bits >> 8 & 0x1f)) {
		reply = take(t, h->local, (int)(h->bits >> 8 & 0x1f), &rresult);
		if (!reply) {
			// the same name named twice, its right gone with the first
			if (dresult == MACHD_PORT_SEND)
				unref_sends(dest, 1);
			return MACHD_SEND_INVALID_REPLY;
		}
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
			} else if (type == 2) {
				// the names sit in the out-of-line area; each becomes a port id, the right as for a single port
				uint32_t *names = (uint32_t *)(w->msg + w->msg_size + *(uint64_t *)d);
				int res = 0;
				for (uint32_t k = 0; k < *(uint32_t *)(d + 12); k++)
					names[k] = names[k] ? (uint32_t)take(t, names[k], d[10], &res) : 0;
				if (res)
					d[10] = (uint8_t)res;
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
	if (btrace)
		fprintf(stderr, "machd: send id %d from pid %d to port %d (receiver pid %d, set %d), queue %d\n", h->id, t->dpid,
		        dest, ports[dest].receiver >= 0 && ports[dest].receiver < MAX_TASKS ? tasks[ports[dest].receiver].dpid : -1,
		        p->nsets ? p->sets[0] : 0, p->qlen + 1);
	if (p->tail)
		p->tail->next = m;
	else
		p->head = m;
	p->tail = m;
	p->qlen++;
	wake_waiters(dest);
	// the destination right is used up by the send
	if (dresult == MACHD_PORT_SEND)
		unref_sends(dest, 1);
	return 0;
}

// the kernel's dead name notification for a port, queued on the port that asked for it: id 72, the name the
// receiving task holds for the dead port
static void send_dead_name(int dead)
{
	int dest = ports[dead].notify_dead;

	ports[dead].notify_dead = 0;
	if (dest <= 0 || !ports[dest].used || ports[dest].receiver < 0)
		return;
	struct entry *e = by_port(&tasks[ports[dest].receiver], dead);
	if (btrace)
		fprintf(stderr, "machd: dead name of port %d to port %d (pid %d), name %x\n", dead, dest,
		        tasks[ports[dest].receiver].dpid, e ? e->name : 0);
	uint8_t body[12] = { 0, 0, 0, 0, 1, 0, 0, 0 };
	uint32_t name = e ? e->name : 0;
	memcpy(body + 8, &name, 4);
	queue_msg(dest, 72, body, sizeof(body), 0); // MACH_NOTIFY_DEAD_NAME
}

// special and registered port slots each hold a send right: it counts, and goes when the slot changes
static void slot_set(int *slot, int port)
{
	int old = *slot;

	*slot = port;
	if (port > 0)
		ports[port].nsend++;
	if (old > 0)
		unref_sends(old, 1);
}

static int dying_task; // the task whose rights are being torn down, 0 for none

static void destroy_receive(struct task *t, struct entry *e)
{
	struct port *p = &ports[e->port];
	int nd = p->notify_destroyed;

	// MACH_NOTIFY_PORT_DESTROYED: the receive right is handed over instead of dying, the queue stays with it
	if (p->receiver != -1 && nd && live_port(nd) && ports[nd].receiver != dying_task) {
		struct {
			uint32_t count, name, pad1;
			uint16_t pad2;
			uint8_t disposition, type;
		} __attribute__((packed)) body = { 1, (uint32_t)e->port, 0, 0, MACHD_PORT_RECEIVE, 0 };
		p->notify_destroyed = 0;
		p->receiver = RECEIVE_IN_TRANSIT;
		p->nsets = 0;
		e->rights &= ~RIGHT_RECEIVE;
		if (!e->rights)
			e->port = 0;
		queue_msg(nd, 69, &body, sizeof(body), 1);
		return;
	}
	p->notify_destroyed = 0;
	if (p->receiver != -1 && p->notify_dead)
		send_dead_name(e->port);
	// a thread blocked in a receive on this port is told it died, as the kernel does
	for (int i = 0; i < nwaiters; i++) {
		struct entry *we = waiters[i].task == dying_task ? NULL : by_name(&tasks[waiters[i].task], waiters[i].name);

		if (we && we->port == e->port) {
			send_reply(waiters[i].conn, MACHD_RCV_PORT_DIED, NULL, 0);
			waiters[i--] = waiters[--nwaiters];
		}
	}
	p->receiver = RECEIVE_DEAD;
	free_queue(p);
	e->rights &= ~RIGHT_RECEIVE;
	if (!e->rights)
		e->port = 0;
	(void)t;
}

// the task each connection is attached to, by descriptor number, grown as descriptors appear
static int *conn_task;
static int conn_cap;

static int conn_grow(int fd)
{
	if (fd < conn_cap)
		return 0;
	int cap = (fd + 256) & ~255;
	int *p = realloc(conn_task, (size_t)cap * sizeof(*p));
	if (!p)
		return -1;
	for (int i = conn_cap; i < cap; i++)
		p[i] = -1;
	conn_task = p;
	conn_cap = cap;
	return 0;
}

// a process that has gone takes its receive rights with it, and the ports nothing names any more are freed for reuse
static void mark_msg_ports(const struct msg *m, uint8_t *mark)
{
	const struct machd_wire *w = (const struct machd_wire *)m->data;
	const struct header *h = (const struct header *)w->msg;

	if (h->local > 0 && h->local < MAX_PORTS)
		mark[h->local] = 1;
	if (h->bits & 0x80000000u) {
		const uint8_t *d = w->msg + sizeof(struct header) + 4;
		uint32_t count = *(const uint32_t *)(w->msg + sizeof(struct header));
		for (uint32_t i = 0; i < count; i++) {
			if (d[11] == 0) {
				uint32_t id = *(const uint32_t *)d;
				if (id > 0 && id < MAX_PORTS)
					mark[id] = 1;
				d += 12;
			} else {
				if (d[11] == 2) {
					const uint32_t *ids = (const uint32_t *)(w->msg + w->msg_size + *(const uint64_t *)d);
					for (uint32_t k = 0; k < *(const uint32_t *)(d + 12); k++)
						if (ids[k] > 0 && ids[k] < MAX_PORTS)
							mark[ids[k]] = 1;
				}
				d += 16;
			}
		}
	}
}

static void collect_ports(void)
{
	static uint8_t mark[MAX_PORTS];

	memset(mark, 0, sizeof(mark));
	for (int i = 1; i < MAX_TASKS; i++) {
		struct task *t = &tasks[i];
		if (!t->used)
			continue;
		for (int n = 0; n < MAX_NAMES; n++)
			if (t->names[n].port > 0 && t->names[n].port < MAX_PORTS)
				mark[t->names[n].port] = 1;
		for (int w = 0; w < 8; w++) {
			if (t->special[w] > 0 && t->special[w] < MAX_PORTS)
				mark[t->special[w]] = 1;
			if (t->child_special[w] > 0 && t->child_special[w] < MAX_PORTS)
				mark[t->child_special[w]] = 1;
		}
		if (t->task_port > 0 && t->task_port < MAX_PORTS)
			mark[t->task_port] = 1;
		for (int w = 0; w < 3; w++)
			if (t->registered[w] > 0 && t->registered[w] < MAX_PORTS)
				mark[t->registered[w]] = 1;
	}
	for (int p = 1; p < MAX_PORTS; p++)
		if (ports[p].used)
			for (const struct msg *m = ports[p].head; m; m = m->next)
				mark_msg_ports(m, mark);
	int live = 0, freed = 0;
	for (int p = 1; p < MAX_PORTS; p++)
		if (ports[p].used && !mark[p]) {
			freed++;
			// the memory of a memory entry lives as long as its port
			char path[96];
			machd_entry_unlink((uint32_t)getpid(), (uint32_t)p);
			if (has_memfd[p]) {
				close(memfds[p]);
				has_memfd[p] = 0;
			}
			free_queue(&ports[p]);
			if (ports[p].is_set)
				for (int q = 1; q < MAX_PORTS; q++)
					if (ports[q].used)
						remove_set(&ports[q], p);
			free(ports[p].sets);
			ports[p].used = 0;
		} else if (ports[p].used)
			live++;
	if (btrace)
		fprintf(stderr, "machd: freed %d ports, %d left\n", freed, live);
}

static void release_task(int ti)
{
	struct task *t = &tasks[ti];

	dying_task = ti;
	for (int n = 0; n < MAX_NAMES; n++)
		if (t->names[n].port && (t->names[n].rights & RIGHT_RECEIVE))
			destroy_receive(t, &t->names[n]);
	dying_task = 0;
	// what the task still held: send rights end, send-once rights are destroyed
	for (int n = 0; n < MAX_NAMES; n++) {
		struct entry *e = &t->names[n];
		if (!e->port)
			continue;
		if (e->rights & RIGHT_SEND)
			unref_sends(e->port, e->send_refs);
		if (e->rights & RIGHT_SEND_ONCE)
			send_once_dropped(e->port);
	}
	for (int w = 0; w < 8; w++) {
		slot_set(&t->special[w], 0);
		slot_set(&t->child_special[w], 0);
	}
	for (int w = 0; w < 3; w++)
		slot_set(&t->registered[w], 0);
	for (int n = 0; n < nwaiters; n++)
		if (waiters[n].task == ti)
			waiters[n--] = waiters[--nwaiters];
	memset(t, 0, sizeof(*t));
}

// a process that has ended but whose parent has not collected it still answers kill(pid, 0): it is gone when it
// is a zombie with no thread left (a zombie leader with threads running is still the process)
static int process_gone(int pid)
{
	char path[64], line[512];
	FILE *f;

	if (kill(pid, 0) != 0)
		return errno == ESRCH;
	snprintf(path, sizeof(path), "/proc/%d/stat", pid);
	if (!(f = fopen(path, "r")))
		return errno == ENOENT;
	char *r = fgets(line, sizeof(line), f);
	fclose(f);
	char *p = r ? strrchr(line, ')') : NULL;
	if (!p || (p[2] != 'Z' && p[2] != 'X'))
		return 0;
	snprintf(path, sizeof(path), "/proc/%d/task", pid);
	DIR *d = opendir(path);
	int threads = 0;
	struct dirent *e;

	while (d && (e = readdir(d)))
		threads += e->d_name[0] != '.';
	if (d)
		closedir(d);
	return threads <= 1;
}

// tasks whose process is gone and that no connection is attached to; an exec briefly has no connection
// but the process is still there, so only a vanished process counts
static void reap_tasks(void)
{
	int released = 0;

	for (int i = 1; i < MAX_TASKS; i++) {
		if (!tasks[i].used || i == root_task || tasks[i].pid <= 0)
			continue;
		int attached = 0;
		for (int c = 0; c < conn_cap && !attached; c++)
			attached = conn_task[c] == i;
		if (attached || !process_gone(tasks[i].pid))
			continue;
		release_task(i);
		released = 1;
	}
	if (released)
		collect_ports();
}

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
			for (int w = 0; w < 8; w++)
				slot_set(&tasks[i].special[w], tasks[parent].special[w]);
			for (int w = 0; w < 3; w++)
				slot_set(&tasks[i].registered[w], tasks[parent].registered[w]);
			for (int w = 0; w < 8; w++)
				if (tasks[parent].child_special[w]) {
					// -1 is a snapshot of an empty slot
					slot_set(&tasks[i].special[w], tasks[parent].child_special[w] > 0 ? tasks[parent].child_special[w] : 0);
					slot_set(&tasks[parent].child_special[w], 0);
				}
		}
		else if (root_task && root_task != i && tasks[root_task].used) {
			for (int w = 0; w < 8; w++)
				slot_set(&tasks[i].special[w], tasks[root_task].special[w]);
			if (root_bootstrap && ports[root_bootstrap].receiver >= 0)
				slot_set(&tasks[i].special[4], root_bootstrap);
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
			ports[port].nsend = 1;
			ports[port].mscount = 1;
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
		ports[e->port].nsend++;
		ports[e->port].mscount++;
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
			int port = e->port, old = e->send_refs;
			uint32_t name = e->name;
			e->send_refs += delta;
			if (e->send_refs <= 0) {
				e->send_refs = 0;
				e->rights &= ~RIGHT_SEND;
			} else
				e->rights |= RIGHT_SEND;
			if (!e->rights)
				e->port = 0;
			ports[port].nsend += e->send_refs - old;
			if (!(e->rights & RIGHT_SEND) && old > 0)
				name_deleted(ti, port, name);
			if (e->send_refs < old)
				send_dropped(port);
		} else if (a[1] == 2 && delta < 0) {
			int port = e->port;
			e->port = 0;
			send_once_dropped(port);
		}
		send_reply(fd, 0, NULL, 0);
		return;
	}
	case MACHD_DEALLOC: { // a send or send-once right
		struct entry *e = by_name(t, a[0]);
		if (!e) {
			send_reply(fd, MACHD_KERN_INVALID_NAME, NULL, 0);
			return;
		}
		if (e->rights & RIGHT_SEND_ONCE) {
			int port = e->port;
			e->port = 0;
			send_once_dropped(port);
		} else if (e->rights & RIGHT_SEND) {
			int port = e->port;
			uint32_t name = e->name;
			if (--e->send_refs <= 0) {
				e->rights &= ~RIGHT_SEND;
				if (!e->rights)
					e->port = 0;
				name_deleted(ti, port, name);
			}
			ports[port].nsend--;
			send_dropped(port);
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
		ports[e->port].nsend += (int)a[1];
		if (e->send_refs <= 0)
			e->rights &= ~RIGHT_SEND;
		destroy_receive(t, e);
		send_reply(fd, 0, NULL, 0);
		return;
	}
	case MACHD_SET_REGISTERED: { // up to three names, 0 for none: the ports mach_ports_lookup gives back
		for (int w = 0; w < 3; w++) {
			struct entry *e = a[w] ? by_name(t, a[w]) : NULL;
			slot_set(&t->registered[w], e ? e->port : 0);
		}
		send_reply(fd, 0, NULL, 0);
		return;
	}
	case MACHD_GET_REGISTERED: { // send rights to the registered ports, in this task's names
		uint32_t names[3];
		for (int w = 0; w < 3; w++)
			names[w] = t->registered[w] ? insert_new(t, t->registered[w], MACHD_PORT_SEND) : 0;
		send_reply(fd, 0, names, sizeof(names));
		return;
	}
	case MACHD_REQUEST_NOTIFY: { // name, id, sync, notify name (0 cancels), disposition: the previous notify port, as a name
		struct entry *e = by_name(t, a[0]);
		struct entry *n = a[3] ? by_name(t, a[3]) : NULL;
		int np = 0, *slot, previous;
		uint32_t prev = 0;
		if (!e || !e->port) {
			send_reply(fd, MACHD_KERN_INVALID_NAME, NULL, 0);
			return;
		}
		if (a[3] && (!n || !(n->rights & (RIGHT_RECEIVE | RIGHT_SEND | RIGHT_SEND_ONCE)))) {
			send_reply(fd, MACHD_KERN_INVALID_ARGUMENT, NULL, 0);
			return;
		}
		struct port *pp = &ports[e->port];
		// MACH_NOTIFY_SEND_POSSIBLE: queues here never fill up, so there is nothing to tell
		if (a[1] == 66) {
			send_reply(fd, 0, &prev, 4);
			return;
		}
		switch (a[1]) {
		case 72: slot = &pp->notify_dead; break; // MACH_NOTIFY_DEAD_NAME
		case 70: slot = &pp->notify_nosenders; break; // MACH_NOTIFY_NO_SENDERS
		case 69: slot = &pp->notify_destroyed; break; // MACH_NOTIFY_PORT_DESTROYED
		default:
			send_reply(fd, 18, NULL, 0); // KERN_INVALID_VALUE: the others are only ever sent
			return;
		}
		if (a[1] != 72 && !(e->rights & RIGHT_RECEIVE)) {
			send_reply(fd, MACHD_KERN_INVALID_RIGHT, NULL, 0);
			return;
		}
		if (n) {
			np = n->port;
			// a send-once right handed over is used up
			if (a[4] == 18 && (n->rights & RIGHT_SEND_ONCE)) {
				n->rights &= ~RIGHT_SEND_ONCE;
				if (!n->rights)
					n->port = 0;
			}
		}
		previous = *slot;
		*slot = np;
		if (a[1] == 72)
			pp->dead_task = ti;
		if (btrace)
			fprintf(stderr, "machd: pid %d asks for notification %d of port %d on port %d\n", t->dpid, (int)a[1], e->port, np);
		if (a[1] == 72 && np && pp->receiver == RECEIVE_DEAD)
			send_dead_name(e->port); // a port already dead answers at once, one in a message is not dead
		else if (a[1] == 70 && np && pp->nsend <= 0 && (int)a[2] <= pp->mscount)
			send_dropped(e->port);
		if (previous)
			prev = insert(t, previous, MACHD_PORT_SEND_ONCE);
		send_reply(fd, 0, &prev, 4);
		return;
	}
	case MACHD_PORT_ID: { // name: the broker's number for the port, the same in every task that names it
		struct entry *e = by_name(t, a[0]);
		uint32_t id = e ? (uint32_t)e->port : 0;
		send_reply(fd, e ? 0 : MACHD_KERN_INVALID_NAME, &id, 4);
		return;
	}
	case MACHD_MEMFD_PUT: { // name: the descriptor of this entry's memory follows as a byte carrying it
		struct entry *e = by_name(t, a[0]);
		char c, ctl[CMSG_SPACE(sizeof(int))];
		struct iovec v = { &c, 1 };
		struct msghdr m = { .msg_iov = &v, .msg_iovlen = 1, .msg_control = ctl, .msg_controllen = sizeof(ctl) };
		int got = -1;

		if (recvmsg(fd, &m, MSG_CMSG_CLOEXEC) == 1)
			for (struct cmsghdr *c2 = CMSG_FIRSTHDR(&m); c2; c2 = CMSG_NXTHDR(&m, c2))
				if (c2->cmsg_level == SOL_SOCKET && c2->cmsg_type == SCM_RIGHTS)
					memcpy(&got, CMSG_DATA(c2), sizeof(int));
		if (!e || got < 0 || e->port <= 0 || e->port >= MAX_PORTS || has_memfd[e->port]) {
			if (got >= 0)
				close(got);
			send_reply(fd, e ? MACHD_KERN_INVALID_ARGUMENT : MACHD_KERN_INVALID_NAME, NULL, 0);
			return;
		}
		memfds[e->port] = got;
		has_memfd[e->port] = 1;
		send_reply(fd, 0, NULL, 0);
		return;
	}
	case MACHD_MEMFD_GET: { // name: the descriptor goes back with the reply, an error when the entry has none
		struct entry *e = by_name(t, a[0]);
		struct machd_reply r = { 0, 0 };
		char ctl[CMSG_SPACE(sizeof(int))];
		struct iovec v = { &r, sizeof(r) };
		struct msghdr m = { .msg_iov = &v, .msg_iovlen = 1, .msg_control = ctl, .msg_controllen = sizeof(ctl) };

		if (!e || e->port <= 0 || e->port >= MAX_PORTS || !has_memfd[e->port]) {
			send_reply(fd, e ? MACHD_KERN_INVALID_ARGUMENT : MACHD_KERN_INVALID_NAME, NULL, 0);
			return;
		}
		memset(ctl, 0, sizeof(ctl));
		struct cmsghdr *c2 = CMSG_FIRSTHDR(&m);
		c2->cmsg_level = SOL_SOCKET;
		c2->cmsg_type = SCM_RIGHTS;
		c2->cmsg_len = CMSG_LEN(sizeof(int));
		memcpy(CMSG_DATA(c2), &memfds[e->port], sizeof(int));
		sendmsg(fd, &m, MSG_NOSIGNAL);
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
			name = insert_new(t, t->special[which], MACHD_PORT_SEND);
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
		slot_set(&t->special[which], e ? e->port : 0);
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
		if (btrace)
			fprintf(stderr, "machd: pid %d made port set %d (name %x)\n", t->dpid, port, e->name);
		send_reply(fd, 0, &e->name, 4);
		return;
	}
	case MACHD_MOVE_MEMBER: { // member, set, mode: 0 move (0 takes it out of every set), 1 insert, 2 extract
		struct entry *m = by_name(t, a[0]), *set = a[1] ? by_name(t, a[1]) : NULL;
		if (!m || !(m->rights & RIGHT_RECEIVE) || (a[1] && (!set || !(set->rights & RIGHT_PORT_SET)))) {
			if (btrace)
				fprintf(stderr, "machd: pid %d move %x into %x refused\n", t->dpid, a[0], a[1]);
			send_reply(fd, MACHD_KERN_INVALID_RIGHT, NULL, 0);
			return;
		}
		struct port *p = &ports[m->port];
		int sp = set ? set->port : 0;
		int nsets = a[2] == 0 ? 0 : p->nsets;
		if (sp && a[2] == 2) {
			remove_set(p, sp);
		} else if (sp && (a[2] == 0 || !in_set(m->port, sp))) {
			if (nsets == p->sets_cap) {
				int cap = p->sets_cap ? p->sets_cap * 2 : 4;
				int *sets = realloc(p->sets, (size_t)cap * sizeof(*sets));
				if (!sets) {
					send_reply(fd, MACHD_KERN_RESOURCE_SHORTAGE, NULL, 0);
					return;
				}
				p->sets = sets;
				p->sets_cap = cap;
			}
			p->sets[nsets] = sp;
			p->nsets = nsets + 1;
		} else if (a[2] == 0) {
			p->nsets = 0;
		}
		if (btrace)
			fprintf(stderr, "machd: pid %d moved port %d into set %d\n", t->dpid, m->port, sp);
		send_reply(fd, 0, NULL, 0);
		if (set && a[2] != 2)
			wake_waiters(m->port);
		return;
	}
	case MACHD_PID_TO_DARWIN: { // a Linux pid, e.g. a child just forked: its Darwin pid, reserved if new
		uint32_t d = (uint32_t)dpid_for((int)a[0], 0, 0);
		send_reply(fd, 0, &d, 4);
		return;
	}
	case MACHD_LIST_PIDS: { // the live processes, as pairs of Darwin pid and Linux pid
		uint32_t pairs[512];
		int n = 0;
		for (int d = 1; d < MAX_DPID && n < 256; d++)
			if (dpid_linux[d] > 0 && kill(dpid_linux[d], 0) == 0) {
				pairs[2 * n] = (uint32_t)d;
				pairs[2 * n + 1] = (uint32_t)dpid_linux[d];
				n++;
			}
		send_reply(fd, 0, pairs, (uint32_t)n * 8);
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
		uint32_t name = insert_new(t, t->task_port, MACHD_PORT_SEND);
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
	case MACHD_SET_MEMBERS: { // set name: the names of the receive rights in it
		struct entry *s = by_name(t, a[0]);
		uint32_t names[256];
		int n = 0;
		if (!s || !(s->rights & RIGHT_PORT_SET)) {
			send_reply(fd, MACHD_KERN_INVALID_RIGHT, NULL, 0);
			return;
		}
		for (int i = 0; i < MAX_NAMES && n < 256; i++)
			if (t->names[i].port && (t->names[i].rights & RIGHT_RECEIVE) && in_set(t->names[i].port, s->port))
				names[n++] = t->names[i].name;
		send_reply(fd, 0, names, (uint32_t)n * 4);
		return;
	}
	case MACHD_FORK_SNAPSHOT: // about to fork: the child gets the special ports as they are now, as a fork copies them
		for (int w = 0; w < 8; w++)
			if (!t->child_special[w])
				slot_set(&t->child_special[w], t->special[w] ? t->special[w] : -1);
		send_reply(fd, 0, NULL, 0);
		return;
	case MACHD_SET_CHILD_SPECIAL: { // which, name: given to the next child this task starts
		struct entry *e = a[1] ? by_name(t, a[1]) : NULL;
		if (a[0] >= 8) {
			send_reply(fd, MACHD_KERN_INVALID_ARGUMENT, NULL, 0);
			return;
		}
		slot_set(&t->child_special[a[0]], e ? e->port : 0);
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
		if (btrace)
			fprintf(stderr, "machd: recv by pid %d on port %d%s: %s\n", t->dpid, e->port, ports[e->port].is_set ? " (set)" : "",
			        from ? "ready" : "waits");
		if (from) {
			static uint8_t buf[MACHD_MAX_WIRE];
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
		if (nwaiters == waiters_cap) {
			struct waiter *nw = realloc(waiters, (size_t)(waiters_cap + 256) * sizeof(*nw));
			if (!nw) {
				send_reply(fd, MACHD_KERN_RESOURCE_SHORTAGE, NULL, 0);
				return;
			}
			waiters = nw;
			waiters_cap += 256;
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

// the broker's own log, beside its socket: how it started and why it ended
static char log_path[300];

static void log_end(const char *what, int sig)
{
	char line[200];
	int n = snprintf(line, sizeof(line), "pdlinux-machd %d: %s %d\n", (int)getpid(), what, sig);
	int fd = open(log_path, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0600);

	if (fd >= 0) {
		if (write(fd, line, (size_t)n) < 0)
			n = 0;
		close(fd);
	}
}

// the files of every memory entry still alive, for a broker on its way out
static void unlink_entries(void)
{
	char path[96];

	for (int p = 1; p < MAX_PORTS; p++)
		if (ports[p].used) {
			machd_entry_unlink((uint32_t)getpid(), (uint32_t)p);
		}
}

// the files a broker that is gone left behind: memory entries, shared memory and semaphores named for a process that no
// longer runs
static void sweep_entries(void)
{
	char prefix[48], path[300];
	struct dirent *e;
	DIR *dir = opendir("/dev/shm");

	if (!dir)
		return;
	snprintf(prefix, sizeof(prefix), "pdlinux.%u.", (unsigned)getuid());
	while ((e = readdir(dir))) {
		unsigned pid;
		char tail[16];
		struct stat st;

		if (strncmp(e->d_name, prefix, strlen(prefix)) == 0) {
			if (sscanf(e->d_name + strlen(prefix), "%u.%15s", &pid, tail) != 2 ||
			    (strncmp(tail, "me", 2) != 0 && strncmp(tail, "ps.", 3) != 0))
				continue;
		} else if (strncmp(e->d_name, "sem.pd.", 7) == 0) {
			// glibc's file for a semaphore; other users' are not this broker's to remove
			if (sscanf(e->d_name + 7, "%u.%15s", &pid, tail) != 2 || fstatat(dirfd(dir), e->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0 ||
			    st.st_uid != getuid())
				continue;
		} else
			continue;
		if (pid == 0 || pid == (unsigned)getpid())
			continue;
		if (kill((pid_t)pid, 0) == 0 || errno != ESRCH)
			continue;
		snprintf(path, sizeof(path), "/dev/shm/%s", e->d_name);
		unlink(path);
	}
	closedir(dir);
}

static void on_fatal(int sig)
{
	if (sig != SIGSEGV && sig != SIGBUS && sig != SIGILL && sig != SIGFPE)
		unlink_entries();
	log_end("killed by signal", sig);
	signal(sig, SIG_DFL);
	raise(sig);
}

// the broker's loop; it exits once it has had clients and the last one is gone
int machd_main(const char *given)
{
	char path[256];
	struct sockaddr_un sa = { .sun_family = AF_UNIX };
	struct pollfd *pfds = NULL;
	static uint8_t payload[MACHD_MAX_WIRE];
	int npfds = 0, pfds_cap = 0, had_clients = 0;
	uint64_t accept_resume = 0; // while the listener cannot accept, it is left out of the poll until then
	uint64_t last_reap = 0, idle_since = 0;

	signal(SIGPIPE, SIG_IGN);
	btrace = getenv("PDLINUX_MACHD_TRACE") != NULL;
	// every client thread is a descriptor here, and every GPU memory entry one more
	struct rlimit rl;
	if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur < rl.rlim_max) {
		rl.rlim_cur = rl.rlim_max;
		setrlimit(RLIMIT_NOFILE, &rl);
	}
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
	snprintf(log_path, sizeof(log_path), "%s.log", path);
	{
		char pidpath[300];
		snprintf(pidpath, sizeof(pidpath), "%s.pid", path);
		FILE *pf = fopen(pidpath, "w");
		if (pf) {
			fprintf(pf, "%d\n", (int)getpid());
			fclose(pf);
		}
		int lfd = open(log_path, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0600);
		if (lfd >= 0) {
			dup2(lfd, 2);
			close(lfd);
		}
		int sigs[] = { SIGSEGV, SIGBUS, SIGABRT, SIGFPE, SIGILL, SIGTERM, SIGHUP, SIGINT, SIGQUIT };
		for (size_t k = 0; k < sizeof(sigs) / sizeof(sigs[0]); k++)
			signal(sigs[k], on_fatal);
		log_end("started, socket", 0);
		sweep_entries();
	}
	if (!(pfds = malloc(64 * sizeof(*pfds)))) {
		perror("pdlinux-machd");
		return 1;
	}
	pfds_cap = 64;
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
		// the last client gone: wait a little, a process between two connections comes back
		if (had_clients && npfds == 1) {
			if (!idle_since)
				idle_since = now ? now : 1;
			else if (now - idle_since > 3000)
				break;
		} else
			idle_since = 0;
		if (accept_resume) {
			int left = accept_resume > now ? (int)(accept_resume - now) : 0;
			if (timeout < 0 || left < timeout)
				timeout = left;
		}
		if (timeout < 0 || timeout > 2000)
			timeout = 2000;
		poll(pfds, (nfds_t)npfds, timeout);
		now = now_ms();
		if (accept_resume && now >= accept_resume) {
			pfds[0].fd = ls;
			accept_resume = 0;
		}
		if (now - last_reap >= 2000) {
			reap_tasks();
			last_reap = now;
		}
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
				if (c < 0) {
					// out of descriptors or memory: the listener stays readable, so leave it out for a moment
					if (errno != EINTR && errno != EAGAIN && errno != ECONNABORTED) {
						pfds[0].fd = -1;
						accept_resume = now + 100;
					}
					continue;
				}
				if (npfds == pfds_cap) {
					struct pollfd *np = realloc(pfds, (size_t)(pfds_cap * 2) * sizeof(*np));
					if (np)
						pfds = np, pfds_cap *= 2;
				}
				if (npfds == pfds_cap || conn_grow(c) != 0) {
					close(c);
					continue;
				}
				pfds[npfds++] = (struct pollfd){ c, POLLIN, 0 };
				had_clients = 1;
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
	unlink_entries();
	log_end("exits, every client is gone, status", 0);
	return 0;
}
