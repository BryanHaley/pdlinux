// machd.c - the Mach IPC broker every pdlinux process talks to: tasks, port names and rights, message queues,
// blocking receives and special ports, kept the way the kernel keeps them, over a Unix socket
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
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

#define MAX_PORT_SETS 4

struct msg {
	struct msg *next;
	uint32_t len;
	uint8_t data[]; // the wire form, with port fields holding port ids and the right each carries
};

struct port {
	int used, receiver; // receiver task, -1 once the receive right is gone
	int is_set, sets[MAX_PORT_SETS]; // a port set, or the sets a port belongs to, 0 for none
	int notify_dead; // a port that gets a dead name notification when this one loses its receiver, 0 for none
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
static struct waiter waiters[MAX_CONNS];
static int nwaiters;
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

static int in_set(int port, int set)
{
	for (int i = 0; i < MAX_PORT_SETS; i++)
		if (ports[port].sets[i] == set)
			return 1;
	return 0;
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

static int32_t do_send(struct task *t, struct machd_wire *w, uint32_t len)
{
	struct header *h = (struct header *)w->msg;
	int dresult = 0, rresult = 0;
	int dest = take(t, h->remote, (int)(h->bits & 0x1f), &dresult);

	if (!dest)
		return MACHD_SEND_INVALID_DEST;
	if (ports[dest].kobject)
		return kobject_reply(t, w, dest);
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
		        ports[dest].sets[0], p->qlen + 1);
	if (p->tail)
		p->tail->next = m;
	else
		p->head = m;
	p->tail = m;
	p->qlen++;
	wake_waiters(dest);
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
	struct {
		struct machd_wire w;
		struct header h;
		uint8_t ndr[8];
		uint32_t name;
	} r;
	memset(&r, 0, sizeof(r));
	r.w.msg_size = sizeof(struct header) + 12;
	r.w.dest_disp = MACHD_PORT_SEND_ONCE;
	r.h.size = r.w.msg_size;
	r.h.remote = (uint32_t)dest;
	r.h.id = 72; // MACH_NOTIFY_DEAD_NAME
	r.ndr[4] = 1;
	r.name = e ? e->name : 0;
	struct msg *m = malloc(sizeof(*m) + sizeof(r));
	if (!m)
		return;
	m->next = NULL;
	m->len = sizeof(r);
	memcpy(m->data, &r, sizeof(r));
	struct port *p = &ports[dest];
	if (p->tail)
		p->tail->next = m;
	else
		p->head = m;
	p->tail = m;
	p->qlen++;
	wake_waiters(dest);
}

static void destroy_receive(struct task *t, struct entry *e)
{
	struct port *p = &ports[e->port];

	if (p->receiver != -1 && p->notify_dead)
		send_dead_name(e->port);
	p->receiver = -1;
	free_queue(p);
	e->rights &= ~RIGHT_RECEIVE;
	if (!e->rights)
		e->port = 0;
	(void)t;
}

static int conn_task[MAX_CONNS];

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
			snprintf(path, sizeof(path), "/dev/shm/pdlinux.%u.me%d", (unsigned)getuid(), p);
			unlink(path);
			free_queue(&ports[p]);
			ports[p].used = 0;
			for (int q = 1; q < MAX_PORTS; q++)
				for (int j = 0; j < MAX_PORT_SETS; j++)
					if (ports[q].used && ports[q].sets[j] == p)
						ports[q].sets[j] = 0;
		} else if (ports[p].used)
			live++;
	if (btrace)
		fprintf(stderr, "machd: freed %d ports, %d left\n", freed, live);
}

static void release_task(int ti)
{
	struct task *t = &tasks[ti];

	for (int n = 0; n < MAX_NAMES; n++)
		if (t->names[n].port && (t->names[n].rights & RIGHT_RECEIVE))
			destroy_receive(t, &t->names[n]);
	for (int n = 0; n < nwaiters; n++)
		if (waiters[n].task == ti)
			waiters[n--] = waiters[--nwaiters];
	memset(t, 0, sizeof(*t));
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
		for (int c = 0; c < MAX_CONNS && !attached; c++)
			attached = conn_task[c] == i;
		if (attached || kill(tasks[i].pid, 0) == 0 || errno != ESRCH)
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
			memcpy(tasks[i].special, tasks[parent].special, sizeof(tasks[i].special));
			memcpy(tasks[i].registered, tasks[parent].registered, sizeof(tasks[i].registered));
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
	case MACHD_SET_REGISTERED: { // up to three names, 0 for none: the ports mach_ports_lookup gives back
		for (int w = 0; w < 3; w++) {
			struct entry *e = a[w] ? by_name(t, a[w]) : NULL;
			t->registered[w] = e ? e->port : 0;
		}
		send_reply(fd, 0, NULL, 0);
		return;
	}
	case MACHD_GET_REGISTERED: { // send rights to the registered ports, in this task's names
		uint32_t names[3];
		for (int w = 0; w < 3; w++)
			names[w] = t->registered[w] ? insert(t, t->registered[w], MACHD_PORT_SEND) : 0;
		send_reply(fd, 0, names, sizeof(names));
		return;
	}
	case MACHD_REQUEST_NOTIFY: { // name, notify name (a receive right here): a dead name notification for the port
		struct entry *e = by_name(t, a[0]);
		struct entry *n = by_name(t, a[1]);
		if (!e || !n || !(n->rights & RIGHT_RECEIVE)) {
			send_reply(fd, MACHD_KERN_INVALID_ARGUMENT, NULL, 0);
			return;
		}
		ports[e->port].notify_dead = n->port;
		if (btrace)
			fprintf(stderr, "machd: pid %d asks for the dead name of port %d on port %d\n", t->dpid, e->port, n->port);
		// a port already dead answers at once
		if (ports[e->port].receiver < 0)
			send_dead_name(e->port);
		send_reply(fd, 0, NULL, 0);
		return;
	}
	case MACHD_PORT_ID: { // name: the broker's number for the port, the same in every task that names it
		struct entry *e = by_name(t, a[0]);
		uint32_t id = e ? (uint32_t)e->port : 0;
		send_reply(fd, e ? 0 : MACHD_KERN_INVALID_NAME, &id, 4);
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
		int *sets = ports[m->port].sets, sp = set ? set->port : 0;
		if (a[2] == 0)
			memset(sets, 0, sizeof(ports[0].sets));
		if (sp && a[2] == 2) {
			for (int i = 0; i < MAX_PORT_SETS; i++)
				if (sets[i] == sp)
					sets[i] = 0;
		} else if (sp && !in_set(m->port, sp)) {
			int i = 0;
			while (i < MAX_PORT_SETS && sets[i])
				i++;
			if (i == MAX_PORT_SETS) {
				send_reply(fd, MACHD_KERN_INVALID_RIGHT, NULL, 0);
				return;
			}
			sets[i] = sp;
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

static void on_fatal(int sig)
{
	log_end("killed by signal", sig);
	signal(sig, SIG_DFL);
	raise(sig);
}

// the broker's loop; it exits once it has had clients and the last one is gone
int machd_main(const char *given)
{
	char path[256];
	struct sockaddr_un sa = { .sun_family = AF_UNIX };
	static struct pollfd pfds[MAX_CONNS];
	static uint8_t payload[MACHD_MAX_WIRE];
	int npfds = 0, had_clients = 0;
	uint64_t last_reap = 0, idle_since = 0;

	signal(SIGPIPE, SIG_IGN);
	btrace = getenv("PDLINUX_MACHD_TRACE") != NULL;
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
	}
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
		if (timeout < 0 || timeout > 2000)
			timeout = 2000;
		poll(pfds, (nfds_t)npfds, timeout);
		now = now_ms();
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
	log_end("exits, every client is gone, status", 0);
	return 0;
}
