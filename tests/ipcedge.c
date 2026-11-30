// ipcedge.c - Mach receive edge cases under pdlinux: a signal during a receive, a destroyed port, malformed messages
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#include <mach/mach.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int failures;
#define CHECK(ok, what) do { if (ok) printf("ok %s\n", what); else { printf("FAIL %s\n", what); failures++; } } while (0)

#define RCV_INTERRUPTED 0x10004005
#define RCV_PORT_DIED 0x10004009

typedef struct {
	mach_msg_header_t h;
	char body[64];
	char trailer[64]; // room for the trailer a receive appends
} plain_t;

typedef struct {
	mach_msg_header_t h;
	mach_msg_body_t body;
	mach_msg_ool_descriptor_t d[2];
} ool_t;

static mach_port_t make_port(void)
{
	mach_port_t p = MACH_PORT_NULL;

	mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &p);
	mach_port_insert_right(mach_task_self(), p, p, MACH_MSG_TYPE_MAKE_SEND);
	return p;
}

static void on_alarm(int sig)
{
	(void)sig;
}

// a message to the port and back: the connection still works
static int roundtrip(mach_port_t p)
{
	plain_t s = { 0 }, r;

	s.h.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0);
	s.h.msgh_size = offsetof(plain_t, trailer);
	s.h.msgh_remote_port = p;
	s.h.msgh_id = 77;
	if (mach_msg(&s.h, MACH_SEND_MSG, s.h.msgh_size, 0, MACH_PORT_NULL, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL) != KERN_SUCCESS)
		return 0;
	memset(&r, 0, sizeof(r));
	return mach_msg(&r.h, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof(r), p, 2000, MACH_PORT_NULL) == KERN_SUCCESS && r.h.msgh_id == 77;
}

static void *blocked(void *arg)
{
	plain_t r;
	mach_msg_return_t kr = mach_msg(&r.h, MACH_RCV_MSG, 0, sizeof(r), *(mach_port_t *)arg, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);

	return (void *)(long)kr;
}

int main(void)
{
	mach_port_t p = make_port();
	plain_t r;
	struct sigaction sa = { 0 };

	setvbuf(stdout, NULL, _IOLBF, 0);
	// a signal in a blocking receive: interrupted, and the next calls are not out of step
	sa.sa_handler = on_alarm;
	sigaction(SIGALRM, &sa, NULL);
	alarm(1);
	// the library call retries an interrupted receive unless it is told not to
	kern_return_t kr = mach_msg(&r.h, MACH_RCV_MSG | MACH_RCV_INTERRUPT, 0, sizeof(r), p, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
	CHECK(kr == RCV_INTERRUPTED, "an interrupted receive returns MACH_RCV_INTERRUPTED");
	CHECK(roundtrip(p), "a send and receive work after the interruption");
	CHECK(roundtrip(p), "and again");

	// destroying the receive right wakes a blocked receiver with MACH_RCV_PORT_DIED
	mach_port_t q = make_port();
	pthread_t th;
	void *res = NULL;
	pthread_create(&th, NULL, blocked, &q);
	usleep(300000);
	mach_port_mod_refs(mach_task_self(), q, MACH_PORT_RIGHT_RECEIVE, -1);
	pthread_join(th, &res);
	CHECK((long)res == RCV_PORT_DIED, "a receive on a destroyed port returns MACH_RCV_PORT_DIED");

	// complex messages whose counts and sizes do not fit are refused, and the broker goes on
	ool_t m;
	memset(&m, 0, sizeof(m));
	m.h.msgh_bits = MACH_MSGH_BITS_COMPLEX | MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0);
	m.h.msgh_size = sizeof(m);
	m.h.msgh_remote_port = p;
	m.body.msgh_descriptor_count = 0x7fffffff;
	kr = mach_msg(&m.h, MACH_SEND_MSG, sizeof(m), 0, MACH_PORT_NULL, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
	CHECK(kr != KERN_SUCCESS, "a descriptor count past the message is refused");
	m.body.msgh_descriptor_count = 2;
	m.d[0].address = (void *)0x1000;
	m.d[0].size = 0x7ffffff0;
	m.d[0].type = MACH_MSG_OOL_DESCRIPTOR;
	m.d[1].type = MACH_MSG_OOL_DESCRIPTOR;
	kr = mach_msg(&m.h, MACH_SEND_MSG, sizeof(m), 0, MACH_PORT_NULL, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
	CHECK(kr != KERN_SUCCESS, "an out-of-line size past the limit is refused");
	m.body.msgh_descriptor_count = 1;
	m.d[0].type = 9;
	kr = mach_msg(&m.h, MACH_SEND_MSG, sizeof(m), 0, MACH_PORT_NULL, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
	CHECK(kr != KERN_SUCCESS, "an unknown descriptor type is refused");
	m.h.msgh_size = 28;
	kr = mach_msg(&m.h, MACH_SEND_MSG, 28, 0, MACH_PORT_NULL, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
	CHECK(kr != KERN_SUCCESS, "a descriptor count in a message with no room is refused");
	CHECK(roundtrip(p), "the broker still serves messages");
	printf("ipcedge: %d failures\n", failures);
	return failures != 0;
}
