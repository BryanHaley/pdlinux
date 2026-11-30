// notifytest.c - the port notifications: no senders with the make-send count, port destroyed, send-once, dead name and
// port deleted, the previous request coming back, and the same request made as a MIG message to the task port
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#include <mach/mach.h>
#include <mach/notify.h>
#include <stdio.h>
#include <string.h>

static int failures;

static void check(int ok, const char *what)
{
	if (!ok) {
		printf("FAIL %s\n", what);
		failures++;
	}
}

union buf {
	mach_msg_header_t h;
	uint8_t raw[512];
};

static mach_port_t newport(void)
{
	mach_port_t p = MACH_PORT_NULL;

	mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &p);
	return p;
}

// the id of the next message on a port, 0 for none within the wait
static int next(mach_port_t p, union buf *b)
{
	memset(b, 0, sizeof(*b));
	if (mach_msg(&b->h, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof(*b), p, 1000, MACH_PORT_NULL) != MACH_MSG_SUCCESS)
		return 0;
	return b->h.msgh_id;
}

static mach_port_t request(mach_port_t port, int id, mach_port_mscount_t sync, mach_port_t notify, kern_return_t *kr)
{
	mach_port_t prev = MACH_PORT_NULL;

	*kr = mach_port_request_notification(mach_task_self(), port, id, sync, notify, MACH_MSG_TYPE_MAKE_SEND_ONCE, &prev);
	return prev;
}

static uint32_t body_word(union buf *b)
{
	return *(uint32_t *)(b->raw + sizeof(mach_msg_header_t) + 8);
}

int main(void)
{
	union buf b;
	kern_return_t kr;
	mach_port_t prev;

	// no senders: the count of rights made rides along, and only the last one going gives the notice
	mach_port_t p = newport(), n = newport();
	mach_port_insert_right(mach_task_self(), p, p, MACH_MSG_TYPE_MAKE_SEND);
	prev = request(p, MACH_NOTIFY_NO_SENDERS, 0, n, &kr);
	check(kr == KERN_SUCCESS && prev == MACH_PORT_NULL, "no-senders request, no previous");
	check(next(n, &b) == 0, "a port with a sender gives no notice at once");
	mach_port_insert_right(mach_task_self(), p, p, MACH_MSG_TYPE_MAKE_SEND);
	mach_port_mod_refs(mach_task_self(), p, MACH_PORT_RIGHT_SEND, -1);
	check(next(n, &b) == 0, "one send right left, no notice yet");
	mach_port_mod_refs(mach_task_self(), p, MACH_PORT_RIGHT_SEND, -1);
	check(next(n, &b) == MACH_NOTIFY_NO_SENDERS, "no-senders notice arrives");
	check(body_word(&b) == 2, "make-send count is 2");
	// already without senders: a new request with sync at or below the count answers at once
	request(p, MACH_NOTIFY_NO_SENDERS, 1, n, &kr);
	check(next(n, &b) == MACH_NOTIFY_NO_SENDERS, "immediate notice when there are no senders");
	// a replaced request hands back the old notify port
	mach_port_t n2 = newport();
	mach_port_insert_right(mach_task_self(), p, p, MACH_MSG_TYPE_MAKE_SEND);
	request(p, MACH_NOTIFY_NO_SENDERS, 0, n, &kr);
	prev = request(p, MACH_NOTIFY_NO_SENDERS, 0, n2, &kr);
	check(kr == KERN_SUCCESS && prev != MACH_PORT_NULL, "replacing a request returns the previous right");
	mach_port_deallocate(mach_task_self(), prev);
	mach_port_mod_refs(mach_task_self(), p, MACH_PORT_RIGHT_SEND, -1);
	check(next(n2, &b) == MACH_NOTIFY_NO_SENDERS, "the replacement port gets the notice");
	// dropping the old right unused is itself a send-once notice, and the only thing the replaced port hears
	check(next(n, &b) == MACH_NOTIFY_SEND_ONCE && next(n, &b) == 0, "the replaced port gets no no-senders notice");

	// a send right inside a queued message counts until the message is received
	mach_port_t q = newport(), box = newport();
	mach_port_insert_right(mach_task_self(), q, q, MACH_MSG_TYPE_MAKE_SEND);
	request(q, MACH_NOTIFY_NO_SENDERS, 0, n, &kr);
	mach_port_insert_right(mach_task_self(), box, box, MACH_MSG_TYPE_MAKE_SEND);
	struct {
		mach_msg_header_t h;
		mach_msg_body_t body;
		mach_msg_port_descriptor_t d;
	} m;
	memset(&m, 0, sizeof(m));
	m.h.msgh_bits = MACH_MSGH_BITS_COMPLEX | MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0);
	m.h.msgh_size = sizeof(m);
	m.h.msgh_remote_port = box;
	m.h.msgh_id = 900;
	m.body.msgh_descriptor_count = 1;
	m.d.name = q;
	m.d.disposition = MACH_MSG_TYPE_MOVE_SEND;
	m.d.type = MACH_MSG_PORT_DESCRIPTOR;
	check(mach_msg(&m.h, MACH_SEND_MSG, sizeof(m), 0, MACH_PORT_NULL, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL) == 0, "send with a right");
	check(next(n, &b) == 0, "the right in flight keeps the senders alive");
	check(next(box, &b) == 900, "message arrives");
	mach_port_t got = ((mach_msg_port_descriptor_t *)(b.raw + sizeof(mach_msg_header_t) + 4))->name;
	mach_port_deallocate(mach_task_self(), got);
	check(next(n, &b) == MACH_NOTIFY_NO_SENDERS, "no senders once the received right is dropped");

	// port destroyed: the receive right and what was queued come to the notify port
	mach_port_t r = newport();
	request(r, MACH_NOTIFY_PORT_DESTROYED, 0, n, &kr);
	check(kr == KERN_SUCCESS, "port-destroyed request");
	mach_port_insert_right(mach_task_self(), r, r, MACH_MSG_TYPE_MAKE_SEND);
	mach_msg_header_t hh = { .msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0), .msgh_size = sizeof(hh), .msgh_remote_port = r, .msgh_id = 901 };
	mach_msg(&hh, MACH_SEND_MSG, sizeof(hh), 0, MACH_PORT_NULL, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
	mach_port_mod_refs(mach_task_self(), r, MACH_PORT_RIGHT_RECEIVE, -1);
	check(next(n, &b) == MACH_NOTIFY_PORT_DESTROYED, "port-destroyed notice arrives");
	mach_port_t back = ((mach_msg_port_descriptor_t *)(b.raw + sizeof(mach_msg_header_t) + 4))->name;
	check(back != MACH_PORT_NULL, "it carries the receive right");
	check(next(back, &b) == 901, "the queued message came with it");

	// send-once: the reply right dropped unused tells the port it pointed at
	mach_port_t s = newport(), l = newport();
	mach_port_insert_right(mach_task_self(), s, s, MACH_MSG_TYPE_MAKE_SEND);
	mach_msg_header_t so = { .msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE), .msgh_size = sizeof(so), .msgh_remote_port = s, .msgh_local_port = l, .msgh_id = 902 };
	mach_msg(&so, MACH_SEND_MSG, sizeof(so), 0, MACH_PORT_NULL, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
	check(next(s, &b) == 902, "request arrives");
	mach_port_t reply = b.h.msgh_remote_port;
	mach_port_deallocate(mach_task_self(), reply);
	check(next(l, &b) == MACH_NOTIFY_SEND_ONCE, "send-once notice arrives");
	// used, it gives no notice
	mach_msg(&so, MACH_SEND_MSG, sizeof(so), 0, MACH_PORT_NULL, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
	next(s, &b);
	mach_msg_header_t rp = { .msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0), .msgh_size = sizeof(rp), .msgh_remote_port = b.h.msgh_remote_port, .msgh_id = 1002 };
	mach_msg(&rp, MACH_SEND_MSG, sizeof(rp), 0, MACH_PORT_NULL, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
	check(next(l, &b) == 1002, "the reply arrives");
	check(next(l, &b) == 0, "and no send-once notice follows");

	// dead name, and port deleted when the name goes first
	mach_port_t d = newport();
	mach_port_insert_right(mach_task_self(), d, d, MACH_MSG_TYPE_MAKE_SEND);
	request(d, MACH_NOTIFY_DEAD_NAME, 0, n, &kr);
	mach_port_mod_refs(mach_task_self(), d, MACH_PORT_RIGHT_RECEIVE, -1);
	check(next(n, &b) == MACH_NOTIFY_DEAD_NAME, "dead name notice arrives");
	check(body_word(&b) == d, "it names the dead port");
	mach_port_t g = newport();
	mach_port_insert_right(mach_task_self(), g, g, MACH_MSG_TYPE_MAKE_SEND);
	request(g, MACH_NOTIFY_DEAD_NAME, 0, n, &kr);
	mach_port_mod_refs(mach_task_self(), g, MACH_PORT_RIGHT_SEND, -1);
	check(next(n, &b) == MACH_NOTIFY_PORT_DELETED, "port-deleted notice when the name is dropped");
	check(body_word(&b) == g, "it carries the name");
	// the ids that only the kernel sends are refused
	request(g, MACH_NOTIFY_SEND_ONCE, 0, n, &kr);
	check(kr != KERN_SUCCESS, "send-once is not a request");

	// the same request as a MIG message on the task port
	mach_port_t p3 = newport(), reply3 = newport();
	union {
		struct __attribute__((packed)) {
			mach_msg_header_t h;
			mach_msg_body_t body;
			mach_msg_port_descriptor_t notify;
			NDR_record_t ndr;
			mach_port_name_t name;
			mach_msg_id_t id;
			mach_port_mscount_t sync;
		} m;
		uint8_t raw[512];
	} rq;
	typeof(rq.m) *rqp = &rq.m;
#define req (*rqp)
	memset(&rq, 0, sizeof(rq));
	req.h.msgh_bits = MACH_MSGH_BITS_COMPLEX | MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE);
	req.h.msgh_size = sizeof(req);
	req.h.msgh_remote_port = mach_task_self();
	req.h.msgh_local_port = reply3;
	req.h.msgh_id = 3213;
	req.body.msgh_descriptor_count = 1;
	req.notify.name = n;
	req.notify.disposition = MACH_MSG_TYPE_MAKE_SEND_ONCE;
	req.notify.type = MACH_MSG_PORT_DESCRIPTOR;
	req.ndr = NDR_record;
	req.name = p3;
	req.id = MACH_NOTIFY_NO_SENDERS;
	mach_port_insert_right(mach_task_self(), p3, p3, MACH_MSG_TYPE_MAKE_SEND);
	kr = mach_msg((mach_msg_header_t *)rq.raw, MACH_SEND_MSG | MACH_RCV_MSG, sizeof(req), sizeof(rq), reply3, 2000, MACH_PORT_NULL);
	check(kr == MACH_MSG_SUCCESS, "MIG request answered");
	check(((mach_msg_header_t *)rq.raw)->msgh_id == 3313, "with the reply id");
	mach_port_mod_refs(mach_task_self(), p3, MACH_PORT_RIGHT_SEND, -1);
	check(next(n, &b) == MACH_NOTIFY_NO_SENDERS, "a request made by MIG message works");

	// a port held only in a special or registered slot still has a sender
	mach_port_t h = newport(), hn = newport();
	mach_port_insert_right(mach_task_self(), h, h, MACH_MSG_TYPE_MAKE_SEND);
	request(h, MACH_NOTIFY_NO_SENDERS, 0, hn, &kr);
	check(mach_ports_register(mach_task_self(), &h, 1) == KERN_SUCCESS, "registered the port");
	mach_port_mod_refs(mach_task_self(), h, MACH_PORT_RIGHT_SEND, -1);
	check(next(hn, &b) == 0, "a registered port keeps its senders");
	mach_port_t none = MACH_PORT_NULL;
	mach_ports_register(mach_task_self(), &none, 1);
	check(next(hn, &b) == MACH_NOTIFY_NO_SENDERS, "no senders once the slot is replaced");
	mach_port_t sp = newport(), sn = newport();
	mach_port_insert_right(mach_task_self(), sp, sp, MACH_MSG_TYPE_MAKE_SEND);
	request(sp, MACH_NOTIFY_NO_SENDERS, 0, sn, &kr);
	check(task_set_special_port(mach_task_self(), TASK_SEATBELT_PORT, sp) == KERN_SUCCESS, "set a special port");
	mach_port_mod_refs(mach_task_self(), sp, MACH_PORT_RIGHT_SEND, -1);
	check(next(sn, &b) == 0, "a special port keeps its senders");
	task_set_special_port(mach_task_self(), TASK_SEATBELT_PORT, MACH_PORT_NULL);
	check(next(sn, &b) == MACH_NOTIFY_NO_SENDERS, "no senders once the special port is cleared");

	printf("notifytest: %d failures\n", failures);
	return failures != 0;
}
