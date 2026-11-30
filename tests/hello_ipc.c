// hello_ipc.c - Mach messages between two processes: a bootstrap port inherited across fork, a request with a
// send-once reply right, the answer coming back through it
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

// declared by hand: the test builds without an SDK
typedef unsigned int mach_port_t, mach_msg_bits_t, mach_msg_size_t, mach_msg_option_t, mach_msg_timeout_t;
typedef int kern_return_t, mach_msg_id_t;
typedef struct {
	mach_msg_bits_t bits;
	mach_msg_size_t size;
	mach_port_t remote, local, voucher;
	mach_msg_id_t id;
} mach_msg_header_t;
extern mach_port_t mach_task_self_;
kern_return_t mach_port_allocate(mach_port_t, int, mach_port_t *);
kern_return_t mach_port_insert_right(mach_port_t, mach_port_t, mach_port_t, int);
kern_return_t task_set_special_port(mach_port_t, int, mach_port_t);
kern_return_t task_get_special_port(mach_port_t, int, mach_port_t *);
mach_port_t mig_get_reply_port(void);
kern_return_t mach_msg(mach_msg_header_t *, mach_msg_option_t, mach_msg_size_t, mach_msg_size_t, mach_port_t,
                       mach_msg_timeout_t, mach_port_t);
int fork(void);
int waitpid(int, int *, int);
int getpid(void);
int printf(const char *, ...);

struct request { mach_msg_header_t h; int value; };
struct received { mach_msg_header_t h; int value; char trailer[64]; };

int main(void)
{
	mach_port_t service;

	mach_port_allocate(mach_task_self_, 1, &service); // MACH_PORT_RIGHT_RECEIVE
	mach_port_insert_right(mach_task_self_, service, service, 20); // MAKE_SEND
	task_set_special_port(mach_task_self_, 4, service); // TASK_BOOTSTRAP_PORT
	int child = fork();
	if (child == 0) {
		mach_port_t bootstrap = 0, reply;
		task_get_special_port(mach_task_self_, 4, &bootstrap);
		mach_port_allocate(mach_task_self_, 1, &reply);
		// one call sends the request with a send-once reply right and waits for the answer on the same buffer
		union { struct request rq; struct received in; } m = { .rq = { { 19 | (21 << 8), sizeof(struct request),
		                                                                    bootstrap, reply, 0, 42 }, 7 } };
		kern_return_t kr = mach_msg(&m.rq.h, 1 | 2 | 0x100, sizeof(struct request), sizeof(m.in), reply, 5000, 0);
		printf("child %d: bootstrap %x, answer id %d value %d (kr %x)\n", getpid(), bootstrap, m.in.h.id, m.in.value, kr);
		return kr == 0 && m.in.h.id == 142 && m.in.value == 42 ? 0 : 3;
	}
	struct received in;
	kern_return_t kr = mach_msg(&in.h, 2 | 0x100, 0, sizeof(in), service, 5000, 0);
	printf("parent %d: request id %d value %d (kr %x), reply right %x\n", getpid(), in.h.id, in.value, kr, in.h.remote);
	// the answer goes to the send-once right that came with the request
	struct request out = { { 18, sizeof(out), in.h.remote, 0, 0, in.h.id + 100 }, in.value * 6 }; // MOVE_SEND_ONCE
	kern_return_t kr2 = mach_msg(&out.h, 1, sizeof(out), 0, 0, 0, 0);
	int status = 0;
	waitpid(child, &status, 0);
	printf("parent: reply sent (kr %x), child exited %d\n", kr2, (status >> 8) & 0xff);
	return kr == 0 && kr2 == 0 && in.value == 7 && ((status >> 8) & 0xff) == 0 ? 0 : 2;
}
