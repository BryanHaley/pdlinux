// mach_kernel.c - the MIG requests a program sends its own task, thread and host ports, answered in the process
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "commpage.h"
#include "mach_kernel.h"
#include "machc.h"
#include "semaphores.h"

// the message layouts, from xnu's mach/message.h and the MIG wire format
struct msg_header {
	uint32_t bits, size, remote, local, voucher;
	int32_t id;
};

struct ndr_record {
	uint8_t mig_vers, if_vers, reserved1, mig_encoding, int_rep, char_rep, float_rep, reserved2;
};

static const struct ndr_record ndr = { 0, 0, 0, 0, 1, 0, 0, 0 };

#define MACH_MSG_TYPE_PORT_SEND_ONCE 18
#define MIG_BAD_ID (-303)
#define KERN_SUCCESS 0
#define KERN_INVALID_ARGUMENT 4
#define KERN_FAILURE 5
#define MACH_MSG_SUCCESS 0

// request and reply IDs: a reply carries the request's ID plus 100
#define HOST_INFO_ID 200
#define TASK_GET_SPECIAL_PORT_ID 3409
#define TASK_SET_SPECIAL_PORT_ID 3410
#define SEMAPHORE_CREATE_ID 3418
#define HOST_GET_CLOCK_SERVICE_ID 206
#define CLOCK_GET_TIME_ID 1000
#define CLOCK_PORT_NAME 0x403
#define MACH_MSGH_BITS_COMPLEX 0x80000000u
#define MACH_MSG_TYPE_PORT_SEND 17
#define MACH_MSG_PORT_DESCRIPTOR 0

#define HOST_BASIC_INFO 1
#define HOST_SCHED_INFO 3
#define HOST_PRIORITY_INFO 5

#define CPU_TYPE_X86_64 0x01000007
#define CPU_SUBTYPE_X86_64_ALL 3

struct simple_reply {
	struct msg_header head;
	struct ndr_record ndr;
	int32_t ret;
};

// a reply with only a return code, to the port the request named for replies
static uint32_t reply_simple(void *buf, const struct msg_header *req, int32_t ret)
{
	struct simple_reply *r = buf;
	uint32_t reply_port = req->local;
	int32_t id = req->id;

	memset(r, 0, sizeof(*r));
	// as received: it arrived on the reply port (local), with no reply port of its own (remote) and the send-once
	// disposition in the local field of the bits
	r->head.bits = MACH_MSG_TYPE_PORT_SEND_ONCE << 8;
	r->head.size = sizeof(*r);
	r->head.local = reply_port;
	r->head.id = id + 100;
	r->ndr = ndr;
	r->ret = ret;
	return MACH_MSG_SUCCESS;
}

static uint32_t host_info(void *buf, const struct msg_header *req)
{
	const uint8_t *body = (const uint8_t *)buf + sizeof(struct msg_header) + sizeof(struct ndr_record);
	int32_t flavor = *(const int32_t *)body, count = *(const int32_t *)(body + 4);
	int32_t info[16] = { 0 }, n = 0;
	long cpus = pdlinux_cpus();
	uint64_t mem = (uint64_t)sysconf(_SC_PHYS_PAGES) * (uint64_t)sysconf(_SC_PAGESIZE);

	switch (flavor) {
	case HOST_BASIC_INFO:
		info[0] = info[1] = (int32_t)cpus;
		info[2] = (int32_t)(mem > 0x80000000ull ? 0x80000000u : mem);
		info[3] = CPU_TYPE_X86_64;
		info[4] = CPU_SUBTYPE_X86_64_ALL;
		info[5] = 0;
		info[6] = info[7] = info[8] = info[9] = (int32_t)cpus;
		memcpy(&info[10], &mem, 8);
		n = 12;
		break;
	case HOST_SCHED_INFO: // min_timeout and min_quantum, in milliseconds
		info[0] = 1, info[1] = 10;
		n = 2;
		break;
	case HOST_PRIORITY_INFO: // kernel, system, server, user, depress, idle, minimum, maximum
		info[0] = 80, info[1] = 64, info[2] = 47, info[3] = 31, info[4] = 0, info[5] = 0, info[6] = 0, info[7] = 127;
		n = 8;
		break;
	default:
		return reply_simple(buf, req, KERN_INVALID_ARGUMENT);
	}
	if (n > count)
		n = count;

	struct {
		struct msg_header head;
		struct ndr_record ndr;
		int32_t ret, count, info[16];
	} *r = buf;
	uint32_t reply_port = req->local;
	int32_t id = req->id;

	memset(r, 0, sizeof(*r));
	r->head.bits = MACH_MSG_TYPE_PORT_SEND_ONCE << 8;
	r->head.size = (uint32_t)(sizeof(struct msg_header) + sizeof(struct ndr_record) + 8 + 4 * n);
	r->head.local = reply_port;
	r->head.id = id + 100;
	r->ndr = ndr;
	r->ret = KERN_SUCCESS;
	r->count = n;
	memcpy(r->info, info, 4 * n);
	return MACH_MSG_SUCCESS;
}

// a reply carrying one send right: the complex form, a descriptor count then a port descriptor
static uint32_t reply_port_right(void *buf, const struct msg_header *req, uint32_t name)
{
	struct {
		struct msg_header head;
		uint32_t descriptor_count;
		uint32_t name, pad1;
		uint16_t pad2;
		uint8_t disposition, type;
	} *r = buf;
	uint32_t reply_port = req->local;
	int32_t id = req->id;

	memset(r, 0, sizeof(*r));
	r->head.bits = MACH_MSGH_BITS_COMPLEX | (MACH_MSG_TYPE_PORT_SEND_ONCE << 8);
	r->head.size = sizeof(*r);
	r->head.local = reply_port;
	r->head.id = id + 100;
	r->descriptor_count = 1;
	r->name = name;
	r->disposition = MACH_MSG_TYPE_PORT_SEND;
	r->type = MACH_MSG_PORT_DESCRIPTOR;
	return MACH_MSG_SUCCESS;
}

uint32_t mach_kernel_message(void *buf, uint64_t bits_size, uint64_t remote_local, uint64_t voucher_id, int trace)
{
	// mach_msg2 passes the header in registers, the copy in the buffer is not to be trusted
	struct msg_header copy = {
		.bits = (uint32_t)bits_size,
		.size = (uint32_t)(bits_size >> 32),
		.remote = (uint32_t)remote_local,
		.local = (uint32_t)(remote_local >> 32),
		.voucher = (uint32_t)voucher_id,
		.id = (int32_t)(voucher_id >> 32),
	};
	uint32_t remote = copy.remote;

	if (trace)
		fprintf(stderr, "pdlinux:   message %d to port %x\n", copy.id, remote);
	switch (copy.id) {
	case HOST_INFO_ID:
		if (trace) {
			const int32_t *body = (const int32_t *)((const uint8_t *)buf + sizeof(struct msg_header) + sizeof(struct ndr_record));
			fprintf(stderr, "pdlinux:   host_info flavor %d count %d, request size %u bits %x\n", body[0], body[1], copy.size, copy.bits);
		}
		return host_info(buf, &copy);
	case HOST_GET_CLOCK_SERVICE_ID:
		// one clock port for every clock id, clock_get_time on it comes later
		return reply_port_right(buf, &copy, CLOCK_PORT_NAME);
	case SEMAPHORE_CREATE_ID: { // semaphore_create(task, &semaphore, policy, value)
		const int32_t *body = (const int32_t *)((const uint8_t *)buf + sizeof(struct msg_header) + sizeof(struct ndr_record));
		uint32_t name;
		int kr = semaphore_new(body[1], &name);
		if (kr != 0)
			return reply_simple(buf, &copy, kr);
		return reply_port_right(buf, &copy, name);
	}
	case CLOCK_GET_TIME_ID: { // clock_get_time on the clock port: seconds and nanoseconds of uptime
		struct timespec ts;
		struct {
			struct msg_header head;
			struct ndr_record ndr;
			int32_t ret;
			uint32_t sec;
			int32_t nsec;
		} *r = buf;
		clock_gettime(CLOCK_MONOTONIC, &ts);
		memset(r, 0, sizeof(*r));
		r->head.bits = MACH_MSG_TYPE_PORT_SEND_ONCE << 8;
		r->head.size = sizeof(*r);
		r->head.local = copy.local;
		r->head.id = copy.id + 100;
		r->ndr = ndr;
		r->ret = KERN_SUCCESS;
		r->sec = (uint32_t)ts.tv_sec;
		r->nsec = (int32_t)ts.tv_nsec;
		return MACH_MSG_SUCCESS;
	}
	case TASK_GET_SPECIAL_PORT_ID: { // task_get_special_port(task, which): a send right from the broker, or null
		const int32_t *body = (const int32_t *)((const uint8_t *)buf + sizeof(struct msg_header) + sizeof(struct ndr_record));
		uint32_t name = 0;
		if (machc_get_special((uint32_t)body[0], &name) != 0)
			name = 0;
		if (trace)
			fprintf(stderr, "pdlinux:   task_get_special_port %d -> %x\n", body[0], name);
		return reply_port_right(buf, &copy, name);
	}
	case TASK_SET_SPECIAL_PORT_ID: { // task_set_special_port(task, which, port): the port arrives as a descriptor
		const uint8_t *b = (const uint8_t *)buf + sizeof(struct msg_header);
		uint32_t name = *(const uint32_t *)(b + 4);
		int32_t which = *(const int32_t *)(b + 4 + 12 + sizeof(struct ndr_record));
		int kr = machc_set_special((uint32_t)which, name);
		if (trace)
			fprintf(stderr, "pdlinux:   task_set_special_port %d %x -> %d\n", which, name, kr);
		return reply_simple(buf, &copy, kr);
	}
	default:
		fprintf(stderr, "pdlinux: Mach message %d to port %x not answered yet\n", copy.id, remote);
		return reply_simple(buf, &copy, MIG_BAD_ID);
	}
}
