// mach_kernel.c - the MIG requests a program sends its own task, thread and host ports, answered in the process
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#include "darwin_syscalls.h"
#include "commpage.h"
#include "iokit_registry.h"
#include "mach_kernel.h"
#include "machc.h"
#include "memobj.h"
#include "semaphores.h"
#include "threads.h"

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
#define KERN_INVALID_ADDRESS 1
#define KERN_INVALID_ARGUMENT 4
#define KERN_FAILURE 5
#define MACH_MSG_SUCCESS 0

// request and reply IDs: a reply carries the request's ID plus 100
#define HOST_INFO_ID 200
#define TASK_GET_SPECIAL_PORT_ID 3409
#define TASK_SET_SPECIAL_PORT_ID 3410
#define SEMAPHORE_CREATE_ID 3418
#define SEMAPHORE_DESTROY_ID 3419
#define HOST_GET_CLOCK_SERVICE_ID 206
#define CLOCK_GET_TIME_ID 1000
#define CLOCK_PORT_NAME 0x403
#define IO_MASTER_PORT_NAME 0x503
#define HOST_GET_IO_MASTER_ID 205
#define KERN_IO_UNSUPPORTED ((int32_t)0xe00002c7) // kIOReturnUnsupported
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

// host_statistics64(host, flavor, &info, &count): load, memory and cpu tick counters from /proc, in Darwin's structures
static uint32_t host_statistics(void *buf, const struct msg_header *req)
{
	const uint8_t *body = (const uint8_t *)buf + sizeof(struct msg_header) + sizeof(struct ndr_record);
	int32_t flavor = *(const int32_t *)body, count = *(const int32_t *)(body + 4);
	uint32_t info[40];
	int32_t n = 0;
	unsigned long long mem[16] = { 0 };
	char line[256];

	memset(info, 0, sizeof(info));
	FILE *f = fopen("/proc/meminfo", "r");
	while (f && fgets(line, sizeof(line), f)) {
		unsigned long long kb;
		if (sscanf(line, "MemFree: %llu", &kb) == 1) mem[0] = kb / 4;
		else if (sscanf(line, "Active: %llu", &kb) == 1) mem[1] = kb / 4;
		else if (sscanf(line, "Inactive: %llu", &kb) == 1) mem[2] = kb / 4;
		else if (sscanf(line, "Unevictable: %llu", &kb) == 1) mem[3] = kb / 4;
		else if (sscanf(line, "Cached: %llu", &kb) == 1) mem[4] = kb / 4;
		else if (sscanf(line, "AnonPages: %llu", &kb) == 1) mem[5] = kb / 4;
	}
	if (f)
		fclose(f);
	switch (flavor) {
	case 1: { // HOST_LOAD_INFO: avenrun then mach_factor, scaled by 1000
		double l[3] = { 0, 0, 0 };
		f = fopen("/proc/loadavg", "r");
		if (f) {
			if (fscanf(f, "%lf %lf %lf", &l[0], &l[1], &l[2]) != 3)
				l[0] = l[1] = l[2] = 0;
			fclose(f);
		}
		for (int i = 0; i < 3; i++)
			info[i] = (uint32_t)(l[i] * 1000);
		n = 6;
		break;
	}
	case 2: // HOST_VM_INFO: the 32-bit form
		info[0] = (uint32_t)mem[0], info[1] = (uint32_t)mem[1], info[2] = (uint32_t)mem[2], info[3] = (uint32_t)mem[3];
		n = 15;
		break;
	case 3: { // HOST_CPU_LOAD_INFO: user, system, idle, nice ticks
		unsigned long long u = 0, ni = 0, sy = 0, id = 0;
		f = fopen("/proc/stat", "r");
		if (f) {
			if (fscanf(f, "cpu %llu %llu %llu %llu", &u, &ni, &sy, &id) != 4)
				u = ni = sy = id = 0;
			fclose(f);
		}
		info[0] = (uint32_t)u, info[1] = (uint32_t)sy, info[2] = (uint32_t)id, info[3] = (uint32_t)ni;
		n = 4;
		break;
	}
	case 4: // HOST_VM_INFO64: vm_statistics64, 38 words with 64-bit counters in pairs
		info[0] = (uint32_t)mem[0], info[1] = (uint32_t)mem[1], info[2] = (uint32_t)mem[2], info[3] = (uint32_t)mem[3];
		info[34] = (uint32_t)mem[4], info[35] = (uint32_t)mem[5];
		n = 38;
		break;
	default:
		return reply_simple(buf, req, KERN_INVALID_ARGUMENT);
	}
	if (n > count)
		return reply_simple(buf, req, 0x8 /* KERN_NO_SPACE */);

	struct {
		struct msg_header head;
		struct ndr_record ndr;
		int32_t ret, count;
		uint32_t info[40];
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
	memcpy(r->info, info, 4 * (size_t)n);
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
		pd_log("pdlinux:   message %d to port %x\n", copy.id, remote);
	// the IOKit main port and the registry entries it hands out: the host GPU and what is asked of it, the rest unsupported
	if (remote == IO_MASTER_PORT_NAME || iokit_is_name(remote)) {
		if (iokit_message(buf, remote, copy.local, copy.id, copy.size, trace))
			return MACH_MSG_SUCCESS;
		return reply_simple(buf, &copy, KERN_IO_UNSUPPORTED);
	}
	switch (copy.id) {
	case HOST_INFO_ID:
		if (trace) {
			const int32_t *body = (const int32_t *)((const uint8_t *)buf + sizeof(struct msg_header) + sizeof(struct ndr_record));
			pd_log("pdlinux:   host_info flavor %d count %d, request size %u bits %x\n", body[0], body[1], copy.size, copy.bits);
		}
		return host_info(buf, &copy);
	case HOST_GET_IO_MASTER_ID:
		return reply_port_right(buf, &copy, IO_MASTER_PORT_NAME);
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
	case SEMAPHORE_DESTROY_ID: { // semaphore_destroy(task, semaphore): the semaphore arrives as a descriptor
		uint32_t name = *(const uint32_t *)((const uint8_t *)buf + sizeof(struct msg_header) + 4);
		return reply_simple(buf, &copy, semaphore_destroy_name(name));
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
			pd_log("pdlinux:   task_get_special_port %d -> %x\n", body[0], name);
		return reply_port_right(buf, &copy, name);
	}
	case TASK_SET_SPECIAL_PORT_ID: { // task_set_special_port(task, which, port): the port arrives as a descriptor
		const uint8_t *b = (const uint8_t *)buf + sizeof(struct msg_header);
		uint32_t name = *(const uint32_t *)(b + 4);
		int32_t which = *(const int32_t *)(b + 4 + 12 + sizeof(struct ndr_record));
		int kr = machc_set_special((uint32_t)which, name);
		if (trace)
			pd_log("pdlinux:   task_set_special_port %d %x -> %d\n", which, name, kr);
		return reply_simple(buf, &copy, kr);
	}
	case 3211: { // mach_port_get_set_status(task, set): the members as an out-of-line array of names
		const uint32_t *body = (const uint32_t *)((const uint8_t *)buf + sizeof(struct msg_header) + sizeof(struct ndr_record));
		uint32_t names[256];
		int n = machc_set_members(body[0], names, 256);
		if (n < 0)
			return reply_simple(buf, &copy, 17); // KERN_INVALID_RIGHT
		void *mem = n ? mmap(NULL, (size_t)n * 4, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) : NULL;
		if (mem == MAP_FAILED)
			return reply_simple(buf, &copy, 6);
		if (n)
			memcpy(mem, names, (size_t)n * 4);
		struct __attribute__((packed)) {
			struct msg_header head;
			uint32_t count;
			uint64_t address;
			uint8_t deallocate, copy, pad, type;
			uint32_t size;
			struct ndr_record ndr;
			uint32_t cnt;
		} *r = buf;
		memset(r, 0, sizeof(*r));
		r->head.bits = (MACH_MSG_TYPE_PORT_SEND_ONCE << 8) | 0x80000000u;
		r->head.size = sizeof(*r);
		r->head.local = copy.local;
		r->head.id = copy.id + 100;
		r->count = 1;
		r->address = (uint64_t)mem;
		r->deallocate = 0, r->copy = 1, r->type = 1; // MACH_MSG_VIRTUAL_COPY, MACH_MSG_OOL_DESCRIPTOR
		r->size = (uint32_t)n * 4;
		r->ndr = ndr;
		r->cnt = (uint32_t)n;
		return MACH_MSG_SUCCESS;
	}
	case 3209: { // mach_port_peek(task, name, trailer_type, seqno, trailer_size): KERN_FAILURE for an empty queue
		const uint32_t *body = (const uint32_t *)((const uint8_t *)buf + sizeof(struct msg_header) + sizeof(struct ndr_record));
		uint32_t name = body[0];
		int q = machc_peek(name);
		if (q < 0)
			return reply_simple(buf, &copy, 15);
		if (q == 0)
			return reply_simple(buf, &copy, KERN_FAILURE);
		// the first message's sequence number, size and id are not kept: zeros, with a bare trailer
		struct __attribute__((packed)) {
			struct msg_header head;
			struct ndr_record ndr;
			int32_t ret;
			uint32_t seqno, size;
			int32_t id;
			uint32_t trailer_count;
			uint32_t trailer[2];
		} *r = buf;
		memset(r, 0, sizeof(*r));
		r->head.bits = MACH_MSG_TYPE_PORT_SEND_ONCE << 8;
		r->head.size = sizeof(*r);
		r->head.local = copy.local;
		r->head.id = copy.id + 100;
		r->ndr = ndr;
		r->trailer_count = 8;
		r->trailer[1] = 8; // MACH_MSG_TRAILER_FORMAT_0, 8 bytes
		return MACH_MSG_SUCCESS;
	}
	case 3217: { // mach_port_get_attributes(task, name, flavor, count): the receive status, with the queued count
		const uint32_t *body = (const uint32_t *)((const uint8_t *)buf + sizeof(struct msg_header) + sizeof(struct ndr_record));
		uint32_t name = body[0], flavor = body[1], want = body[2];
		if (flavor != 2) // MACH_PORT_RECEIVE_STATUS; limits and the rest are not kept
			return reply_simple(buf, &copy, 4);
		int q = machc_peek(name);
		if (q < 0)
			return reply_simple(buf, &copy, 15);
		struct {
			struct msg_header head;
			struct ndr_record ndr;
			int32_t ret;
			uint32_t cnt;
			uint32_t info[10];
		} *r = buf;
		uint32_t cnt = want < 10 ? want : 10;
		memset(r, 0, sizeof(*r));
		r->head.bits = MACH_MSG_TYPE_PORT_SEND_ONCE << 8;
		r->head.size = (uint32_t)(sizeof(struct msg_header) + sizeof(struct ndr_record) + 8 + cnt * 4);
		r->head.local = copy.local;
		r->head.id = copy.id + 100;
		r->ndr = ndr;
		r->cnt = cnt;
		r->info[3] = 5;          // mps_qlimit: MACH_PORT_QLIMIT_DEFAULT
		r->info[4] = (uint32_t)q; // mps_msgcount
		return MACH_MSG_SUCCESS;
	}
	case 3402: { // task_threads(task): out of line array of thread ports, just the calling thread, the only one whose
		// state this process can name, which is what libobjc's cache collection compares against its own
		uint32_t *mem = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		if (mem == MAP_FAILED)
			return reply_simple(buf, &copy, 6);
		mem[0] = thread_port;
		struct __attribute__((packed)) {
			struct msg_header head;
			uint32_t count;
			uint64_t address;
			uint8_t deallocate, copy, disposition, type;
			uint32_t size;
			struct ndr_record ndr;
			uint32_t cnt;
		} *r = buf;
		memset(r, 0, sizeof(*r));
		r->head.bits = (MACH_MSG_TYPE_PORT_SEND_ONCE << 8) | 0x80000000u;
		r->head.size = sizeof(*r);
		r->head.local = copy.local;
		r->head.id = copy.id + 100;
		r->count = 1;
		r->address = (uint64_t)mem;
		r->deallocate = 1, r->copy = 0, r->disposition = MACH_MSG_TYPE_PORT_SEND, r->type = 2; // MACH_MSG_OOL_PORTS_DESCRIPTOR
		r->size = 1;
		r->ndr = ndr;
		r->cnt = 1;
		return MACH_MSG_SUCCESS;
	}
	case 216: // host_statistics, the same flavors in their 32-bit forms
	case 219: // host_statistics64
		return host_statistics(buf, &copy);
	case 204: { // host_processor_info(host, flavor): PROCESSOR_CPU_LOAD_INFO, the ticks of every cpu, out of line
		const int32_t *body = (const int32_t *)((const uint8_t *)buf + sizeof(struct msg_header) + sizeof(struct ndr_record));
		if (body[0] != 2)
			return reply_simple(buf, &copy, KERN_INVALID_ARGUMENT);
		long cpus = pdlinux_cpus();
		uint32_t *mem = mmap(NULL, (size_t)cpus * 16 + 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		if (mem == MAP_FAILED)
			return reply_simple(buf, &copy, 6);
		FILE *f = fopen("/proc/stat", "r");
		char line[512];
		long n = 0;
		while (f && fgets(line, sizeof(line), f) && n < cpus) {
			unsigned long long u, ni, sy, id;
			int cpu;
			if (sscanf(line, "cpu%d %llu %llu %llu %llu", &cpu, &u, &ni, &sy, &id) == 5) {
				// CPU_STATE_USER, SYSTEM, IDLE, NICE, in ticks of 10 ms as Darwin counts them
				mem[4 * n] = (uint32_t)u, mem[4 * n + 1] = (uint32_t)sy, mem[4 * n + 2] = (uint32_t)id, mem[4 * n + 3] = (uint32_t)ni;
				n++;
			}
		}
		if (f)
			fclose(f);
		struct __attribute__((packed)) {
			struct msg_header head;
			uint32_t count;
			uint64_t address;
			uint8_t deallocate, copy, pad, type;
			uint32_t size;
			struct ndr_record ndr;
			uint32_t cpu_count, info_count;
		} *r = buf;
		memset(r, 0, sizeof(*r));
		r->head.bits = (MACH_MSG_TYPE_PORT_SEND_ONCE << 8) | 0x80000000u;
		r->head.size = sizeof(*r);
		r->head.local = copy.local;
		r->head.id = copy.id + 100;
		r->count = 1;
		r->address = (uint64_t)mem;
		r->deallocate = 1, r->copy = 1, r->type = 1; // MACH_MSG_VIRTUAL_COPY, MACH_MSG_OOL_DESCRIPTOR
		r->size = (uint32_t)n * 16;
		r->ndr = ndr;
		r->cpu_count = (uint32_t)n;
		r->info_count = (uint32_t)n * 4;
		return MACH_MSG_SUCCESS;
	}
	case 3403: { // _kernelrpc_mach_ports_register3(task, port1, port2, port3): three port descriptors, kept for children
		const uint8_t *b = (const uint8_t *)buf + sizeof(struct msg_header) + 4;
		uint32_t set[3];

		for (int i = 0; i < 3; i++)
			set[i] = *(const uint32_t *)(b + 12 * i);
		return reply_simple(buf, &copy, machc_set_registered(set));
	}
	case 3404: { // _kernelrpc_mach_ports_lookup3(task): the registered ports, three descriptors
		uint32_t got[3] = { 0, 0, 0 };

		if (machc_get_registered(got) != 0)
			return reply_simple(buf, &copy, KERN_FAILURE);
		struct __attribute__((packed)) {
			struct msg_header head;
			uint32_t count;
			struct {
				uint32_t name, pad1;
				uint16_t pad2;
				uint8_t disposition, type;
			} port[3];
		} *r = buf;
		memset(r, 0, sizeof(*r));
		r->head.bits = MACH_MSGH_BITS_COMPLEX | (MACH_MSG_TYPE_PORT_SEND_ONCE << 8);
		r->head.size = sizeof(*r);
		r->head.local = copy.local;
		r->head.id = copy.id + 100;
		r->count = 3;
		for (int i = 0; i < 3; i++) {
			r->port[i].name = got[i];
			r->port[i].disposition = MACH_MSG_TYPE_PORT_SEND;
			r->port[i].type = MACH_MSG_PORT_DESCRIPTOR;
		}
		return MACH_MSG_SUCCESS;
	}
	case 4817: { // mach_make_memory_entry_64(task, &size, offset, permission, &handle, parent): a new entry for NAMED_CREATE
		const uint8_t *b = (const uint8_t *)buf + sizeof(struct msg_header) + 4 + 12 + sizeof(struct ndr_record);
		uint64_t size;
		int32_t permission;
		uint32_t name = 0;
		int kr;

		uint64_t offset;

		memcpy(&size, b, 8);
		memcpy(&offset, b + 8, 8);
		memcpy(&permission, b + 16, 4);
		if (!(permission & 0x20000)) { // not MAP_MEM_NAMED_CREATE: an entry for memory this task has mapped, at offset
			size = (size + 4095) & ~4095ull;
			kr = memobj_share(offset, size, permission, &name);
		} else // 0x40000000 is ours: the pages are a dma-buf, for an IOSurface the GPU works in
			kr = (permission & 0x40000000) ? memobj_create_gpu(size, &name) : memobj_create(size, &name);
		if (kr != 0)
			return reply_simple(buf, &copy, kr);
		struct __attribute__((packed)) {
			struct msg_header head;
			uint32_t descriptor_count;
			uint32_t name, pad1;
			uint16_t pad2;
			uint8_t disposition, type;
			struct ndr_record ndr;
			uint64_t size;
		} *r = buf; // a reply carrying a port has no return code, the NDR record and the out values follow the descriptor
		memset(r, 0, sizeof(*r));
		r->head.bits = MACH_MSGH_BITS_COMPLEX | (MACH_MSG_TYPE_PORT_SEND_ONCE << 8);
		r->head.size = sizeof(*r);
		r->head.local = copy.local;
		r->head.id = copy.id + 100;
		r->descriptor_count = 1;
		r->name = name;
		r->disposition = MACH_MSG_TYPE_PORT_SEND;
		r->type = MACH_MSG_PORT_DESCRIPTOR;
		r->ndr = ndr;
		r->size = size;
		return MACH_MSG_SUCCESS;
	}
	case 4807: { // mach_vm_copy(task, source, size, dest): a bad address fails instead of faulting
		const uint8_t *b = (const uint8_t *)buf + sizeof(struct msg_header) + sizeof(struct ndr_record);
		uint64_t source, size, dest;

		memcpy(&source, b, 8);
		memcpy(&size, b + 8, 8);
		memcpy(&dest, b + 16, 8);
		struct iovec from = { (void *)source, size }, to = { (void *)dest, size };
		long n = process_vm_writev(getpid(), &from, 1, &to, 1, 0);
		return reply_simple(buf, &copy, n == (long)size ? KERN_SUCCESS : KERN_INVALID_ADDRESS);
	}
	case 4811: { // mach_vm_map(task, &address, size, mask, flags, object, offset, copy, cur, max, inherit)
		const uint8_t *b = (const uint8_t *)buf + sizeof(struct msg_header);
		uint32_t object = *(const uint32_t *)(b + 4);
		const uint8_t *p = b + 4 + 12 + sizeof(struct ndr_record);
		uint64_t address, size, offset;
		int32_t flags, cur, max;
		int kr;

		memcpy(&address, p, 8);
		memcpy(&size, p + 8, 8);
		memcpy(&flags, p + 24, 4);
		memcpy(&offset, p + 28, 8);
		memcpy(&cur, p + 40, 4);
		memcpy(&max, p + 44, 4);
		kr = memobj_map(object, &address, size, flags, offset, cur, max);
		if (kr != 0)
			return reply_simple(buf, &copy, kr);
		struct __attribute__((packed)) {
			struct msg_header head;
			struct ndr_record ndr;
			int32_t ret;
			uint64_t address;
		} *r = buf;
		memset(r, 0, sizeof(*r));
		r->head.bits = MACH_MSG_TYPE_PORT_SEND_ONCE << 8;
		r->head.size = sizeof(*r);
		r->head.local = copy.local;
		r->head.id = copy.id + 100;
		r->ndr = ndr;
		r->address = address;
		return MACH_MSG_SUCCESS;
	}
	case 4813: { // mach_vm_remap(task, &address, size, mask, flags, src_task, src_address, copy, &cur, &max, inherit)
		const uint8_t *b = (const uint8_t *)buf + sizeof(struct msg_header);
		const uint8_t *p = b + 4 + 12 + sizeof(struct ndr_record);
		uint64_t address, size, source;
		int32_t flags, copying;
		int kr;

		memcpy(&address, p, 8);
		memcpy(&size, p + 8, 8);
		memcpy(&flags, p + 24, 4);
		memcpy(&source, p + 28, 8);
		memcpy(&copying, p + 36, 4);
		kr = memobj_remap(source, &address, size, flags, copying);
		if (kr != 0)
			return reply_simple(buf, &copy, kr);
		struct __attribute__((packed)) {
			struct msg_header head;
			struct ndr_record ndr;
			int32_t ret;
			uint64_t address;
			int32_t cur, max;
		} *r = buf;
		memset(r, 0, sizeof(*r));
		r->head.bits = MACH_MSG_TYPE_PORT_SEND_ONCE << 8;
		r->head.size = sizeof(*r);
		r->head.local = copy.local;
		r->head.id = copy.id + 100;
		r->ndr = ndr;
		r->address = address;
		r->cur = 3, r->max = 7; // read and write, all rights the memory could have
		return MACH_MSG_SUCCESS;
	}
	case 3213: { // mach_port_request_notification(task, name, id, sync, notify): the previous right comes back as a port
		const uint8_t *b = (const uint8_t *)buf + sizeof(struct msg_header);
		uint32_t notify = *(const uint32_t *)(b + 4), disp = b[4 + 10];
		uint32_t name = *(const uint32_t *)(b + 24), id = *(const uint32_t *)(b + 28), sync = *(const uint32_t *)(b + 32);
		uint32_t prev = 0;
		int kr = 0;

		if (machc_is_broker_name(name) && (!notify || machc_is_broker_name(notify)))
			kr = machc_request_notification(name, id, sync, notify, disp, &prev);
		if (kr)
			return reply_simple(buf, &copy, kr);
		struct __attribute__((packed)) {
			struct msg_header head;
			uint32_t count;
			uint32_t name, pad1;
			uint16_t pad2;
			uint8_t disposition, type;
		} *r = buf;
		memset(r, 0, sizeof(*r));
		r->head.bits = MACH_MSGH_BITS_COMPLEX | (MACH_MSG_TYPE_PORT_SEND_ONCE << 8);
		r->head.size = sizeof(*r);
		r->head.local = copy.local;
		r->head.id = copy.id + 100;
		r->count = 1;
		r->name = prev;
		r->disposition = MACH_MSG_TYPE_PORT_SEND_ONCE;
		r->type = MACH_MSG_PORT_DESCRIPTOR;
		return MACH_MSG_SUCCESS;
	}
	case 3218: // mach_port_set_attributes: queue limits and the like, nothing to keep here
	case 3229: // mach_port_set_context
	case 3420: // task_policy_set
	case 414: // host_set_exception_ports: no host-wide exception handling to feed
	case 3413: // task_set_exception_ports: exceptions reach the loader's own handlers, nothing to register
		return reply_simple(buf, &copy, KERN_SUCCESS);
	case 412: // host_get_special_port: this host keeps no special ports for callers
		return reply_simple(buf, &copy, KERN_FAILURE);
	default:
		pd_log("pdlinux: Mach message %d to port %x not answered yet\n", copy.id, remote);
		return reply_simple(buf, &copy, MIG_BAD_ID);
	}
}
