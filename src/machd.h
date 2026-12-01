// machd.h - the Mach IPC broker's protocol, shared by the broker and the loader's client side
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#ifndef PDLINUX_MACHD_H
#define PDLINUX_MACHD_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define MACHD_MAX_MSG (256 * 1024)
// out-of-line memory in one message, a large Mojo payload travels this way
#define MACHD_MAX_OOL (32 * 1024 * 1024)

enum {
	MACHD_HELLO = 1, MACHD_ATTACH, MACHD_ALLOC, MACHD_INSERT_SEND, MACHD_MOD_REFS, MACHD_DEALLOC, MACHD_DESTRUCT,
	MACHD_TYPE, MACHD_GET_SPECIAL, MACHD_SET_SPECIAL, MACHD_SEND, MACHD_RECV, MACHD_ALLOC_SET, MACHD_MOVE_MEMBER,
	MACHD_PEEK, MACHD_PID_TO_DARWIN, MACHD_PID_TO_LINUX, MACHD_TASK_PORT, MACHD_PID_FOR_TASK, MACHD_SET_CHILD_SPECIAL, MACHD_FORK_SNAPSHOT,
	MACHD_SET_MEMBERS, MACHD_LIST_PIDS, MACHD_PORT_ID, MACHD_SET_REGISTERED, MACHD_GET_REGISTERED, MACHD_REQUEST_NOTIFY,
	// a descriptor of the memory behind a memory entry (a dma-buf), put once and fetched by any task naming the entry
	MACHD_MEMFD_PUT, MACHD_MEMFD_GET,
};

// the rights a port field carries in flight, as a received descriptor names them
#define MACHD_PORT_RECEIVE 16
#define MACHD_PORT_SEND 17
#define MACHD_PORT_SEND_ONCE 18
// the in-process name of a task's own task port, which the client swaps for the broker's port on the way out
#define MACHD_TASK_SELF 0x103

// Mach's return codes, as the client hands them to the program
#define MACHD_KERN_INVALID_ARGUMENT 4
#define MACHD_KERN_RESOURCE_SHORTAGE 6
#define MACHD_KERN_INVALID_NAME 15
#define MACHD_KERN_INVALID_TASK 16
#define MACHD_KERN_INVALID_RIGHT 17
#define MACHD_SEND_NO_BUFFER 0x1000000d
#define MACHD_SEND_INVALID_DEST 0x10000003
#define MACHD_SEND_INVALID_REPLY 0x10000009
#define MACHD_SEND_INVALID_TYPE 0x1000000f
#define MACHD_RCV_INVALID_NAME 0x10004002
#define MACHD_RCV_TIMED_OUT 0x10004003
#define MACHD_RCV_TOO_LARGE 0x10004004
#define MACHD_RCV_PORT_DIED 0x10004009
#define MACHD_RCV_INTERRUPTED 0x10004005

struct machd_request {
	uint32_t op, len;
};

struct machd_reply {
	int32_t status;
	uint32_t len;
};

// a message on the wire: who sent it and the rights its header carries, then the Darwin message itself;
// out-of-line memory travels after the body, each descriptor's address replaced by an offset into it
struct machd_wire {
	uint32_t msg_size, ool_size;
	uint32_t sender_pid, sender_uid, sender_gid;
	uint8_t dest_disp, reply_disp, pad[2];
	uint32_t trailer_size;
	uint8_t msg[];
};

// the most one message can take on the wire: the header, a body, an out-of-line part, a trailer
#define MACHD_MAX_WIRE (sizeof(struct machd_wire) + MACHD_MAX_MSG + MACHD_MAX_OOL + 128)

// a complex message whose descriptor count and out-of-line offsets and sizes fit its body and its out-of-line part:
// a port descriptor takes 12 bytes, an out-of-line one 16 after the 24-byte header and the count
static inline int machd_msg_fits(const uint8_t *msg, uint32_t msg_size, uint32_t ool_size)
{
	uint32_t bits, count, pos = 28;

	if (msg_size < 24)
		return 0;
	memcpy(&bits, msg, 4);
	if (!(bits & 0x80000000u))
		return 1;
	if (msg_size < 28)
		return 0;
	memcpy(&count, msg + 24, 4);
	if (count > (msg_size - 28) / 12)
		return 0;
	for (uint32_t i = 0; i < count; i++) {
		uint8_t type;
		uint64_t off, size;
		uint32_t n;

		if (msg_size - pos < 12)
			return 0;
		type = msg[pos + 11];
		if (type == 0) {
			pos += 12;
			continue;
		}
		if ((type != 1 && type != 2) || msg_size - pos < 16)
			return 0;
		memcpy(&off, msg + pos, 8);
		memcpy(&n, msg + pos + 12, 4);
		size = (uint64_t)n * (type == 2 ? 4 : 1);
		if (off > ool_size || size > ool_size - off)
			return 0;
		pos += 16;
	}
	return 1;
}

// the file behind a memory entry, named by the broker that made it as well as by the port, since every broker numbers its
// ports from 1 and two brokers of one user would share the names
static inline void machd_entry_path(char *path, size_t size, uint32_t broker_pid, uint32_t port)
{
	snprintf(path, size, "/dev/shm/pdlinux.%u.%u.me%u", (unsigned)getuid(), broker_pid, port);
}

// the file of a memory entry made read-only has a mark beside it, a file of the same name and a .ro suffix
static inline void machd_entry_unlink(uint32_t broker_pid, uint32_t port)
{
	char path[104];

	machd_entry_path(path, 96, broker_pid, port);
	unlink(path);
	strcat(path, ".ro");
	unlink(path);
}

void machd_path(char *buf, size_t size);
int machd_main(const char *path);

#endif
