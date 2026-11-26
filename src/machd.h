// machd.h - the Mach IPC broker's protocol, shared by the broker and the loader's client side
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause

#ifndef PDLINUX_MACHD_H
#define PDLINUX_MACHD_H

#include <stddef.h>
#include <stdint.h>

#define MACHD_MAX_MSG (256 * 1024)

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

// the most one message can take on the wire: the header, a body and an out-of-line part of the largest size each, a trailer
#define MACHD_MAX_WIRE (sizeof(struct machd_wire) + MACHD_MAX_MSG * 2 + 128)

void machd_path(char *buf, size_t size);
int machd_main(const char *path);

#endif
