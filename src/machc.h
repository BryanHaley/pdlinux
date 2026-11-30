// machc.h - the client side of the Mach IPC broker
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#ifndef PDLINUX_MACHC_H
#define PDLINUX_MACHC_H

#include <stdint.h>

struct machc_header {
	uint32_t bits, remote, local, voucher;
	int32_t id;
};

// names the broker hands out carry generation bits 0x0f; task, thread, host, clock and semaphore names do not
int machc_is_broker_name(uint32_t name);
void machc_set_exec_task(uint32_t id);
uint32_t machc_task(void);
void machc_before_fork(void);
void machc_after_fork(void);

int machc_alloc(int with_send, uint32_t *name);
int machc_insert_send(uint32_t name);
int machc_mod_refs(uint32_t name, uint32_t right, int32_t delta);
int machc_dealloc(uint32_t name);
int machc_destruct(uint32_t name, int32_t srdelta);
int machc_get_special(uint32_t which, uint32_t *name);
int machc_set_special(uint32_t which, uint32_t name);
int machc_send(const struct machc_header *hdr, const void *msg, uint32_t size);
int machc_recv(uint32_t name, void *out, uint32_t max, int32_t timeout_ms, uint32_t trailer_elements, int large);

uint32_t machc_timer_create(void);
int machc_timer_arm(uint32_t name, uint64_t deadline, uint64_t *previous, int cancel);
int machc_timer_destroy(uint32_t name);

int machc_alloc_set(uint32_t *name);
int machc_list_pids(uint32_t *pairs, int max);
int machc_move_member(uint32_t member, uint32_t set, uint32_t mode);
int machc_peek(uint32_t name);
uint32_t machc_broker_pid(void);
int machc_port_id(uint32_t name, uint32_t *id);
int machc_request_notification(uint32_t name, uint32_t id, uint32_t sync, uint32_t notify, uint32_t disp, uint32_t *previous);
int machc_set_registered(const uint32_t names[3]);
int machc_get_registered(uint32_t names[3]);
int machc_type(uint32_t name, uint32_t *rights);
int machc_set_members(uint32_t set, uint32_t *names, int max);

long machc_pid_to_darwin(long linux_pid);
long machc_pid_to_linux(long darwin_pid);

uint32_t machc_task_port(void);
int machc_pid_for_task(uint32_t name, int *pid);

int machc_set_child_special(uint32_t which, uint32_t name);

// the descriptor behind a memory entry of the GPU kind: put by its maker once, fetched as a new descriptor by any task naming the entry
int machc_memfd_put(uint32_t name, int fd);
int machc_memfd_get(uint32_t name, int *fd);

#endif
