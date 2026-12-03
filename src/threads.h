// threads.h - Darwin's bsdthread calls on host threads
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#ifndef PDLINUX_THREADS_H
#define PDLINUX_THREADS_H

#include <stdint.h>
#include <ucontext.h>

extern __thread uint32_t thread_port;

void darwin_bsdthread_register(uint64_t start, const void *data, uint64_t size);
uint32_t darwin_thread_port_tid(uint32_t port);
int darwin_thread_trap_setup(void);
#define TRAP_STACK (256 * 1024)
int darwin_on_trap_stack(uint64_t sp);
void darwin_set_trap_stack(void *base);
void *darwin_trap_stack(void);
long darwin_bsdthread_create(uint64_t func, uint64_t arg, uint64_t stack, uint64_t pthread, uint64_t flags);
long darwin_bsdthread_terminate(uint64_t stack, uint64_t size, uint32_t port, uint32_t sem,
                                int (*signal_semaphore)(uint32_t));

void darwin_workq_register(uint64_t wqthread, uint64_t pthsize);
long darwin_workq_request(int count, uint64_t pp);
int darwin_workq_park(uint64_t *regs);
struct kevent_qos_s;
void darwin_workq_reenter(uint64_t *regs, const struct kevent_qos_s *events, int n);
uint64_t darwin_workq_current_workloop(void);
void threads_set_entry_regs(ucontext_t *uc, const uint64_t *regs);
void darwin_workq_after_fork(void);

#endif
