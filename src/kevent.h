// kevent.h - the workqueue kqueue libdispatch registers on
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#ifndef PDLINUX_KEVENT_H
#define PDLINUX_KEVENT_H

#include <stdint.h>

// xnu's struct kevent_qos_s, 72 bytes
struct kevent_qos_s {
	uint64_t ident;
	int16_t filter;
	uint16_t flags;
	int32_t qos;
	uint64_t udata;
	uint32_t fflags;
	uint32_t xflags;
	int64_t data;
	uint64_t ext[4];
};

long darwin_kevent_changes(const struct kevent_qos_s *changes, int nchanges, struct kevent_qos_s *out, int nout,
                           unsigned flags);

long darwin_kqueue(void);
long darwin_kevent_fd(int fd, const struct kevent_qos_s *changes, int nchanges, struct kevent_qos_s *out, int nout,
                      int64_t timeout_ns);

int darwin_kqueue_ready(int fd);
void darwin_kevent_after_fork(void);

// in threads.c: a kevent worker for these events, as the kernel starts one
int darwin_workq_manager_busy(void);
void darwin_kevent_wake(void);
void darwin_workq_kevent(const struct kevent_qos_s *events, int n);
void darwin_workq_workloop(uint64_t id, const struct kevent_qos_s *events, int n, uint32_t qos);
long darwin_kevent_id(uint64_t id, const struct kevent_qos_s *changes, int nchanges, struct kevent_qos_s *out, int nout);
void darwin_kevent_fd_closed(int fd);
void darwin_kevent_fd_dup(int from, int to);
int darwin_kevent_workloop_return(uint64_t id, const struct kevent_qos_s *changes, int nchanges,
                                  struct kevent_qos_s *errs, int nerrs);

#endif
