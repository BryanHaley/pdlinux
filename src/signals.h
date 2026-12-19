// signals.h - Darwin signal actions, masks and delivery on top of Linux signals
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#ifndef PDLINUX_SIGNALS_H
#define PDLINUX_SIGNALS_H

#include <signal.h>
#include <stdint.h>

int darwin_signal_to_linux(int sig);
int darwin_signal_from_linux(int sig);
void darwin_signal_observe(int sig);
uint64_t darwin_signal_count(int sig);
long darwin_sigaction(int sig, const void *nsa, void *osa);
long darwin_sigprocmask(int how, const uint32_t *set, uint32_t *oset);
long darwin_sigsuspend(uint32_t mask);
uint64_t darwin_mask_to_linux(uint32_t mask);
long darwin_sigwait(const uint32_t *set, int *sig);
long darwin_sigpending(uint32_t *set);
void signals_chain(int sig, siginfo_t *si, void *ctx);
long darwin_sigaltstack(const void *ss, void *oss);

#endif
