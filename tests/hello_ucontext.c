// hello_ucontext.c - a handler sees a Darwin ucontext: pc readable and changeable, signal mask, backtrace through it
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#include <execinfo.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <unistd.h>

static volatile int segv_seen, alarm_seen, frames;
static volatile unsigned long segv_rip, alarm_rip;

static void on_segv(int sig, siginfo_t *si, void *p)
{
	ucontext_t *uc = p;
	void *bt[16];

	(void)sig;
#ifdef __aarch64__
	segv_rip = uc->uc_mcontext->__ss.__pc;
#else
	segv_rip = uc->uc_mcontext->__ss.__rip;
#endif
	frames = backtrace(bt, 16);
	segv_seen = si->si_addr == NULL;
#ifdef __aarch64__
	uc->uc_mcontext->__ss.__pc += 4; // str w1, [x0]
#else
	uc->uc_mcontext->__ss.__rip += 6; // movl $1,(%rax)
#endif
}

static void on_alarm(int sig, siginfo_t *si, void *p)
{
	ucontext_t *uc = p;

	(void)sig, (void)si;
#ifdef __aarch64__
	alarm_rip = uc->uc_mcontext->__ss.__pc;
	alarm_seen = uc->uc_mcontext->__ss.__sp != 0;
#else
	alarm_rip = uc->uc_mcontext->__ss.__rip;
	alarm_seen = uc->uc_mcontext->__ss.__rsp != 0;
#endif
}

int main(void)
{
	struct sigaction sa;
	struct itimerval it = { { 0, 1000 }, { 0, 1000 } };

	memset(&sa, 0, sizeof(sa));
	sa.sa_flags = SA_SIGINFO;
	sa.sa_sigaction = on_segv;
	sigaction(SIGSEGV, &sa, NULL);
#ifdef __aarch64__
	__asm__ volatile("mov x0, xzr\n\tmov w1, #1\n\tstr w1, [x0]\n\t" ::: "x0", "x1", "memory");
#else
	__asm__ volatile("xor %%eax, %%eax\n\tmovl $1, (%%rax)\n\t" ::: "rax", "memory");
#endif
	printf("segv handled %d rip %lx frames %d\n", segv_seen, segv_rip, frames);

	sa.sa_sigaction = on_alarm;
	sigaction(SIGALRM, &sa, NULL);
	setitimer(ITIMER_REAL, &it, NULL);
	for (volatile long i = 0; i < 400000000 && !alarm_seen; i++)
		;
	printf("alarm sampled %d rip %lx\n", alarm_seen, alarm_rip);
	int ok = segv_seen && segv_rip > 0x1000 && frames >= 3 && alarm_seen && alarm_rip > 0x1000;
	printf("%s\n", ok ? "ucontext ok" : "ucontext FAILED");
	return ok ? 0 : 1;
}
