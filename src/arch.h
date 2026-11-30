// arch.h - the host CPU's side of a trapped Darwin call: where the arguments, results and stack arguments live
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#ifndef PDLINUX_ARCH_H
#define PDLINUX_ARCH_H

#define _GNU_SOURCE
#include <stdint.h>
#include <ucontext.h>

#if defined(__aarch64__)
#define PD_ARM64 1
// the page size the Darwin side sees: 16 KiB whatever the host uses
#define PD_PAGE_SIZE 16384ul
// Darwin pointers stay below this
#define PD_VA_LIMIT (1ull << 36)
#define PD_PSTATE_C (1ul << 29)

static inline unsigned long *arch_regs(ucontext_t *uc) { return (unsigned long *)uc->uc_mcontext.regs; }
static inline void arch_args(ucontext_t *uc, long *a) { for (int i = 0; i < 6; i++) a[i] = (long)uc->uc_mcontext.regs[i]; }
// arguments past the sixth: x6 and x7 carry the seventh and eighth, the rest are on the stack
static inline long arch_stack_arg(ucontext_t *uc, int i)
{
	return i < 2 ? (long)uc->uc_mcontext.regs[6 + i] : *(long *)(uc->uc_mcontext.sp + 8 * (i - 2));
}
static inline unsigned long arch_pc(ucontext_t *uc) { return uc->uc_mcontext.pc; }
static inline unsigned long arch_fp(ucontext_t *uc) { return uc->uc_mcontext.regs[29]; }
static inline long arch_ret0(ucontext_t *uc) { return (long)uc->uc_mcontext.regs[0]; }
static inline void arch_set_ret0(ucontext_t *uc, long v) { uc->uc_mcontext.regs[0] = (unsigned long)v; }
static inline void arch_set_ret1(ucontext_t *uc, long v) { uc->uc_mcontext.regs[1] = (unsigned long)v; }
static inline void arch_set_carry(ucontext_t *uc, int on)
{
	if (on)
		uc->uc_mcontext.pstate |= PD_PSTATE_C;
	else
		uc->uc_mcontext.pstate &= ~PD_PSTATE_C;
}
#else
#define PD_PAGE_SIZE 4096ul

static inline unsigned long *arch_regs(ucontext_t *uc) { return (unsigned long *)uc->uc_mcontext.gregs; }
static inline void arch_args(ucontext_t *uc, long *a)
{
	greg_t *r = uc->uc_mcontext.gregs;
	long v[6] = { r[REG_RDI], r[REG_RSI], r[REG_RDX], r[REG_R10], r[REG_R8], r[REG_R9] };
	for (int i = 0; i < 6; i++) a[i] = v[i];
}
static inline long arch_stack_arg(ucontext_t *uc, int i) { return *(long *)(uc->uc_mcontext.gregs[REG_RSP] + 8 + 8 * i); }
static inline unsigned long arch_pc(ucontext_t *uc) { return uc->uc_mcontext.gregs[REG_RIP]; }
static inline unsigned long arch_fp(ucontext_t *uc) { return uc->uc_mcontext.gregs[REG_RBP]; }
static inline long arch_ret0(ucontext_t *uc) { return uc->uc_mcontext.gregs[REG_RAX]; }
static inline void arch_set_ret0(ucontext_t *uc, long v) { uc->uc_mcontext.gregs[REG_RAX] = v; }
static inline void arch_set_ret1(ucontext_t *uc, long v) { uc->uc_mcontext.gregs[REG_RDX] = v; }
static inline void arch_set_carry(ucontext_t *uc, int on)
{
	if (on)
		uc->uc_mcontext.gregs[REG_EFL] |= 1;
	else
		uc->uc_mcontext.gregs[REG_EFL] &= ~(greg_t)1;
}
#endif

#ifdef PD_ARM64
#define PD_THREAD_INIT() arch_init_thread()
#define PD_THREAD_EXIT() arch_exit_thread()
#else
#define PD_THREAD_INIT() ((void)0)
#define PD_THREAD_EXIT() ((void)0)
#endif
#define PD_PAGE_MASK (PD_PAGE_SIZE - 1)
#define PD_ROUND_UP(x) (((x) + PD_PAGE_MASK) & ~PD_PAGE_MASK)

#ifdef PD_ARM64
#include <signal.h>
// the arm64 pieces: lowering of Darwin code as it is mapped, the traps that stand in for svc, PAC emulation, TLS
void arch_lower_range(void *addr, size_t len, int is_file, int fd, uint64_t fileoff);
void arch_lower_file_buffer(uint8_t *buf, size_t len);
int pdlinux_lowered_file(int srcfd);
void arch_lower_image(uint64_t slide, const uint8_t *macho, size_t len);
void pdlinux_trap_entry(ucontext_t *uc);
int arch_trap_syscall(int sig, siginfo_t *si, ucontext_t *uc, void (*dispatch)(ucontext_t *));
int arch_emulate_ill(ucontext_t *uc);
int arch_emulate_cpu(ucontext_t *uc, uint32_t instr);
void arch_install_handler(int sig, void *ksa);
void arch_set_tsd_base(uint64_t base);
void arch_init_thread(void);
void arch_exit_thread(void);
void arch_init_process(void);
void arch_seccomp_net(void);
extern __thread uint64_t pd_darwin_tp;
#endif

#endif
