// signals.c - Darwin signal actions, masks and delivery on top of Linux signals
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#define _GNU_SOURCE
#include <ucontext.h>
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "arch.h"
#include "darwin_syscalls.h"
#include "signals.h"
#include "threads.h"

// the selector syscall user dispatch reads, owned by darwin_syscalls.c
extern __thread volatile char dispatch_selector;
extern void pdlinux_restorer(void);

// the signals the emulation rides on, never blocked: the system call trap, and on arm64 the brk that stands for svc and
// the undefined-instruction trap that emulates what the CPU lacks
#ifdef PD_ARM64
#define PD_UNBLOCKABLE ((1ull << (SIGSYS - 1)) | (1ull << (SIGTRAP - 1)) | (1ull << (SIGILL - 1)))
#else
#define PD_UNBLOCKABLE (1ull << (SIGSYS - 1))
#endif
#define SELECTOR_ALLOW 0
#define SELECTOR_BLOCK 1

// Darwin's numbers above 15 differ: URG 16, STOP 17, TSTP 18, CONT 19, CHLD 20, TTIN 21, TTOU 22, IO 23, XCPU 24,
// XFSZ 25, VTALRM 26, PROF 27, WINCH 28, INFO 29, USR1 30, USR2 31; 7 is EMT and 29 INFO, Linux has neither
static const int to_linux[32] = { 0, 1, 2, 3, 4, 5, 6, 0, 8, 9, 7, 11, 31, 13, 14, 15, 23, 19, 20, 18, 17, 21, 22, 29,
                                  24, 25, 26, 27, 28, 0, 10, 12 };
static int to_darwin[65];

int darwin_signal_to_linux(int sig)
{
	return sig > 0 && sig < 32 ? to_linux[sig] : 0;
}

static void init_tables(void)
{
	if (to_darwin[2])
		return;
	for (int d = 1; d < 32; d++)
		if (to_linux[d])
			to_darwin[to_linux[d]] = d;
}

int darwin_signal_from_linux(int sig)
{
	init_tables();
	return sig > 0 && sig < 65 ? to_darwin[sig] : 0;
}

// the 32-bit Darwin sigset and the Linux one; SIGSYS stays deliverable, the emulation runs on it
static uint64_t mask_to_linux(uint32_t m)
{
	uint64_t out = 0;

	for (int d = 1; d < 32; d++)
		if ((m & (1u << (d - 1))) && to_linux[d])
			out |= 1ull << (to_linux[d] - 1);
	return out & ~PD_UNBLOCKABLE;
}

static uint32_t mask_to_darwin(uint64_t m)
{
	uint32_t out = 0;

	init_tables();
	for (int l = 1; l < 65; l++)
		if ((m & (1ull << (l - 1))) && to_darwin[l])
			out |= 1u << (to_darwin[l] - 1);
	return out;
}

#define D_SA_ONSTACK 0x1
#define D_SA_RESTART 0x2
#define D_SA_RESETHAND 0x4
#define D_SA_NOCLDSTOP 0x8
#define D_SA_NODEFER 0x10
#define D_SA_NOCLDWAIT 0x20
#define D_SA_SIGINFO 0x40
#define L_SA_RESTORER 0x04000000

struct kernel_sigaction {
	void *handler;
	unsigned long flags;
	void (*restorer)(void);
	uint64_t mask;
};

struct action {
	uint64_t handler;
	uint32_t mask;
	int32_t flags;
};

static struct action actions[32];

// kqueue signal sources: how often each signal arrived, and which are watched
static volatile uint64_t arrivals[32];
static volatile int observed[32];

// Darwin's siginfo: signo, errno, code, pid, uid, status, addr, value, band, padding, 104 bytes
struct darwin_siginfo {
	int32_t signo, err, code, pid;
	uint32_t uid;
	int32_t status;
	uint64_t addr, value;
	int64_t band;
	uint64_t pad[7];
};

typedef void (*darwin_handler)(int, struct darwin_siginfo *, void *);

// Darwin's x86_64 ucontext as a handler sees it: the mcontext is an exception state of 16 bytes, the 21 thread
// registers and a 524-byte float state whose bytes 8 to 520 are the FXSAVE image
struct darwin_ucontext {
	int32_t onstack;
	uint32_t sigmask;
	uint64_t stack_sp, stack_size;
	int32_t stack_flags, pad;
	uint64_t link, mcsize, mcontext;
};

#ifdef PD_ARM64
// Darwin's arm64 mcontext: exception state, thread state (x0-x28, fp, lr, sp, pc, cpsr) and NEON state
struct darwin_mcontext {
	uint64_t far;
	uint32_t esr, exception;
	uint64_t x[29], fp, lr, sp, pc;
	uint32_t cpsr, flags;
	uint8_t v[32][16];
	uint32_t fpsr, fpcr;
} __attribute__((packed));

// the handler runs with x29 on a two-word record of the interrupted frame, so a frame-pointer walk goes on from the
// handler into the code that was interrupted, TPIDR_EL0 holds the program's TSD base while it runs
// a handler run off the signal stack has that stack cut to end below this frame first, from the handler's stack, as the
// kernel refuses the change while on it: the traps of its system calls then land under the delivering frame, not on it
void pdlinux_call_handler(void *h, long sig, void *info, void *uc, void *fake, uint64_t tp, uint64_t newsp,
                          const stack_t *cut);
__asm__(".text\n.globl pdlinux_call_handler\n.type pdlinux_call_handler,%function\npdlinux_call_handler:\n"
        "	stp x29, x30, [sp, #-32]!\n	str x19, [sp, #16]\n	mov x19, sp\n"
        "	mov x9, x0\n	mov x0, x1\n	mov x1, x2\n	mov x2, x3\n	mov x29, x4\n"
        "	cbz x6, 1f\n	mov sp, x6\n"
        "	cbz x7, 1f\n	mov x10, x0\n	mov x11, x1\n	mov x0, x7\n	mov x1, #0\n	mov x8, #132\n	svc #0\n"
        "	mov x0, x10\n	mov x1, x11\n"
        "1:	msr tpidr_el0, x5\n	blr x9\n"
        "	mov sp, x19\n	mov x10, sp\n	and x10, x10, #~0x3ffff\n	ldr x10, [x10]\n	msr tpidr_el0, x10\n"
        "	ldr x19, [sp, #16]\n	ldp x29, x30, [sp], #32\n	ret\n"
        ".size pdlinux_call_handler,.-pdlinux_call_handler\n");

static struct fpsimd_context *find_fpsimd(ucontext_t *lc)
{
	uint8_t *p = lc->uc_mcontext.__reserved;

	for (int n = 0; n < 8; n++) {
		struct _aarch64_ctx *h = (struct _aarch64_ctx *)p;

		if (h->magic == 0 || p + h->size > lc->uc_mcontext.__reserved + sizeof(lc->uc_mcontext.__reserved))
			return NULL;
		if (h->magic == FPSIMD_MAGIC)
			return (struct fpsimd_context *)p;
		p += h->size;
	}
	return NULL;
}

static void mcontext_out(ucontext_t *lc, siginfo_t *si, struct darwin_mcontext *d)
{
	struct fpsimd_context *fp = find_fpsimd(lc);

	memset(d, 0, sizeof(*d));
	d->far = (uint64_t)si->si_addr;
	for (int i = 0; i < 29; i++)
		d->x[i] = lc->uc_mcontext.regs[i];
	d->fp = lc->uc_mcontext.regs[29];
	d->lr = lc->uc_mcontext.regs[30];
	d->sp = lc->uc_mcontext.sp;
	d->pc = lc->uc_mcontext.pc;
	d->cpsr = (uint32_t)lc->uc_mcontext.pstate;
	if (fp) {
		memcpy(d->v, fp->vregs, sizeof(d->v));
		d->fpsr = fp->fpsr;
		d->fpcr = fp->fpcr;
	}
}

static void mcontext_in(ucontext_t *lc, const struct darwin_mcontext *d)
{
	struct fpsimd_context *fp = find_fpsimd(lc);

	// x18 is the host's thread pointer while the program runs and is not the program's to change
	for (int i = 0; i < 29; i++)
		if (i != 18)
			lc->uc_mcontext.regs[i] = d->x[i];
	lc->uc_mcontext.regs[29] = d->fp;
	lc->uc_mcontext.regs[30] = d->lr;
	lc->uc_mcontext.sp = d->sp;
	lc->uc_mcontext.pc = d->pc;
	lc->uc_mcontext.pstate = (lc->uc_mcontext.pstate & ~0xf0000000ul) | (d->cpsr & 0xf0000000u);
	if (fp) {
		memcpy(fp->vregs, d->v, sizeof(d->v));
		fp->fpsr = d->fpsr;
		fp->fpcr = d->fpcr;
	}
}
#else
struct darwin_mcontext {
	uint16_t trapno, cpu;
	uint32_t err;
	uint64_t faultvaddr;
	uint64_t ss[21]; // rax rbx rcx rdx rdi rsi rbp rsp r8-r15 rip rflags cs fs gs
	uint8_t fs[524];
} __attribute__((packed));

static const int reg_of[18] = { REG_RAX, REG_RBX, REG_RCX, REG_RDX, REG_RDI, REG_RSI, REG_RBP, REG_RSP, REG_R8, REG_R9,
                                REG_R10, REG_R11, REG_R12, REG_R13, REG_R14, REG_R15, REG_RIP, REG_EFL };

// the handler runs with %rbp on a two-word record of the interrupted frame, so a frame-pointer walk goes on from the
// handler into the code that was interrupted, as it does through Darwin's _sigtramp
// a handler run off the trap stack has the host's signal stack cut to end below this frame first, from the handler's
// stack, as the kernel refuses the change while on it: a nested signal then lands under the delivering frame, not on it
struct handoff { stack_t ss; volatile char *selector; };
void pdlinux_call_handler(void *h, long sig, void *info, void *uc, void *fake, uint64_t newsp, struct handoff *ho);
__asm__(".text\n.globl pdlinux_call_handler\n.type pdlinux_call_handler,@function\npdlinux_call_handler:\n"
        "	push %rbp\n	push %rbx\n	mov %rsp, %rbx\n	push %rdi\n	push %rsi\n	push %rdx\n	push %rcx\n"
        "	mov %r8, %rbp\n	test %r9, %r9\n	jz 1f\n	mov %r9, %rsp\n1:	and $-16, %rsp\n"
        "	mov 24(%rbx), %rdi\n	cmpq $0, 16(%rdi)\n	je 2f\n	xor %esi, %esi\n	mov $131, %eax\n	syscall\n"
        "2:	mov 24(%rbx), %rdi\n	mov 24(%rdi), %rdi\n	movb $1, (%rdi)\n"
        "	mov -8(%rbx), %rax\n	mov -16(%rbx), %rdi\n	mov -24(%rbx), %rsi\n	mov -32(%rbx), %rdx\n"
        "	call *%rax\n	mov %rbx, %rsp\n	pop %rbx\n	pop %rbp\n	ret\n.size pdlinux_call_handler,.-pdlinux_call_handler\n");

#endif

// every caught signal comes here first, then runs the program's handler with its system calls trapping again
struct app_ss { uint64_t sp, size; int32_t flags; };
extern __thread struct app_ss pd_app_ss;
static void deliver(int lsig, siginfo_t *si, void *ctx)
{
#ifndef PD_ARM64
	char saved = dispatch_selector;
	greg_t *g = ((ucontext_t *)ctx)->uc_mcontext.gregs;
#endif
	struct darwin_siginfo info;
	struct darwin_ucontext duc;
	struct darwin_mcontext dmc;
	void *fake[2];
	ucontext_t *lc = ctx;

#ifdef PD_ARM64
	if (lsig == SIGTRAP && arch_trap_syscall(lsig, si, lc, pdlinux_trap_entry))
		return;
	if (lsig == SIGILL && arch_emulate_ill(lc))
		return;
#else
	dispatch_selector = SELECTOR_ALLOW;
#endif
	init_tables();
	int dsig = to_darwin[lsig];
	if (dsig > 0 && dsig < 32)
		__atomic_add_fetch(&arrivals[dsig], 1, __ATOMIC_SEQ_CST);
	if (dsig <= 0 || dsig >= 32 || actions[dsig].handler <= 1) {
#ifndef PD_ARM64
		dispatch_selector = saved;
#else
		// ignored or default after the program set it: the signals the emulation owns must stay installed, so it is done here
		if (actions[dsig].handler == 0 && (lsig == SIGILL || lsig == SIGTRAP || lsig == SIGSEGV || lsig == SIGBUS)) {
			struct kernel_sigaction dfl = { 0 };
			syscall(SYS_rt_sigaction, lsig, &dfl, NULL, 8);
		}
#endif
		return;
	}
	// PDLINUX_TRACE_FAULTS: a fault the program handles itself is reported too, its crash handler may hide it
	if ((lsig == SIGSEGV || lsig == SIGBUS || lsig == SIGILL) && getenv("PDLINUX_TRACE_FAULTS")) {
		pd_log("pdlinux: [%d] signal %d at %p goes to the program's handler\n", (int)gettid(), lsig, si->si_addr);
#ifdef PD_ARM64
		pd_describe_fault("pc", (unsigned long)lc->uc_mcontext.pc);
		unsigned long *fp = (unsigned long *)lc->uc_mcontext.regs[29];
#else
		pd_describe_fault("rip", (unsigned long)g[REG_RIP]);
		unsigned long *fp = (unsigned long *)g[REG_RBP];
#endif
		for (int i = 0; i < 16 && fp && ((unsigned long)fp & 7) == 0 && (unsigned long)fp > 0x1000; i++, fp = (unsigned long *)fp[0])
			pd_describe_fault("ret", fp[1]);
	}
	memset(&info, 0, sizeof(info));
	info.signo = dsig;
	info.err = si->si_errno;
	info.code = si->si_code;
	info.pid = si->si_pid;
	info.uid = si->si_uid;
	info.status = si->si_status;
	info.addr = (uint64_t)si->si_addr;

#ifdef PD_ARM64
	mcontext_out(lc, si, &dmc);
	fake[0] = (void *)lc->uc_mcontext.regs[29];
	fake[1] = (void *)lc->uc_mcontext.pc;
#else
	memset(&dmc, 0, sizeof(dmc));
	dmc.trapno = (uint16_t)g[REG_TRAPNO];
	dmc.err = (uint32_t)g[REG_ERR];
	dmc.faultvaddr = (uint64_t)si->si_addr;
	for (int i = 0; i < 18; i++)
		dmc.ss[i] = (uint64_t)g[reg_of[i]];
	dmc.ss[18] = (uint64_t)g[REG_CSGSFS] & 0xffff;
	if (lc->uc_mcontext.fpregs)
		memcpy(dmc.fs + 8, lc->uc_mcontext.fpregs, 512);
	fake[0] = (void *)g[REG_RBP];
	fake[1] = (void *)g[REG_RIP];
#endif
	memset(&duc, 0, sizeof(duc));
	duc.sigmask = mask_to_darwin(*(uint64_t *)&lc->uc_sigmask);
	uint32_t sigmask_in = duc.sigmask;
#ifdef PD_ARM64
	uint64_t newsp = 0;
	{
		uint64_t isp = lc->uc_mcontext.sp;
		int inside = pd_app_ss.sp && isp >= pd_app_ss.sp && isp < pd_app_ss.sp + pd_app_ss.size;
		int on_host = (isp & ~(uint64_t)0x3ffff) == ((uint64_t)&info & ~(uint64_t)0x3ffff);

		duc.stack_sp = pd_app_ss.sp;
		duc.stack_size = pd_app_ss.size;
		duc.stack_flags = inside ? 1 : pd_app_ss.flags;
		if ((actions[dsig].flags & D_SA_ONSTACK) && !(pd_app_ss.flags & 4) && !inside)
			newsp = (pd_app_ss.sp + pd_app_ss.size) & ~15ull;
		else if (!on_host)
			newsp = (isp - 256) & ~15ull; // under the interrupted frame, where the system would have put the handler
		if (newsp) {
			// the record that links the handler's frame to the interrupted one sits on the handler's stack too
			// (stack walkers keep to one stack), growing downward from the handler's stack pointer
			newsp -= 16;
			((uint64_t *)newsp)[0] = lc->uc_mcontext.regs[29];
			((uint64_t *)newsp)[1] = lc->uc_mcontext.pc;
			fake[0] = (void *)newsp;
			newsp -= 16;
		}
	}
#else
	// the host's signal stack is the trap stack, the program's own one is only recorded and switched to here
	uint64_t newsp = 0;
	{
		uint64_t isp = (uint64_t)g[REG_RSP];
		int inside = pd_app_ss.sp && isp >= pd_app_ss.sp && isp < pd_app_ss.sp + pd_app_ss.size;

		duc.stack_sp = pd_app_ss.sp;
		duc.stack_size = pd_app_ss.size;
		duc.stack_flags = inside ? 1 : pd_app_ss.flags;
		if ((actions[dsig].flags & D_SA_ONSTACK) && !(pd_app_ss.flags & 4) && !inside)
			newsp = (pd_app_ss.sp + pd_app_ss.size) & ~15ull;
		else if (darwin_on_trap_stack((uint64_t)&info) && !darwin_on_trap_stack(isp))
			newsp = (isp - 256) & ~15ull; // below the red zone of the interrupted frame
	}
#endif
	duc.mcsize = sizeof(dmc);
	duc.mcontext = (uint64_t)&dmc;
#ifdef PD_ARM64
	uint64_t handler = actions[dsig].handler;
	// the kernel keeps the emulation's handler for these, so SA_RESETHAND is done here
	if ((actions[dsig].flags & D_SA_RESETHAND) && (lsig == SIGILL || lsig == SIGTRAP))
		actions[dsig].handler = 0;
	stack_t host_ss = { 0 }, cut = { 0 };
	if (newsp && sigaltstack(NULL, &host_ss) == 0 && (host_ss.ss_flags & SS_ONSTACK)) {
		cut.ss_sp = host_ss.ss_sp;
		cut.ss_size = (((uint64_t)&cut - 4096) & ~15ull) - (uint64_t)host_ss.ss_sp;
		if (cut.ss_size < 32768)
			cut.ss_size = 0;
	}
	pdlinux_call_handler((void *)handler, dsig, &info, &duc, newsp ? (void *)(newsp + 16) : fake, pd_darwin_tp, newsp,
	                     cut.ss_size ? &cut : NULL);
	if (cut.ss_size) {
		host_ss.ss_flags = 0;
		sigaltstack(&host_ss, NULL);
	}
#else
	struct handoff ho = { .selector = &dispatch_selector };
	stack_t host_ss = { 0 };
	if (newsp && darwin_on_trap_stack((uint64_t)&info) && sigaltstack(NULL, &host_ss) == 0) {
		ho.ss.ss_sp = darwin_trap_stack();
		ho.ss.ss_size = (((uint64_t)&ho - 4096) & ~15ull) - (uint64_t)ho.ss.ss_sp;
	}
	pdlinux_call_handler((void *)actions[dsig].handler, dsig, &info, &duc, fake, newsp, &ho);
	dispatch_selector = SELECTOR_ALLOW;
	if (ho.ss.ss_size) {
		host_ss.ss_flags = 0; // a nested delivery's cut is put back as it was found
		sigaltstack(&host_ss, NULL);
	}
#endif

	// what the handler changed goes back into the frame the kernel resumes from: registers, floats, the mask
#ifdef PD_ARM64
	mcontext_in(lc, &dmc);
#else
	for (int i = 0; i < 18; i++)
		g[reg_of[i]] = (greg_t)dmc.ss[i];
	if (lc->uc_mcontext.fpregs)
		memcpy(lc->uc_mcontext.fpregs, dmc.fs + 8, 512);
#endif
	uint64_t *km = (uint64_t *)&lc->uc_sigmask;
	if (duc.sigmask != sigmask_in)
		*km = (*km & PD_UNBLOCKABLE) | mask_to_linux(duc.sigmask);
#ifndef PD_ARM64
	dispatch_selector = saved;
#endif
}

#ifdef PD_ARM64
void signals_chain(int sig, siginfo_t *si, void *ctx)
{
	deliver(sig, si, ctx);
}
#endif

long darwin_sigaction(int sig, const void *nsa, void *osa)
{
	int lsig = darwin_signal_to_linux(sig);

	if (sig <= 0 || sig >= 32 || sig == 9 || sig == 17)
		return nsa && (sig == 9 || sig == 17) ? -EINVAL : (sig <= 0 || sig >= 32 ? -EINVAL : 0);
	if (osa) {
		// the old action comes back as struct sigaction: handler, mask, flags
		struct { uint64_t handler; uint32_t mask; int32_t flags; } *o = osa;
		o->handler = actions[sig].handler;
		o->mask = actions[sig].mask;
		o->flags = actions[sig].flags;
	}
	if (!nsa)
		return 0;
	// the new one is struct __sigaction: handler, trampoline, mask, flags
	const struct { uint64_t handler, tramp; uint32_t mask; int32_t flags; } *n = nsa;
	actions[sig].handler = n->handler;
	actions[sig].mask = n->mask;
	actions[sig].flags = n->flags;
	// the emulation runs on Linux SIGSYS: a Darwin SIGSYS action is kept but never installed
	if (!lsig || lsig == SIGSYS)
		return 0;
	struct kernel_sigaction ksa = { 0 };
#ifdef PD_ARM64
	// the emulation's own signals stay with the base handler, which does what the program asked for after its work
	if ((lsig == SIGILL || lsig == SIGTRAP) && n->handler <= 1)
		ksa.handler = (void *)deliver;
	else
#endif
	if (n->handler == 1 && observed[sig])
		ksa.handler = (void *)deliver; // ignored, but a kqueue still counts it
	else if (n->handler <= 1)
		ksa.handler = (void *)n->handler;
	else
		ksa.handler = (void *)deliver;
	ksa.flags = L_SA_RESTORER | (ksa.handler == (void *)deliver ? SA_SIGINFO : 0);
	if (n->flags & D_SA_ONSTACK)
		ksa.flags |= SA_ONSTACK;
	if (n->flags & D_SA_RESTART)
		ksa.flags |= SA_RESTART;
	if (n->flags & D_SA_RESETHAND)
		ksa.flags |= SA_RESETHAND;
#ifdef PD_ARM64
	if (lsig == SIGILL || lsig == SIGTRAP)
		ksa.flags &= ~SA_RESETHAND;
#endif
	if (n->flags & D_SA_NOCLDSTOP)
		ksa.flags |= SA_NOCLDSTOP;
	if (n->flags & D_SA_NODEFER)
		ksa.flags |= SA_NODEFER;
	if (n->flags & D_SA_NOCLDWAIT)
		ksa.flags |= SA_NOCLDWAIT;
	ksa.restorer = pdlinux_restorer;
	ksa.mask = mask_to_linux(n->mask);
#ifdef PD_ARM64
	if (ksa.handler == (void *)deliver)
		ksa.flags |= SA_SIGINFO | SA_ONSTACK;
	// the emulation's own traps nest inside a handler for these
	if (lsig == SIGILL || lsig == SIGTRAP)
		ksa.flags |= SA_NODEFER;
	arch_install_handler(lsig, &ksa);
	return 0;
#else
	if (syscall(SYS_rt_sigaction, lsig, &ksa, NULL, 8) != 0)
		return -errno;
	return 0;
#endif
}

// a kqueue watches a signal: an ignored one must still arrive, so it gets the counting handler
void darwin_signal_observe(int sig)
{
	int lsig = darwin_signal_to_linux(sig);
	struct kernel_sigaction old = { 0 };

	if (!lsig || lsig == SIGSYS || sig >= 32)
		return;
	observed[sig] = 1;
	if (syscall(SYS_rt_sigaction, lsig, NULL, &old, 8) != 0 || old.handler != (void *)SIG_IGN)
		return;
	struct kernel_sigaction ksa = { 0 };
	ksa.handler = (void *)deliver;
	ksa.flags = L_SA_RESTORER | SA_SIGINFO | SA_RESTART;
	ksa.restorer = pdlinux_restorer;
#ifdef PD_ARM64
	arch_install_handler(lsig, &ksa);
#else
	syscall(SYS_rt_sigaction, lsig, &ksa, NULL, 8);
#endif
}

uint64_t darwin_signal_count(int sig)
{
	return sig > 0 && sig < 32 ? __atomic_load_n(&arrivals[sig], __ATOMIC_SEQ_CST) : 0;
}

// how is Darwin's: 1 block, 2 unblock, 3 set
long darwin_sigprocmask(int how, const uint32_t *set, uint32_t *oset)
{
	uint64_t n, o;
	int lhow = how == 1 ? SIG_BLOCK : how == 2 ? SIG_UNBLOCK : how == 3 ? SIG_SETMASK : -1;

	if (set && lhow < 0)
		return -EINVAL;
	if (set)
		n = mask_to_linux(*set);
	if (syscall(SYS_rt_sigprocmask, set ? lhow : SIG_BLOCK, set ? &n : NULL, &o, 8) != 0)
		return -errno;
	if (oset)
		*oset = mask_to_darwin(o);
	return 0;
}

uint64_t darwin_mask_to_linux(uint32_t mask)
{
	return mask_to_linux(mask);
}

long darwin_sigsuspend(uint32_t mask)
{
	uint64_t m = mask_to_linux(mask);

	return syscall(SYS_rt_sigsuspend, &m, 8) == -1 ? -errno : 0;
}

// __sigwait(set, &sig): waits for one of the set's signals to be pending, takes it and answers its Darwin number
long darwin_sigwait(const uint32_t *set, int *sig)
{
	uint64_t m = mask_to_linux(set ? *set : 0);

	init_tables();
	if (!m)
		return -EINVAL;
	long r = syscall(SYS_rt_sigtimedwait, &m, NULL, NULL, 8);
	if (r < 0)
		return -errno;
	if (sig)
		*sig = r > 0 && r < 65 ? to_darwin[r] : (int)r;
	return 0;
}

long darwin_sigpending(uint32_t *set)
{
	uint64_t m;

	if (syscall(SYS_rt_sigpending, &m, 8) != 0)
		return -errno;
	if (set)
		*set = mask_to_darwin(m);
	return 0;
}

// sigaltstack: Darwin flags SS_ONSTACK 1, SS_DISABLE 4
// the host's signal stack is the emulation's own and never changes: the program's stack is kept here and used for
// the handlers that ask for it
__thread struct app_ss pd_app_ss = { 0, 0, 4 };

long darwin_sigaltstack(const void *ss, void *oss)
{
	struct { uint64_t sp, size; int32_t flags; } const *d = ss;

	if (oss) {
		struct app_ss *o = oss;
		*o = pd_app_ss;
	}
	if (d) {
		if (!(d->flags & 4) && d->size < 8192)
			return -ENOMEM;
		pd_app_ss.sp = d->sp;
		pd_app_ss.size = d->size;
		pd_app_ss.flags = (d->flags & 4) ? 4 : 0;
	}
	return 0;
}
