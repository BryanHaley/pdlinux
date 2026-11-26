// arch_arm64.c - the arm64 host: Darwin code lowered as it is mapped, traps standing in for svc, PAC emulation, the thread pointer
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause

#if defined(__aarch64__)
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <pthread.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "arch.h"
#include "darwin_syscalls.h"
#include "vmmap.h"

#ifndef PR_PAC_SET_ENABLED_KEYS
#define PR_PAC_SET_ENABLED_KEYS 60
#endif
#define PR_PAC_APIAKEY (1UL << 0)
#define PR_PAC_APIBKEY (1UL << 1)
#define PR_PAC_APDAKEY (1UL << 2)
#define PR_PAC_APDBKEY (1UL << 3)
#ifndef HWCAP_PACA
#define HWCAP_PACA (1UL << 30)
#endif

#define NOP 0xD503201Fu
#define RET 0xD65F03C0u
#define SVC_80 0xD4001001u
#define BRK_80 0xD4201000u
#define T0SZ_BOOT 17

// the Darwin side's thread pointer (TSD base): TPIDR_EL0 holds it while program code runs and the host's own while
// host code runs. the host's is kept in the first word of the signal stack block
__thread uint64_t pd_darwin_tp;

struct kernel_sigaction {
	void *handler;
	unsigned long flags;
	void (*restorer)(void);
	uint64_t mask;
};

extern void pdlinux_restorer(void);
void *pdlinux_handlers[65];

// every host signal handler runs behind this, on the thread's own alternate stack: TPIDR_EL0 becomes the host's thread
// pointer for the handler, which sits in the first word of the 256 KiB-aligned block the stack lives in, and goes back
// to what it was, or to the Darwin base a call just changed, when the handler is done
#define ALT_BLOCK (256 * 1024)
void pdlinux_sigentry(int sig, siginfo_t *si, void *uc);
__asm__(".text\n.globl pdlinux_sigentry\n.type pdlinux_sigentry,%function\npdlinux_sigentry:\n"
        "	stp x29, x30, [sp, #-32]!\n"
        "	mov x29, sp\n"
        "	mrs x9, tpidr_el0\n"
        "	str x9, [sp, #16]\n"
        "	mov x10, sp\n	and x10, x10, #~0x3ffff\n"
        "	ldr x11, [x10]\n"
        "	msr tpidr_el0, x11\n"
        "	adrp x10, pdlinux_handlers\n"
        "	add x10, x10, :lo12:pdlinux_handlers\n"
        "	ldr x10, [x10, x0, lsl #3]\n"
        "	blr x10\n"
        "	ldr x9, [sp, #16]\n"
        "	mov x10, sp\n	and x10, x10, #~0x3ffff\n"
        "	ldr x11, [x10]\n"
        "	cmp x9, x11\n"
        "	b.eq 1f\n"
        "	mrs x10, tpidr_el0\n"
        "	add x10, x10, #:tprel_hi12:pd_darwin_tp, lsl #12\n"
        "	add x10, x10, #:tprel_lo12_nc:pd_darwin_tp\n"
        "	ldr x9, [x10]\n"
        "1:	msr tpidr_el0, x9\n"
        "	ldp x29, x30, [sp], #32\n"
        "	ret\n"
        ".size pdlinux_sigentry,.-pdlinux_sigentry\n");

void arch_install_handler(int sig, void *p)
{
	struct kernel_sigaction ksa = *(struct kernel_sigaction *)p;

	if ((uintptr_t)ksa.handler > 1) {
		pdlinux_handlers[sig] = ksa.handler;
		ksa.handler = (void *)pdlinux_sigentry;
		ksa.flags |= SA_SIGINFO;
	}
	ksa.flags |= 0x04000000 | SA_ONSTACK; // SA_RESTORER
	ksa.restorer = pdlinux_restorer;
	if (syscall(SYS_rt_sigaction, sig, &ksa, NULL, 8) != 0)
		perror("pdlinux: rt_sigaction");
}

// the thread's signal stack, in a block aligned so a handler finds the host thread pointer from its own sp. The blocks are
// carved from low addresses, under every stack the program has, so a frame-pointer walk from a handler into the code it
// interrupted still only goes up
#define ALT_ARENA 0x40000000ull
#define ALT_ARENA_END 0x100000000ull
static pthread_mutex_t alt_lock = PTHREAD_MUTEX_INITIALIZER;
static uint64_t alt_next = ALT_ARENA;
static uint64_t alt_free[256];
static int alt_nfree;
static __thread uint64_t alt_mine;

void arch_init_thread(void)
{
	uint64_t base = 0, tp;

	pthread_mutex_lock(&alt_lock);
	if (alt_nfree)
		base = alt_free[--alt_nfree];
	while (!base && alt_next + ALT_BLOCK <= ALT_ARENA_END) {
		void *p = mmap((void *)alt_next, ALT_BLOCK, PROT_READ | PROT_WRITE,
		               MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED_NOREPLACE, -1, 0);

		if (p != MAP_FAILED && (uint64_t)p == alt_next)
			base = alt_next;
		alt_next += ALT_BLOCK;
	}
	pthread_mutex_unlock(&alt_lock);
	if (!base) {
		// the arena is used up: any aligned block will do, only the backtrace walk suffers
		uint8_t *raw = mmap(NULL, 2 * ALT_BLOCK, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);

		if (raw == MAP_FAILED) {
			perror("pdlinux: signal stack");
			_exit(127);
		}
		base = ((uint64_t)raw + ALT_BLOCK - 1) & ~(uint64_t)(ALT_BLOCK - 1);
	}
	alt_mine = base;
	stack_t ss = { .ss_sp = (void *)(base + 64), .ss_size = ALT_BLOCK - 64 };

	__asm__ volatile("mrs %0, tpidr_el0" : "=r"(tp));
	*(uint64_t *)base = tp;
	if (sigaltstack(&ss, NULL) != 0)
		perror("pdlinux: sigaltstack");
}

// a thread ends: its signal stack goes back for the next one
void arch_exit_thread(void)
{
	stack_t off = { .ss_flags = SS_DISABLE };

	if (!alt_mine)
		return;
	sigaltstack(&off, NULL);
	pthread_mutex_lock(&alt_lock);
	if (alt_nfree < 256)
		alt_free[alt_nfree++] = alt_mine;
	pthread_mutex_unlock(&alt_lock);
	alt_mine = 0;
}

void arch_set_tsd_base(uint64_t base)
{
	pd_darwin_tp = base;
}

// the arm64 userland keeps pointers in 36 bits (the objc isa mask, the commpage at the top of the first 64 GiB): the
// addresses above that are taken up front, so the host's top-down mapping hands out the first-fit space below them
static void reserve_high(void)
{
	const uint64_t top = PD_VA_LIMIT, end = 1ull << 48;
	uint64_t next = top;
	FILE *f = fopen("/proc/self/maps", "r");
	char line[512];
	struct { unsigned long lo, hi; } m[256];
	int n = 0;

	if (!f)
		return;
	// the list is read whole first: mapping while reading it would change it
	while (n < 256 && fgets(line, sizeof(line), f)) {
		if (sscanf(line, "%lx-%lx", &m[n].lo, &m[n].hi) == 2 && m[n].hi > top)
			n++;
	}
	fclose(f);
	for (int i = 0; i < n; i++) {
		if (m[i].lo > next)
			mmap((void *)next, m[i].lo - next, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED_NOREPLACE, -1, 0);
		if (m[i].hi > next)
			next = m[i].hi;
	}
	if (next < end)
		mmap((void *)next, end - next, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED_NOREPLACE, -1, 0);
}

void arch_init_process(void)
{
	arch_init_thread();
	reserve_high();
	// a host with pointer authentication would sign and check with keys the lowered code never uses consistently:
	// with the keys off the instructions leave pointers as they are
	if (getauxval(AT_HWCAP) & HWCAP_PACA)
		prctl(PR_PAC_SET_ENABLED_KEYS, PR_PAC_APIAKEY | PR_PAC_APIBKEY | PR_PAC_APDAKEY | PR_PAC_APDBKEY, 0, 0, 0);
}

// ---- lowering ----

static int hint_pac(uint32_t w)
{
	switch (w) {
	case 0xD503211Fu: case 0xD503215Fu: case 0xD503219Fu: case 0xD50321DFu: case 0xD50320FFu:
	case 0xD503231Fu: case 0xD503233Fu: case 0xD503235Fu: case 0xD503237Fu:
	case 0xD503239Fu: case 0xD50323BFu: case 0xD50323DFu: case 0xD50323FFu:
		return 1;
	}
	return 0;
}

// the replacement for one instruction word, or the word itself
static uint32_t lower_word(uint32_t w)
{
	if ((w & 0xFFFF0000u) == 0xDAC10000u && ((w >> 10) & 0x3F) <= 0x11)
		return NOP; // PACxx, AUTxx, XPACx
	if (w == SVC_80)
		return BRK_80;
	if ((w & 0xFFFFFFE0u) == 0xD53BD060u)
		return 0xD53BD040u | (w & 0x1F); // mrs xN, tpidrro_el0 reads tpidr_el0, which holds the TSD base
	if (w == 0xD65F0BFFu || w == 0xD65F0FFFu)
		return RET;
	if ((w & 0xFFFFF800u) == 0xD71F0800u || (w & 0xFFFFF81Fu) == 0xD61F081Fu)
		return 0xD61F0000u | (w & 0x3E0u); // BRAx
	if ((w & 0xFFFFF800u) == 0xD73F0800u || (w & 0xFFFFF81Fu) == 0xD63F081Fu)
		return 0xD63F0000u | (w & 0x3E0u); // BLRAx
	if ((w & 0xFFE0FC00u) == 0x9AC03000u)
		return 0xAA1F03E0u | (w & 0x1F); // PACGA Xd: zero, sign and check agree
	if ((w & 0xFFFFF000u) == 0xD5030000u && hint_pac(w))
		return NOP;
	return w;
}

static size_t lower_words(uint32_t *w, size_t n)
{
	size_t changed = 0;

	for (size_t i = 0; i < n; i++) {
		uint32_t r = lower_word(w[i]);

		if (r != w[i]) {
			w[i] = r;
			changed++;
		}
	}
	return changed;
}

static void sync_code(void *addr, size_t len)
{
	__builtin___clear_cache((char *)addr, (char *)addr + len);
}

// instruction words of a range, 4-byte aligned inside it
static void lower_span(uint64_t addr, uint64_t len)
{
	uint64_t lo = (addr + 3) & ~3ull, hi = (addr + len) & ~3ull;

	if (hi > lo && lower_words((uint32_t *)lo, (hi - lo) / 4))
		sync_code((void *)lo, hi - lo);
}

// ---- Mach-O walking ----

#define LC_SEGMENT_64 0x19
#define LC_DATA_IN_CODE 0x29
#define S_ATTR_PURE_INSTRUCTIONS 0x80000000u
#define S_ATTR_SOME_INSTRUCTIONS 0x400u

struct mh64 { uint32_t magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, reserved; };
struct lc { uint32_t cmd, cmdsize; };
struct seg64 { uint32_t cmd, cmdsize; char name[16]; uint64_t vmaddr, vmsize, fileoff, filesize; int32_t maxprot, initprot; uint32_t nsects, flags; };
struct sect64 { char sectname[16], segname[16]; uint64_t addr, size; uint32_t offset, align, reloff, nreloc, flags, r1, r2, r3; };

// the lowering of an image the loader mapped itself: its instruction sections at their slid addresses
void arch_lower_image(uint64_t slide, const uint8_t *macho)
{
	const struct mh64 *mh = (const void *)macho;
	const uint8_t *p = macho + sizeof(*mh);

	for (uint32_t i = 0; i < mh->ncmds; i++, p += ((const struct lc *)p)->cmdsize) {
		const struct lc *c = (const void *)p;

		if (c->cmd != LC_SEGMENT_64)
			continue;
		const struct seg64 *sg = (const void *)p;
		const struct sect64 *sc = (const void *)(sg + 1);

		if (!(sg->initprot & 4))
			continue;
		for (uint32_t k = 0; k < sg->nsects; k++)
			if (sc[k].flags & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS))
				lower_span(sc[k].addr + slide, sc[k].size);
	}
}

// the lowering of a whole file held in memory, every arm64 slice of it, skipping what the file marks as data in code
void arch_lower_file_buffer(uint8_t *buf, size_t len)
{
	uint64_t slices[16][2];
	int ns = 0;

	if (len >= 8 && buf[0] == 0xca && buf[1] == 0xfe && buf[2] == 0xba && buf[3] == 0xbe) {
		uint32_t cnt = __builtin_bswap32(*(uint32_t *)(buf + 4));

		for (uint32_t i = 0; i < cnt && i < 16 && 8 + (i + 1) * 20 <= len; i++) {
			const uint32_t *a = (const uint32_t *)(buf + 8 + i * 20);

			if (__builtin_bswap32(a[0]) == 0x0100000c) {
				slices[ns][0] = __builtin_bswap32(a[2]);
				slices[ns][1] = __builtin_bswap32(a[3]);
				ns++;
			}
		}
	} else {
		slices[ns][0] = 0;
		slices[ns][1] = len;
		ns++;
	}
	for (int k = 0; k < ns; k++) {
		uint8_t *base = buf + slices[k][0];
		const struct mh64 *mh = (const void *)base;
		const uint8_t *p = base + sizeof(*mh);
		struct { uint32_t off, len; } dic[1024];
		size_t ndic = 0;

		if (slices[k][0] + slices[k][1] > len || mh->magic != 0xfeedfacf || mh->cputype != 0x0100000c)
			continue;
		for (uint32_t i = 0; i < mh->ncmds; i++, p += ((const struct lc *)p)->cmdsize) {
			if (((const struct lc *)p)->cmd == LC_DATA_IN_CODE) {
				const uint32_t *d = (const uint32_t *)p;
				const uint8_t *e = base + d[2];

				for (uint32_t n = 0; n < d[3] / 8 && ndic < 1024 && d[2] + d[3] <= slices[k][1]; n++, e += 8) {
					dic[ndic].off = *(const uint32_t *)e;
					dic[ndic].len = *(const uint16_t *)(e + 4);
					ndic++;
				}
			}
		}
		p = base + sizeof(*mh);
		for (uint32_t i = 0; i < mh->ncmds; i++, p += ((const struct lc *)p)->cmdsize) {
			if (((const struct lc *)p)->cmd != LC_SEGMENT_64)
				continue;
			const struct seg64 *sg = (const void *)p;
			const struct sect64 *sc = (const void *)(sg + 1);

			for (uint32_t j = 0; j < sg->nsects; j++) {
				if (!(sc[j].flags & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS)) || !sc[j].offset ||
				    (uint64_t)sc[j].offset + sc[j].size > slices[k][1])
					continue;
				uint32_t *w = (uint32_t *)(base + sc[j].offset);
				size_t n = sc[j].size / 4;

				for (size_t x = 0; x < n; x++) {
					uint32_t off = sc[j].offset + (uint32_t)x * 4;
					int skip = 0;

					for (size_t d = 0; d < ndic; d++)
						if (off >= dic[d].off && off < dic[d].off + dic[d].len)
							skip = 1;
					if (!skip)
						w[x] = lower_word(w[x]);
				}
			}
		}
	}
}

// a file mapping that carries code: the instruction sections whose bytes lie in [fileoff, fileoff + len) of the file
// are lowered in the copy-on-write pages at addr, which must be writable
void arch_lower_range(void *addr, size_t len, int is_file, int fd, uint64_t fileoff)
{
	if (!is_file) {
		lower_span((uint64_t)addr, len);
		return;
	}
	uint8_t head[4096];
	uint64_t slice = 0;
	ssize_t n = pread(fd, head, sizeof(head), 0);

	if (n < 32)
		return;
	if (head[0] == 0xca && head[1] == 0xfe && head[2] == 0xba && head[3] == 0xbe) {
		// a universal file: the slice that holds the mapped bytes
		uint32_t cnt = __builtin_bswap32(*(uint32_t *)(head + 4));
		int found = 0;

		for (uint32_t i = 0; i < cnt && i < 8 && 8 + (i + 1) * 20 <= (size_t)n; i++) {
			const uint32_t *a = (const uint32_t *)(head + 8 + i * 20);
			uint64_t off = __builtin_bswap32(a[2]), sz = __builtin_bswap32(a[3]);

			if (fileoff >= off && fileoff < off + sz) {
				slice = off;
				found = 1;
				break;
			}
		}
		if (!found || pread(fd, head, sizeof(head), (off_t)slice) < 32)
			return;
	}
	const struct mh64 *mh = (const void *)head;

	if (mh->magic != 0xfeedfacf || (mh->cputype != 0x0100000c))
		return;
	size_t need = sizeof(*mh) + mh->sizeofcmds;
	uint8_t *cmds = head;
	if (need > sizeof(head)) {
		cmds = malloc(need);
		if (!cmds || pread(fd, cmds, need, (off_t)slice) != (ssize_t)need) {
			free(cmds);
			return;
		}
	}
	const uint8_t *p = cmds + sizeof(*mh);
	for (uint32_t i = 0; i < mh->ncmds; i++, p += ((const struct lc *)p)->cmdsize) {
		const struct lc *c = (const void *)p;

		if (c->cmd != LC_SEGMENT_64)
			continue;
		const struct seg64 *sg = (const void *)p;
		const struct sect64 *sc = (const void *)(sg + 1);

		for (uint32_t k = 0; k < sg->nsects; k++) {
			if (!(sc[k].flags & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS)) || !sc[k].offset)
				continue;
			uint64_t lo = slice + sc[k].offset, hi = lo + sc[k].size;

			if (hi <= fileoff || lo >= fileoff + len)
				continue;
			if (lo < fileoff)
				lo = fileoff;
			if (hi > fileoff + len)
				hi = fileoff + len;
			lower_span((uint64_t)addr + (lo - fileoff), hi - lo);
		}
	}
	if (cmds != head)
		free(cmds);
}

// ---- traps ----

int arch_trap_syscall(int sig, siginfo_t *si, ucontext_t *uc, void (*dispatch)(ucontext_t *))
{
	(void)si;
	if (sig == SIGTRAP) {
		uint32_t w = *(uint32_t *)uc->uc_mcontext.pc;

		if (w != BRK_80) {
			pd_log("pdlinux: [%d] brk #%x at %llx, x0 %llx x1 %llx lr %llx\n", (int)gettid(), (w >> 5) & 0xffff,
			        (unsigned long long)uc->uc_mcontext.pc, (unsigned long long)uc->uc_mcontext.regs[0],
			        (unsigned long long)uc->uc_mcontext.regs[1], (unsigned long long)uc->uc_mcontext.regs[30]);
			return 0;
		}
		uint64_t pc = uc->uc_mcontext.pc;

		dispatch(uc);
		// a call that moved the pc itself (a worker re-entering its start) keeps it
		if (uc->uc_mcontext.pc == pc)
			uc->uc_mcontext.pc = pc + 4;
		return 1;
	}
	if (sig == SIGSYS) {
		// the seccomp net: an svc that was not lowered, the pc is past it already
		dispatch(uc);
		return 1;
	}
	return 0;
}

// ---- PAC and other instructions the CPU lacks ----

static uint64_t strip(uint64_t v)
{
	return (v << T0SZ_BOOT) >> T0SZ_BOOT;
}

static uint64_t getx(ucontext_t *uc, unsigned r)
{
	return r == 31 ? 0 : uc->uc_mcontext.regs[r];
}

static void setx(ucontext_t *uc, unsigned r, uint64_t v)
{
	if (r < 31)
		uc->uc_mcontext.regs[r] = v;
}

int arch_emulate_ill(ucontext_t *uc)
{
	uint64_t pc = uc->uc_mcontext.pc;
	uint32_t w = *(uint32_t *)pc;

	// PACxx, AUTxx, XPACx: nothing signs, so the pointer only loses what an earlier real signature left in the top bits
	if ((w & 0xFFFF0000u) == 0xDAC10000u && ((w >> 10) & 0x3F) <= 0x11) {
		unsigned op = (w >> 10) & 0x3F, rd = w & 0x1F;

		if (((op & 0x4) || op == 0x10 || op == 0x11) && rd != 31)
			setx(uc, rd, strip(getx(uc, rd)));
		uc->uc_mcontext.pc = pc + 4;
		return 1;
	}
	if ((w & 0xFFE0FC00u) == 0x9AC03000u) { // PACGA
		setx(uc, w & 0x1F, 0);
		uc->uc_mcontext.pc = pc + 4;
		return 1;
	}
	if (w == 0xD65F0BFFu || w == 0xD65F0FFFu) { // RETAA, RETAB
		uc->uc_mcontext.pc = strip(uc->uc_mcontext.regs[30]);
		return 1;
	}
	int link = 0, br = 0;
	unsigned rn = (w >> 5) & 0x1F;

	if ((w & 0xFFFFF800u) == 0xD71F0800u || (w & 0xFFFFF81Fu) == 0xD61F081Fu)
		br = 1;
	else if ((w & 0xFFFFF800u) == 0xD73F0800u || (w & 0xFFFFF81Fu) == 0xD63F081Fu)
		br = link = 1;
	if (br) {
		uint64_t target = strip(getx(uc, rn));

		if (link)
			uc->uc_mcontext.regs[30] = pc + 4;
		uc->uc_mcontext.pc = target;
		return 1;
	}
	// LDRAA/LDRAB Xt, [Xn, #simm10]{!}: the load from the stripped base
	if ((w & 0xFF200400u) == 0xF8200400u) {
		unsigned rt = w & 0x1F;
		int wb = (w >> 11) & 1;
		int64_t imm = (int64_t)((((w >> 22) & 1) << 9) | ((w >> 12) & 0x1FF));
		uint64_t base = strip(rn == 31 ? uc->uc_mcontext.sp : uc->uc_mcontext.regs[rn]);
		uint64_t addr;

		imm = (imm << 54) >> 54;
		addr = base + (uint64_t)(imm << 3);
		setx(uc, rt, *(uint64_t *)addr);
		if (wb) {
			if (rn == 31)
				uc->uc_mcontext.sp = addr;
			else
				uc->uc_mcontext.regs[rn] = addr;
		}
		uc->uc_mcontext.pc = pc + 4;
		return 1;
	}
	if (arch_emulate_cpu(uc, w))
		return 1;
	// the JIT write-protect register Apple CPUs have (S3_6_C15_C1_5): writing it flips code between writable and
	// executable, which is when what was written gets lowered. Reading answers the last write
	static __thread uint64_t jit_reg;

	if ((w & 0xFFFFFFE0u) == 0xD51EF1A0u) {
		jit_reg = getx(uc, w & 0x1F);
		pd_jit_exec();
		uc->uc_mcontext.pc = pc + 4;
		return 1;
	}
	if ((w & 0xFFFFFFE0u) == 0xD53EF1A0u) {
		setx(uc, w & 0x1F, jit_reg);
		uc->uc_mcontext.pc = pc + 4;
		return 1;
	}
	return 0;
}

// ---- the seccomp net: an svc #0x80 the lowering never saw must not reach Linux as a host call ----

#define IP_LO offsetof(struct seccomp_data, instruction_pointer)
#define IP_HI (offsetof(struct seccomp_data, instruction_pointer) + 4)

extern char __executable_start[], etext[];

void arch_seccomp_net(void)
{
	uint64_t lo = (uint64_t)__executable_start, hi = (uint64_t)etext;

	// only a static, fixed host image has a code range the filter can name; anything else runs without the net
	if (getauxval(AT_BASE) != 0 || (lo >> 32) != ((hi - 1) >> 32) || getenv("PDLINUX_NO_SECCOMP"))
		return;
	struct sock_filter f[] = {
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, IP_HI),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)(lo >> 32), 0, 5),
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, IP_LO),
		BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, (uint32_t)lo, 0, 3),
		BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, (uint32_t)hi, 2, 0),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
	};
	/* layout: 0 ld hi, 1 jeq else->7(trap), 2 ld lo, 3 jge lo else->7, 4 jge hi true->7 else->5, 5 allow, 6 allow, 7 trap */
	f[1].jf = 5;
	f[3].jf = 3;
	f[4].jt = 2;
	f[4].jf = 0;
	struct sock_fprog prog = { .len = sizeof(f) / sizeof(f[0]), .filter = f };

	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 ||
	    syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog) != 0)
		pd_log("pdlinux: no seccomp net: %s\n", strerror(errno));
}
#endif
