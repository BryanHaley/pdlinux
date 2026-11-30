// hello_pac_a64.c - a static arm64e Mach-O that runs pointer-authentication instructions it wrote into a MAP_JIT region,
// which nothing lowered, so a CPU without PAuth raises undefined instruction and the emulation answers
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

typedef unsigned long u64;
typedef unsigned int u32;

static long darwin_call(long number, long a, long b, long c, long d, long e, long f)
{
	register long x16 __asm__("x16") = number;
	register long x0 __asm__("x0") = a;
	register long x1 __asm__("x1") = b;
	register long x2 __asm__("x2") = c;
	register long x3 __asm__("x3") = d;
	register long x4 __asm__("x4") = e;
	register long x5 __asm__("x5") = f;

	__asm__ volatile("svc #0x80" : "+r"(x0) : "r"(x16), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "memory", "cc");
	return x0;
}

static unsigned long length(const char *s)
{
	unsigned long n = 0;

	while (s[n])
		n++;
	return n;
}

static void say(const char *s)
{
	darwin_call(4, 1, (long)s, (long)length(s), 0, 0, 0);
}

static void check(const char *name, int ok)
{
	say(name);
	say(ok ? ": ok\n" : ": WRONG\n");
}

// each snippet: the words of a function taking x0 to x3, returning in x0
static const u32 s_pac_aut[] = { 0xdac123e0, 0xdac133e0, 0xd65f03c0 };         // paciza x0, autiza x0, ret
static const u32 s_pacia_autia[] = { 0xdac10020, 0xdac11020, 0xd65f03c0 };     // pacia x0, x1, autia x0, x1, ret
static const u32 s_xpaci[] = { 0xdac143e0, 0xd65f03c0 };                       // xpaci x0, ret
static const u32 s_pacga[] = { 0xd2800a20, 0x9ac23020, 0xd65f03c0 };           // mov x0, #0x51, pacga x0, x1, x2 (x0 = 0), ret
static const u32 s_retaa[] = { 0xd65f0bff };                                   // retaa
static const u32 s_braaz[] = { 0xd61f087f };                                   // braaz x3
static const u32 s_blraaz[] = { 0xa9bf7bfd, 0x910003fd, 0xd63f087f, 0xa8c17bfd, 0xd65f03c0 }; // stp, mov, blraaz x3, ldp, ret
static const u32 s_ldraa[] = { 0xf8201420, 0xd65f03c0 };                       // ldraa x0, [x1, #8]
static const u32 s_ldraa_wb[] = { 0xf8201c20, 0xaa0103e0, 0xd65f03c0 };        // ldraa x0, [x1, #8]!, mov x0, x1 (the written-back base)
static const u32 s_jitreg[] = { 0xd51ef1a0, 0xd53ef1a1, 0xaa0103e0, 0xd65f03c0 }; // msr jit, x0, mrs x1, jit, mov x0, x1, ret

// SHA3 words the RK3588 cores lack: eor3 v0.16b, v1.16b, v2.16b, v3.16b then ret, rax1 v0.2d, v1.2d, v2.2d, bcax, xar
static const u32 s_eor3[] = { 0xce020c20, 0xd65f03c0 };   // eor3 v0.16b, v1.16b, v2.16b, v3.16b

static u64 result_seven(void)
{
	return 77;
}

void start_c(long *sp)
{
	u32 *mem = (u32 *)darwin_call(197, 0, 0x4000, 7, 0x1802, -1, 0);
	u64 tagged = 0x0123000100001000ull, plain = 0x0000000100001000ull;
	typedef u64 (*fn4)(u64, u64, u64, u64);
	u64 data[4] = { 0, 0xabcdef, 0, 0 };

	(void)sp;
#define RUN(snippet) ({ \
	for (unsigned i = 0; i < sizeof(snippet) / 4; i++) \
		mem[i] = snippet[i]; \
	__asm__ volatile("dc cvau, %0\n\tdsb ish\n\tic ivau, %0\n\tdsb ish\n\tisb" : : "r"(mem) : "memory"); \
	(fn4)mem; })
	check("paciza + autiza strip", RUN(s_pac_aut)(tagged, 0, 0, 0) == plain);
	check("pacia + autia strip", RUN(s_pacia_autia)(tagged, 5, 0, 0) == plain);
	check("xpaci strips", RUN(s_xpaci)(tagged, 0, 0, 0) == plain);
	check("pacga is zero", RUN(s_pacga)(1, 2, 3, 0) == 0);
	{
		fn4 f = RUN(s_retaa);
		check("retaa returns", f(7, 0, 0, 0) == 7);
	}
	{
		fn4 f = RUN(s_braaz);
		check("braaz branches to the stripped target", f(0, 0, 0, (u64)result_seven | (0x0123ull << 48)) == 77);
	}
	{
		fn4 f = RUN(s_blraaz);
		check("blraaz calls the stripped target", f(0, 0, 0, (u64)result_seven | (0x0123ull << 48)) == 77);
	}
	check("ldraa loads through the stripped base", RUN(s_ldraa)(0, (u64)data | (0x0123ull << 48), 0, 0) == 0xabcdef);
	check("ldraa writeback", RUN(s_ldraa_wb)(0, (u64)data | (0x0123ull << 48), 0, 0) == (u64)(data + 1));
	check("jit write-protect register reads back", RUN(s_jitreg)(5, 0, 0, 0) == 5);
	{
		// eor3 v0, v1, v2, v3 over 16 bytes: v1 ^ v2 ^ v3 (the registers are set by the snippet's caller through memory)
		static const u32 pre[] = { 0x3dc00020, 0x3dc00441, 0x3dc00842 }; // not used
		(void)pre;
		typedef struct { u64 q[2]; } v128;
		typedef v128 (*vfn)(void);
		u32 code[] = { 0x3dc00020 /* ldr q0,[x1] */, 0x3dc00421 /* ldr q1,[x1,#16] */, 0x3dc00822 /* ldr q2,[x1,#32] */,
		               0x3dc00c23 /* ldr q3,[x1,#48] */, 0xce020c20 /* eor3 v0, v1, v2, v3 */, 0x3d800020 /* str q0,[x1] */, 0xd65f03c0 };
		u64 buf[8] = { 0, 0, 0x0f0f, 0xf0f0, 0x3333, 0x5555, 0x00ff, 0xff00 };
		(void)sizeof(vfn);
		for (unsigned i = 0; i < sizeof(code) / 4; i++)
			mem[i] = code[i];
		__asm__ volatile("dc cvau, %0\n\tdsb ish\n\tic ivau, %0\n\tdsb ish\n\tisb" : : "r"(mem) : "memory");
		((fn4)mem)(0, (u64)buf, 0, 0);
		check("eor3 (SHA3)", buf[0] == (0x0f0full ^ 0x3333ull ^ 0x00ffull) && buf[1] == (0xf0f0ull ^ 0x5555ull ^ 0xff00ull));
	}
	darwin_call(1, 0, 0, 0, 0, 0, 0);
}

__asm__(".globl _start\n"
        "_start:\n"
        "  mov x0, sp\n"
        "  and sp, x0, #~0xf\n"
        "  bl _start_c\n"
        "  brk #0\n");
