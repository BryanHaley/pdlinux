// hello_jit_a64.c - a static arm64 Mach-O that runs code it wrote itself: an mprotect flip and a MAP_JIT region
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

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

// mov x16, #20 (getpid), svc #0x80, ret
static const unsigned int code[3] = { 0xd2800290, 0xd4001001, 0xd65f03c0 };

static void *get_memory(long prot, long flags)
{
	return (void *)darwin_call(197, 0, 0x4000, prot, flags, -1, 0);
}

void start_c(long *sp)
{
	(void)sp;
	// plain memory made executable with mprotect: lowered then, the svc inside traps into the emulation
	{
		unsigned int *p = get_memory(3, 0x1002);

		for (int i = 0; i < 3; i++)
			p[i] = code[i];
		darwin_call(74, (long)p, 0x4000, 5, 0, 0, 0);
		long pid = ((long (*)(void))p)();

		say(pid > 0 ? "mprotect flip: svc ran as a Darwin call\n" : "mprotect flip WRONG\n");
	}
	// a MAP_JIT region (0x800) read-write-execute at once: nothing flips, so only the seccomp net can catch the svc
	{
		unsigned int *p = get_memory(7, 0x1802);

		for (int i = 0; i < 3; i++)
			p[i] = code[i];
		__asm__ volatile("dc cvau, %0\n\tdsb ish\n\tic ivau, %0\n\tdsb ish\n\tisb" : : "r"(p) : "memory");
		long pid = ((long (*)(void))p)();

		say(pid > 0 ? "MAP_JIT: svc ran as a Darwin call\n" : "MAP_JIT WRONG\n");
	}
	darwin_call(1, 0, 0, 0, 0, 0, 0);
}

__asm__(".globl _start\n"
        "_start:\n"
        "  mov x0, sp\n"
        "  and sp, x0, #~0xf\n"
        "  bl _start_c\n"
        "  brk #0\n");
