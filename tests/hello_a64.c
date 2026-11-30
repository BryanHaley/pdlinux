// hello_a64.c - a static arm64 Mach-O making Darwin system calls the way libsystem_kernel's stubs do
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

static long darwin_call(long number, long a, long b, long c)
{
	register long x16 __asm__("x16") = number;
	register long x0 __asm__("x0") = a;
	register long x1 __asm__("x1") = b;
	register long x2 __asm__("x2") = c;

	__asm__ volatile("svc #0x80" : "+r"(x0) : "r"(x16), "r"(x1), "r"(x2) : "memory", "cc");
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
	darwin_call(4, 1, (long)s, (long)length(s));
}

// the thread pointer the program reads is TPIDRRO_EL0, set through the machine-dependent call
static unsigned long tsd[8];

void start_c(long *sp)
{
	long argc = sp[0];
	char **argv = (char **)(sp + 1);

	say("hello from an arm64 Mach-O on Linux\n");
	for (long i = 0; i < argc; i++) {
		say("arg: ");
		say(argv[i]);
		say("\n");
	}
	// thread_set_tsd_base: x3 is 2, x16 0x80000000
	{
		register long x16 __asm__("x16") = 0x80000000L;
		register long x3 __asm__("x3") = 2;
		register long x0 __asm__("x0") = (long)tsd;

		__asm__ volatile("svc #0x80" : "+r"(x0) : "r"(x16), "r"(x3) : "memory", "cc");
	}
	{
		unsigned long p;

		__asm__ volatile("mrs %0, tpidrro_el0" : "=r"(p));
		say(p == (unsigned long)tsd ? "tsd base ok\n" : "tsd base WRONG\n");
	}
	// a failing call: close(-1) sets carry with EBADF (9)
	{
		register long x16 __asm__("x16") = 6;
		register long x0 __asm__("x0") = -1;
		unsigned long carry;

		__asm__ volatile("svc #0x80\n\tcset %1, cs" : "+r"(x0), "=r"(carry) : "r"(x16) : "memory", "cc");
		say(carry && x0 == 9 ? "error convention ok\n" : "error convention WRONG\n");
	}
	darwin_call(1, 0, 0, 0);
}

__asm__(".globl _start\n"
        "_start:\n"
        "  mov x0, sp\n"
        "  and sp, x0, #~0xf\n"
        "  bl _start_c\n"
        "  brk #0\n");
