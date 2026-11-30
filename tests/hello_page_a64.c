// hello_page_a64.c - a static arm64 Mach-O checking the 16 KiB page the Darwin side sees on a 4 KiB host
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

static void check(const char *name, int ok)
{
	darwin_call(4, 1, (long)name, (long)length(name), 0, 0, 0);
	darwin_call(4, 1, (long)(ok ? ": ok\n" : ": WRONG\n"), ok ? 5 : 8, 0, 0, 0);
}

void start_c(long *sp)
{
	(void)sp;
	// the commpage's user page shift, where libsystem reads vm_page_shift
	check("commpage page shift is 14", *(volatile unsigned char *)0xFFFFF4025ull == 14 && *(volatile unsigned char *)0xFFFFFC025ull == 14);
	unsigned long a = darwin_call(197, 0, 1, 3, 0x1002, -1, 0);
	unsigned long b = darwin_call(197, 0, 20000, 3, 0x1002, -1, 0);
	check("mmap of one byte is 16K aligned", (a & 0x3fff) == 0);
	check("mmap of 20000 bytes is 16K aligned", (b & 0x3fff) == 0);
	// the whole 16K page is there: the last byte of it is writable
	*(volatile unsigned char *)(a + 0x3fff) = 1;
	*(volatile unsigned char *)(b + 0x7fff) = 1;
	check("the whole page and a half-rounded 32K length are mapped", 1);
	// munmap of a 16K page and a mprotect that must not stop at 4K
	check("mprotect of the page works", darwin_call(74, a, 1, 1, 0, 0, 0) == 0);
	check("munmap works", darwin_call(73, a, 1, 0, 0, 0, 0) == 0);
	darwin_call(1, 0, 0, 0, 0, 0, 0);
}

__asm__(".globl _start\n"
        "_start:\n"
        "  mov x0, sp\n"
        "  and sp, x0, #~0xf\n"
        "  bl _start_c\n"
        "  brk #0\n");
