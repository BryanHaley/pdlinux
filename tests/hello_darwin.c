// hello_darwin.c - a static x86_64 Mach-O making Darwin system calls, the way libsystem_kernel's stubs do
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#define DARWIN_UNIX(n) (0x2000000L | (n))

// Darwin's convention: carry set on failure with the errno in rax
static long darwin_call(long number, long a, long b, long c, long d, long e, long f, int *failed)
{
	long ret;
	unsigned char carry;
	register long r10 __asm__("r10") = d;
	register long r8 __asm__("r8") = e;
	register long r9 __asm__("r9") = f;

	__asm__ volatile("syscall\n\tsetc %1"
	                 : "=a"(ret), "=q"(carry)
	                 : "a"(number), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9)
	                 : "rcx", "r11", "memory");
	*failed = carry;
	return ret;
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
	int failed;

	darwin_call(DARWIN_UNIX(4), 1, (long)s, (long)length(s), 0, 0, 0, &failed);
}

static void say_number(long v)
{
	char buf[24], *p = buf + sizeof(buf) - 1;

	*p = 0;
	do {
		*--p = '0' + v % 10;
		v /= 10;
	} while (v);
	say(p);
}

void start_c(long *sp)
{
	int failed;
	(void)sp;

	say("Darwin write works\n");

	// anonymous private mapping: Darwin MAP_ANON 0x1000 | MAP_PRIVATE 2, read-write
	long p = darwin_call(DARWIN_UNIX(197), 0, 4096, 3, 0x1002, -1, 0, &failed);
	say(failed ? "mmap failed\n" : "mmap works\n");
	if (!failed) {
		*(volatile char *)p = 7;
		say("the mapping is writable\n");
	}

	// a failing open: carry set and Darwin's ENOENT, 2
	long e = darwin_call(DARWIN_UNIX(5), (long)"/nonexistent/pdlinux", 0, 0, 0, 0, 0, &failed);
	say("open of a missing file: carry ");
	say_number(failed);
	say(", errno ");
	say_number(e);
	say("\n");

	long pid = darwin_call(DARWIN_UNIX(20), 0, 0, 0, 0, 0, 0, &failed);
	say("getpid ");
	say_number(pid);
	say("\n");

	darwin_call(DARWIN_UNIX(1), 7, 0, 0, 0, 0, 0, &failed);
	for (;;)
		;
}

__asm__(".globl start\n"
        "start:\n"
        "  mov %rsp, %rdi\n"
        "  and $-16, %rsp\n"
        "  call _start_c\n"
        "  hlt\n");
