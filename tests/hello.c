// hello.c - a static x86_64 Mach-O that talks to Linux directly: proves the loader before libsystem_kernel is retargeted
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

// Linux x86_64 system call numbers
#define LINUX_WRITE 1
#define LINUX_EXIT 60

static long linux_call3(long number, long a, long b, long c)
{
	long ret;

	__asm__ volatile("syscall" : "=a"(ret) : "a"(number), "D"(a), "S"(b), "d"(c) : "rcx", "r11", "memory");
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
	linux_call3(LINUX_WRITE, 1, (long)s, (long)length(s));
}

// entered straight from the loader: argc, argv, NULL, envp, NULL, apple strings on the stack
void start_c(long *sp)
{
	long argc = sp[0];
	char **argv = (char **)(sp + 1), **envp = argv + argc + 1, **apple = envp;

	while (*apple)
		apple++;
	apple++;
	say("hello from a Mach-O on Linux\n");
	for (long i = 0; i < argc; i++) {
		say("argv: ");
		say(argv[i]);
		say("\n");
	}
	say("apple[0]: ");
	say(apple[0] ? apple[0] : "(none)");
	say("\n");
	linux_call3(LINUX_EXIT, 42, 0, 0);
	for (;;)
		;
}

__asm__(".globl start\n"
        "start:\n"
        "  mov %rsp, %rdi\n"
        "  and $-16, %rsp\n"
        "  call _start_c\n"
        "  hlt\n");
