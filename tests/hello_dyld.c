// hello_dyld.c - a dynamic Mach-O linked against PureDarwin's libSystem: dyld4 loads it, libc prints
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

// declared here so the test needs no SDK: libSystem provides all four
int printf(const char *, ...);
void *malloc(unsigned long);
void free(void *);
int getpid(void);

int main(int argc, char **argv)
{
	printf("hello from PureDarwin's libSystem on Linux, pid %d\n", (int)getpid());
	for (int i = 0; i < argc; i++)
		printf("argv[%d] = %s\n", i, argv[i]);
	char *p = malloc(1 << 20);
	printf("malloc gave %p\n", (void *)p);
	free(p);
	return 3;
}
