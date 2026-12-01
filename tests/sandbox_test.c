// sandbox_test.c - sandbox_init under pdlinux: a profile that only lets the program write in one directory
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#include <errno.h>
#include <fcntl.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

int sandbox_init(const char *profile, uint64_t flags, char **errorbuf);
int sandbox_check(pid_t pid, const char *operation, int type, ...);

static int failures;
#define CHECK(ok, what) do { if (ok) printf("ok %s\n", what); else { printf("FAIL %s\n", what); failures++; } } while (0)

extern char **environ;

static int write_file(const char *path)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);

	if (fd < 0)
		return -errno;
	write(fd, "x\n", 2);
	close(fd);
	return 0;
}

extern int __mac_syscall(const char *policy, int call, void *arg);

// the check call as sandbox_check() makes it: { &answer, pid, operation, filter type, name, flags }
static uint64_t check(const char *op, int type, const char *name)
{
	uint64_t answer = 7, args[6] = { (uintptr_t)&answer, (uint64_t)getpid(), (uintptr_t)op, (uint64_t)type, (uintptr_t)name, 0 };

	return __mac_syscall("Sandbox", 2, args) == 0 ? answer : 9;
}

// a compiled profile of version 3, as libsandbox makes for mach-lookup rules: allow by default, deny one global name
static int mach_child(void)
{
	static const char name[] = "org.puredarwin.sbtest.denied";
	uint32_t blob[6 + 4 + 8] = { 0x42535044, 3, 0, 1, sizeof(name), 0, 0x800, 1 | 9 << 8, 0, sizeof(name) - 1 };
	struct { uint64_t profile, size; } args = { (uintptr_t)blob, 24 + 16 + sizeof(name) };

	memcpy(blob + 10, name, sizeof(name));
	if (__mac_syscall("Sandbox", 0, &args) != 0)
		return 2;
	if (check(NULL, 0, NULL) != 1)
		return 3;
	if (check("mach-lookup", 2, name) != 1)
		return 4;
	if (check("mach-lookup", 2, "org.puredarwin.sbtest.other") != 0 || check("mach-lookup", 3, name) != 0)
		return 5;
	return 0;
}

// a version 3 profile that denies by default and allows an XPC service by name and another by regex, then denies one
// global name the regex would cover. Rules are { operations, deny | filter << 8, string offset, string length }
static int xpc_child(void)
{
	static const char name[] = "org.puredarwin.sbtest.svc", re[] = "[.]sbtest-service$", gone[] = "denied.sbtest-service";
	uint32_t blob[6 + 4 * 3 + 20] = { 0x42535044, 3, 1, 3, sizeof(name) + sizeof(re) + sizeof(gone), 0 };
	char *str = (char *)(blob + 6 + 4 * 3);
	struct { uint64_t profile, size; } args;
	char buf[128];
	long me = getpid();

	blob[6] = 0x800, blob[7] = 15 << 8, blob[8] = 0, blob[9] = sizeof(name) - 1;
	blob[10] = 0x800, blob[11] = 16 << 8, blob[12] = sizeof(name), blob[13] = sizeof(re) - 1;
	blob[14] = 0x800, blob[15] = 1 | 9 << 8, blob[16] = sizeof(name) + sizeof(re), blob[17] = sizeof(gone) - 1;
	memcpy(str, name, sizeof(name));
	memcpy(str + sizeof(name), re, sizeof(re));
	memcpy(str + sizeof(name) + sizeof(re), gone, sizeof(gone));
	args.profile = (uintptr_t)blob;
	args.size = 24 + 16 * 3 + sizeof(name) + sizeof(re) + sizeof(gone);
	if (__mac_syscall("Sandbox", 0, &args) != 0)
		return 2;
	if (check("mach-lookup", 12, name) != 0 || check("mach-lookup", 12, "x.sbtest-service") != 0)
		return 3;
	// a plain lookup of the same names is not an XPC service lookup
	if (check("mach-lookup", 2, name) != 1 || check("mach-lookup", 2, "x.sbtest-service") != 1)
		return 4;
	// the process's own instance of a bundle service is its service, another process's is not
	snprintf(buf, sizeof(buf), "%s.xpc.%ld", name, me);
	if (check("mach-lookup", 12, buf) != 0)
		return 5;
	snprintf(buf, sizeof(buf), "%s.xpc.%ld", name, me + 1);
	if (check("mach-lookup", 12, buf) != 1)
		return 6;
	if (check("mach-lookup", 12, "org.puredarwin.sbtest.other") != 1 || check("mach-lookup", 12, "x.sbtest-service.more") != 1)
		return 7;
	// a name the profile denies as a global name stays denied
	if (check("mach-lookup", 12, gone) != 1)
		return 8;
	return 0;
}

int main(int argc, char **argv)
{
	if (argc > 1 && !strcmp(argv[1], "mach"))
		return mach_child();
	if (argc > 1 && !strcmp(argv[1], "xpc"))
		return xpc_child();
	// a child with a version 3 profile answers its own mach-lookup checks
	pid_t mpid;
	int mstatus = -1;
	char *margv[] = { argv[0], "mach", NULL };
	if (posix_spawn(&mpid, argv[0], NULL, NULL, margv, environ) == 0)
		waitpid(mpid, &mstatus, 0);
	CHECK(WIFEXITED(mstatus) && WEXITSTATUS(mstatus) == 0, "a version 3 profile refuses the mach-lookup it denies");
	char *xargv[] = { argv[0], "xpc", NULL };
	mstatus = -1;
	if (posix_spawn(&mpid, argv[0], NULL, NULL, xargv, environ) == 0)
		waitpid(mpid, &mstatus, 0);
	printf("xpc child status %d\n", WIFEXITED(mstatus) ? WEXITSTATUS(mstatus) : -1);
	CHECK(WIFEXITED(mstatus) && WEXITSTATUS(mstatus) == 0, "xpc-service-name rules match only lookups of XPC services");

	const char *profile =
	    "(version 1) (allow default) (deny file-write*)"
	    " (allow file-write* (subpath \"/private/tmp/sbtest/ok\"))"
	    " (deny network-outbound (remote ip))";
	char *err = NULL;

	mkdir("/tmp/sbtest", 0755);
	mkdir("/tmp/sbtest/ok", 0755);
	unlink("/tmp/sbtest/ok/child");
	CHECK(write_file("/tmp/sbtest/before") == 0, "a write before the profile");
	CHECK(sandbox_check(getpid(), NULL, 0) == 0, "not sandboxed before the profile");
	CHECK(sandbox_init(profile, 0, &err) == 0, "sandbox_init takes the profile");
	if (err)
		printf("  %s\n", err);
	CHECK(write_file("/tmp/sbtest/ok/file") == 0, "a write in the allowed directory");
	CHECK(write_file("/tmp/sbtest/other") == -EPERM, "a write outside it is refused");
	CHECK(write_file("/tmp/sbtest/before") == -EPERM, "rewriting an old file outside it is refused");
	CHECK(unlink("/tmp/sbtest/before") == -1 && errno == EPERM, "an unlink outside it is refused");
	CHECK(mkdir("/tmp/sbtest/dir", 0755) == -1 && errno == EPERM, "a mkdir outside it is refused");
	CHECK(rename("/tmp/sbtest/ok/file", "/tmp/sbtest/moved") == -1 && errno == EPERM, "a rename out of it is refused");
	CHECK(chdir("/tmp/sbtest") == 0 && write_file("ok/relative") == 0 && write_file("relative") == -EPERM,
	      "relative paths are checked as the absolute ones");
	CHECK(open("/tmp/sbtest/before", O_RDONLY) >= 0, "reading is still allowed");
	CHECK(sandbox_check(getpid(), NULL, 0) == 1, "sandbox_check says the process is sandboxed");
	CHECK(sandbox_init("(version 1) (allow default)", 0, &err) == -1 && errno == EPERM, "a second profile is refused");

	// the profile goes on through an exec: a shell started now cannot write outside either
	pid_t pid;
	int status = -1;
	char *sargv[] = { "sh", "-c", "echo x > /tmp/sbtest/child 2> /dev/null; echo y > /tmp/sbtest/ok/child", NULL };
	struct stat st;
	if (posix_spawn(&pid, "/bin/sh", NULL, NULL, sargv, environ) == 0)
		waitpid(pid, &status, 0);
	CHECK(stat("/tmp/sbtest/child", &st) != 0 && stat("/tmp/sbtest/ok/child", &st) == 0, "a spawned program keeps the profile");
	printf("%s\n", failures ? "sandbox_test FAILED" : "sandbox_test passed");
	return failures != 0;
}
