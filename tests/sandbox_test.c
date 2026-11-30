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

int main(void)
{
	const char *profile =
	    "(version 1) (allow default) (deny file-write*)"
	    " (allow file-write* (subpath \"/private/tmp/sbtest/ok\"))"
	    " (deny network-outbound (remote ip))";
	char *err = NULL;

	mkdir("/tmp/sbtest", 0755);
	mkdir("/tmp/sbtest/ok", 0755);
	unlink("/tmp/sbtest/ok/child");
	CHECK(write_file("/tmp/sbtest/before") == 0, "a write before the profile");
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
	CHECK(sandbox_init("(version 1) (allow default)", 0, &err) == -1 && errno == EPERM, "a second profile is refused");

	// the profile goes on through an exec: a shell started now cannot write outside either
	pid_t pid;
	int status = -1;
	char *argv[] = { "sh", "-c", "echo x > /tmp/sbtest/child 2> /dev/null; echo y > /tmp/sbtest/ok/child", NULL };
	struct stat st;
	if (posix_spawn(&pid, "/bin/sh", NULL, NULL, argv, environ) == 0)
		waitpid(pid, &status, 0);
	CHECK(stat("/tmp/sbtest/child", &st) != 0 && stat("/tmp/sbtest/ok/child", &st) == 0, "a spawned program keeps the profile");
	printf("%s\n", failures ? "sandbox_test FAILED" : "sandbox_test passed");
	return failures != 0;
}
