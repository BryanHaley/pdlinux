// syscalledge.c - system call edge cases under pdlinux: a failed spawn, a big poll, a failed executable mapping
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures;
#define CHECK(ok, what) do { if (ok) printf("ok %s\n", what); else { printf("FAIL %s\n", what); failures++; } } while (0)

extern char **environ;

// the descriptor the next open would take
static int next_fd(void)
{
	int fd = open("/dev/null", O_RDONLY);

	close(fd);
	return fd;
}

static void test_script_pid(void)
{
	static const char script[] = "#!/bin/sh\nexit 23\n";
	char path[] = "/tmp/pdlinux-exec.XXXXXX";
	int fd = mkstemp(path);

	CHECK(fd >= 0, "created a shell script");
	if (fd < 0)
		return;
	int ready = write(fd, script, sizeof(script) - 1) == sizeof(script) - 1 && fchmod(fd, 0700) == 0;
	close(fd);
	CHECK(ready, "made the shell script executable");
	if (ready) {
		pid_t child = fork();
		if (child == 0) {
			execl(path, path, (char *)NULL);
			_exit(127);
		}
		CHECK(child > 0, "forked a child to exec the script");
		if (child > 0) {
			int status = 0;
			pid_t reaped = waitpid(-1, &status, 0);
			CHECK(reaped == child, "shebang exec preserves the child's PID");
			CHECK(reaped > 0 && WIFEXITED(status) && WEXITSTATUS(status) == 23, "the script reached its interpreter");
		}
	}
	unlink(path);
}

int main(int argc, char **argv)
{
	pid_t pid = 0;
	char *args[] = { "x", NULL };
	int r = posix_spawn(&pid, "/nonexistent/program", NULL, NULL, args, environ);

	CHECK(r == ENOENT, "posix_spawn of a missing path returns ENOENT");

	// 150 pipes, 300 descriptors: one byte written, one descriptor ready
	struct pollfd fds[300];
	int p[150][2];
	for (int i = 0; i < 150; i++) {
		if (pipe(p[i]) != 0) {
			printf("FAIL pipe %d\n", i);
			return 1;
		}
		fds[2 * i] = (struct pollfd){ p[i][0], POLLIN, 0 };
		fds[2 * i + 1] = (struct pollfd){ p[i][1], 0, 0 };
	}
	CHECK(write(p[77][1], "x", 1) == 1, "wrote to one pipe");
	int n = poll(fds, 300, 1000);
	CHECK(n == 1 && (fds[154].revents & POLLIN), "poll over 300 descriptors finds the ready one");
	for (int i = 0; i < 150; i++)
		close(p[i][0]), close(p[i][1]);

	// executable mappings that fail leave no descriptor behind
	int fd = open(argv[0], O_RDONLY);
	int before = next_fd(), bad = 0;
	for (int i = 0; i < 40; i++) {
		void *a = mmap(NULL, 0, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0);
		void *b = mmap(NULL, 1ul << 62, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0);
		void *c = mmap(NULL, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 1);
		bad += a != MAP_FAILED || b != MAP_FAILED || c != MAP_FAILED;
	}
	CHECK(bad == 0, "bad executable mappings fail");
	CHECK(next_fd() == before, "and leave no descriptor open");
	close(fd);
	test_script_pid();
	printf("syscalledge: %d failures\n", failures);
	return failures != 0;
}
