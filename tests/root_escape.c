// root_escape.c - links inside the PureDarwin root resolve inside it: an absolute link to /etc/passwd is the root's file
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int failures;
#define CHECK(ok, what) do { if (ok) printf("ok %s\n", what); else { printf("FAIL %s\n", what); failures++; } } while (0)

// the first line of a file, empty when it can't be read
static const char *first_line(const char *path)
{
	static char buf[256];
	int fd = open(path, O_RDONLY);
	ssize_t n = fd >= 0 ? read(fd, buf, sizeof(buf) - 1) : -1;

	if (fd >= 0)
		close(fd);
	buf[n > 0 ? n : 0] = 0;
	buf[strcspn(buf, "\n")] = 0;
	return buf;
}

int main(void)
{
	const char *want = "pdlinux root passwd";
	struct stat st;

	// the runner's root has /etc/passwd with this line, the host's has its own
	CHECK(!strcmp(first_line("/etc/passwd"), want), "the root's own /etc/passwd");
	CHECK(!strcmp(first_line("/etc/abs-link"), want), "an absolute link to /etc/passwd stays inside the root");
	CHECK(!strcmp(first_line("/etc/up-link"), want), "a relative link climbing past the top stays inside the root");
	CHECK(!strcmp(first_line("/etc/dir-link/etc/passwd"), want), "a link to / in a directory path is the root");
	CHECK(stat("/etc/shadow-link", &st) != 0, "a link to a host file the root lacks is missing");
	CHECK(!strcmp(first_line("/etc/../../../etc/passwd"), want), "dot-dot above the top is the top");
	CHECK(chdir("/etc") == 0 && !strcmp(first_line("abs-link"), want), "a relative path to the link from inside the root");
	CHECK(lstat("/etc/abs-link", &st) == 0 && S_ISLNK(st.st_mode), "lstat sees the link itself");
	printf("%s\n", failures ? "root_escape FAILED" : "root_escape passed");
	return failures != 0;
}
