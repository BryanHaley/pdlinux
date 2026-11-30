// console.c - --console: a pseudo-terminal for the Darwin side's /dev/console, relayed to the terminal pdlinux ran in
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

#include "console.h"

static volatile sig_atomic_t resized;

static void on_winch(int sig)
{
	(void)sig;
	resized = 1;
}

// runs argv (this loader again) on a new pseudo-terminal named in PDLINUX_CONSOLE, relays it, returns its status
int console_main(char **argv, char **envp)
{
	int master = posix_openpt(O_RDWR | O_NOCTTY | O_CLOEXEC);
	struct termios saved, raw;
	struct winsize ws;
	int have_tty = isatty(0) && tcgetattr(0, &saved) == 0;

	if (master < 0 || grantpt(master) != 0 || unlockpt(master) != 0) {
		perror("pdlinux: console");
		return 1;
	}
	const char *slave = ptsname(master);
	setenv("PDLINUX_CONSOLE", slave, 1);
	if (have_tty && ioctl(0, TIOCGWINSZ, &ws) == 0)
		ioctl(master, TIOCSWINSZ, &ws);
	pid_t child = fork();
	if (child == 0) {
		// a session of its own with no controlling terminal, as launchd starts: the console login takes the terminal
		setsid();
		int s = open(slave, O_RDWR | O_NOCTTY);
		if (s >= 0) {
			dup2(s, 0), dup2(s, 1), dup2(s, 2);
			if (s > 2)
				close(s);
		}
		execve(argv[0], argv, environ);
		_exit(127);
	}
	(void)envp;
	if (have_tty) {
		raw = saved;
		cfmakeraw(&raw);
		tcsetattr(0, TCSANOW, &raw);
		signal(SIGWINCH, on_winch);
	}
	char buf[4096];
	int status = 0;
	for (;;) {
		struct pollfd p[2] = { { 0, POLLIN, 0 }, { master, POLLIN, 0 } };
		if (resized && have_tty && ioctl(0, TIOCGWINSZ, &ws) == 0) {
			ioctl(master, TIOCSWINSZ, &ws);
			resized = 0;
		}
		if (poll(p, 2, 200) < 0 && errno != EINTR)
			break;
		if (p[0].revents & POLLIN) {
			ssize_t n = read(0, buf, sizeof(buf));
			if (n > 0)
				write(master, buf, (size_t)n);
		}
		if (p[1].revents & (POLLIN | POLLHUP)) {
			ssize_t n = read(master, buf, sizeof(buf));
			if (n > 0)
				write(1, buf, (size_t)n);
			else if (n <= 0 && errno != EAGAIN && errno != EINTR && waitpid(child, &status, WNOHANG) == child)
				break;
		}
		if (waitpid(child, &status, WNOHANG) == child)
			break;
	}
	if (have_tty)
		tcsetattr(0, TCSANOW, &saved);
	return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
}
