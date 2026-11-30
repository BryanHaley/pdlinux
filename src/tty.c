// tty.c - terminal ioctls in Darwin's forms: struct termios with 64-bit flag words, BSD flag bits and control
// character slots, numeric speeds, and Darwin's ioctl numbers for window size, controlling terminal and groups
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#define _GNU_SOURCE
#include <asm/termbits.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "drm.h"
#include "tty.h"

// a flag present on both sides: Darwin's bit, Linux's bit
struct bit {
	uint64_t d;
	uint32_t l;
};

static const struct bit iflags[] = {
	{ 0x1, IGNBRK }, { 0x2, BRKINT }, { 0x4, IGNPAR }, { 0x8, PARMRK }, { 0x10, INPCK }, { 0x20, ISTRIP },
	{ 0x40, INLCR }, { 0x80, IGNCR }, { 0x100, ICRNL }, { 0x200, IXON }, { 0x400, IXOFF }, { 0x800, IXANY },
	{ 0x2000, IMAXBEL }, { 0x4000, IUTF8 },
};
static const struct bit oflags[] = {
	{ 0x1, OPOST }, { 0x2, ONLCR }, { 0x4, XTABS }, { 0x10, OCRNL }, { 0x20, ONOCR }, { 0x40, ONLRET },
};
static const struct bit cflags[] = {
	{ 0x400, CSTOPB }, { 0x800, CREAD }, { 0x1000, PARENB }, { 0x2000, PARODD }, { 0x4000, HUPCL },
	{ 0x8000, CLOCAL },
};
static const struct bit lflags[] = {
	{ 0x1, ECHOKE }, { 0x2, ECHOE }, { 0x4, ECHOK }, { 0x8, ECHO }, { 0x10, ECHONL }, { 0x20, ECHOPRT },
	{ 0x40, ECHOCTL }, { 0x80, ISIG }, { 0x100, ICANON }, { 0x400, IEXTEN }, { 0x800, EXTPROC },
	{ 0x400000, TOSTOP }, { 0x800000, FLUSHO }, { 0x20000000, PENDIN }, { 0x80000000, NOFLSH },
};

// control characters: Darwin's slot for each of Linux's
static const int cc_map[][2] = {
	{ 0, VEOF }, { 1, VEOL }, { 2, VEOL2 }, { 3, VERASE }, { 4, VWERASE }, { 5, VKILL }, { 6, VREPRINT },
	{ 8, VINTR }, { 9, VQUIT }, { 10, VSUSP }, { 12, VSTART }, { 13, VSTOP }, { 14, VLNEXT }, { 15, VDISCARD },
	{ 16, VMIN }, { 17, VTIME },
};

static const struct { uint32_t code, rate; } speeds[] = {
	{ B0, 0 }, { B50, 50 }, { B75, 75 }, { B110, 110 }, { B134, 134 }, { B150, 150 }, { B200, 200 },
	{ B300, 300 }, { B600, 600 }, { B1200, 1200 }, { B1800, 1800 }, { B2400, 2400 }, { B4800, 4800 },
	{ B9600, 9600 }, { B19200, 19200 }, { B38400, 38400 }, { B57600, 57600 }, { B115200, 115200 },
	{ B230400, 230400 }, { B460800, 460800 }, { B921600, 921600 },
};

#define N(a) (sizeof(a) / sizeof((a)[0]))

static uint64_t to_darwin(uint32_t l, const struct bit *t, size_t n)
{
	uint64_t d = 0;

	for (size_t i = 0; i < n; i++)
		if (l & t[i].l)
			d |= t[i].d;
	return d;
}

static uint32_t to_linux(uint64_t d, const struct bit *t, size_t n)
{
	uint32_t l = 0;

	for (size_t i = 0; i < n; i++)
		if (d & t[i].d)
			l |= t[i].l;
	return l;
}

// Darwin's termios: four 64-bit flag words, 20 control characters, then the input and output speeds as numbers
struct darwin_termios {
	uint64_t iflag, oflag, cflag, lflag;
	uint8_t cc[20];
	uint8_t pad[4];
	uint64_t ispeed, ospeed;
};

static void termios_out(const struct termios2 *l, struct darwin_termios *d)
{
	memset(d, 0, sizeof(*d));
	d->iflag = to_darwin(l->c_iflag, iflags, N(iflags));
	d->oflag = to_darwin(l->c_oflag, oflags, N(oflags));
	d->cflag = to_darwin(l->c_cflag, cflags, N(cflags)) | ((uint64_t)((l->c_cflag & CSIZE) >> 4) << 8);
	d->lflag = to_darwin(l->c_lflag, lflags, N(lflags));
	for (size_t i = 0; i < N(cc_map); i++)
		d->cc[cc_map[i][0]] = l->c_cc[cc_map[i][1]];
	d->ispeed = l->c_ispeed;
	d->ospeed = l->c_ospeed;
}

static void termios_in(const struct darwin_termios *d, struct termios2 *l)
{
	l->c_iflag = to_linux(d->iflag, iflags, N(iflags));
	l->c_oflag = to_linux(d->oflag, oflags, N(oflags));
	l->c_cflag = to_linux(d->cflag, cflags, N(cflags)) | (uint32_t)(((d->cflag >> 8) & 3) << 4) | BOTHER | (BOTHER << IBSHIFT);
	l->c_lflag = to_linux(d->lflag, lflags, N(lflags));
	for (size_t i = 0; i < N(cc_map); i++)
		l->c_cc[cc_map[i][1]] = d->cc[cc_map[i][0]];
	l->c_ispeed = (speed_t)d->ispeed;
	l->c_ospeed = (speed_t)d->ospeed;
	(void)speeds;
}

static long sys(long n, long a, long b, long c)
{
	long r = syscall(n, a, b, c);

	return r == -1 ? -errno : r;
}

// Darwin's ioctl numbers, _IOR/_IOW('t', n, type) and friends
#define D_TIOCGETA 0x40487413u
#define D_TIOCSETA 0x80487414u
#define D_TIOCSETAW 0x80487415u
#define D_TIOCSETAF 0x80487416u
#define D_TIOCGWINSZ 0x40087468u
#define D_TIOCSWINSZ 0x80087467u
#define D_TIOCSCTTY 0x20007461u
#define D_TIOCNOTTY 0x20007471u
#define D_TIOCGPGRP 0x40047477u
#define D_TIOCSPGRP 0x80047476u
#define D_TIOCEXCL 0x2000740du
#define D_TIOCNXCL 0x2000740eu
#define D_TIOCOUTQ 0x40047473u
#define D_TIOCFLUSH 0x80047410u
#define D_TIOCPTYGRANT 0x20007454u
#define D_TIOCPTYUNLK 0x20007452u
#define D_TIOCPTYGNAME 0x40807453u
#define D_FIONREAD 0x4004667fu
#define D_FIONBIO 0x8004667eu
#define D_SIOCSKEVFILT 0x800c6502u // the kernel event socket's filter
#define D_FIOCLEX 0x20006601u
#define D_FIONCLEX 0x20006602u

long darwin_ioctl(int fd, unsigned long req, void *arg, long (*pid_in)(long), long (*pid_out)(long))
{
	struct termios2 l;
	long r;

	switch ((uint32_t)req) {
	case D_TIOCGETA:
		r = sys(SYS_ioctl, fd, TCGETS2, (long)&l);
		if (r == 0)
			termios_out(&l, arg);
		return r;
	case D_TIOCSETA: case D_TIOCSETAW: case D_TIOCSETAF: {
		r = sys(SYS_ioctl, fd, TCGETS2, (long)&l);
		if (r)
			return r;
		termios_in(arg, &l);
		unsigned long op = (uint32_t)req == D_TIOCSETA ? TCSETS2 : (uint32_t)req == D_TIOCSETAW ? TCSETSW2 : TCSETSF2;
		return sys(SYS_ioctl, fd, (long)op, (long)&l);
	}
	case D_TIOCGWINSZ: return sys(SYS_ioctl, fd, TIOCGWINSZ, (long)arg);
	case D_TIOCSWINSZ: return sys(SYS_ioctl, fd, TIOCSWINSZ, (long)arg);
	case D_TIOCSCTTY: return sys(SYS_ioctl, fd, TIOCSCTTY, 0);
	case D_TIOCNOTTY: return sys(SYS_ioctl, fd, TIOCNOTTY, 0);
	case D_TIOCEXCL: return sys(SYS_ioctl, fd, TIOCEXCL, 0);
	case D_TIOCNXCL: return sys(SYS_ioctl, fd, TIOCNXCL, 0);
	case D_TIOCOUTQ: return sys(SYS_ioctl, fd, TIOCOUTQ, (long)arg);
	case D_TIOCFLUSH: { // Darwin's FREAD 1, FWRITE 2, or 0 for both
		int which = arg ? *(int *)arg : 0;
		int q = which == 1 ? TCIFLUSH : which == 2 ? TCOFLUSH : TCIOFLUSH;
		return sys(SYS_ioctl, fd, TCFLSH, q);
	}
	case D_TIOCGPGRP: {
		int pg = 0;
		r = sys(SYS_ioctl, fd, TIOCGPGRP, (long)&pg);
		if (r == 0)
			*(int *)arg = (int)pid_out(pg);
		return r;
	}
	case D_TIOCSPGRP: {
		int pg = (int)pid_in(*(int *)arg);
		return sys(SYS_ioctl, fd, TIOCSPGRP, (long)&pg);
	}
	// the pty master's grant, unlock and slave name, as openpty and posix_openpt ask them
	case D_TIOCPTYGRANT: return 0;
	case D_TIOCPTYUNLK: {
		int zero = 0;
		return sys(SYS_ioctl, fd, TIOCSPTLCK, (long)&zero);
	}
	case D_TIOCPTYGNAME: {
		unsigned n = 0;
		r = sys(SYS_ioctl, fd, TIOCGPTN, (long)&n);
		if (r == 0)
			snprintf(arg, 128, "/dev/pts/%u", n);
		return r;
	}
	case D_FIONREAD: return sys(SYS_ioctl, fd, FIONREAD, (long)arg);
	case D_FIONBIO: return sys(SYS_ioctl, fd, FIONBIO, (long)arg);
	case D_SIOCSKEVFILT: return 0;
	case D_FIOCLEX: return sys(SYS_fcntl, fd, 2, 1); // F_SETFD, FD_CLOEXEC
	case D_FIONCLEX: return sys(SYS_fcntl, fd, 2, 0);
	}
	return pdlinux_drm_ioctl(fd, req, arg);
}
