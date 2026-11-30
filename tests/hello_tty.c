// hello_tty.c - terminal control through libSystem: termios get, raw mode and back, window size, process group
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

// declared by hand: the test builds without an SDK; Darwin's termios has 64-bit flag words
struct termios { unsigned long iflag, oflag, cflag, lflag; unsigned char cc[20]; unsigned long ispeed, ospeed; };
struct winsize { unsigned short row, col, xpixel, ypixel; };
int tcgetattr(int, struct termios *);
int tcsetattr(int, int, const struct termios *);
void cfmakeraw(struct termios *);
int ioctl(int, unsigned long, ...);
int tcgetpgrp(int);
int getpgrp(void);
int isatty(int);
int printf(const char *, ...);

int main(void)
{
	struct termios t, raw, back;
	struct winsize w = { 0, 0, 0, 0 };

	if (!isatty(0)) {
		printf("stdin is not a terminal\n");
		return 2;
	}
	tcgetattr(0, &t);
	printf("lflag %lx: ECHO %d ICANON %d ISIG %d, speed %lu, VINTR %d VEOF %d VERASE %d\n", t.lflag, !!(t.lflag & 8),
	       !!(t.lflag & 0x100), !!(t.lflag & 0x80), t.ospeed, t.cc[8], t.cc[0], t.cc[3]);
	raw = t;
	cfmakeraw(&raw);
	tcsetattr(0, 0, &raw);
	tcgetattr(0, &back);
	printf("raw: ECHO %d ICANON %d ISIG %d\r\n", !!(back.lflag & 8), !!(back.lflag & 0x100), !!(back.lflag & 0x80));
	tcsetattr(0, 0, &t);
	tcgetattr(0, &back);
	ioctl(0, 0x40087468ul, &w); // TIOCGWINSZ
	printf("restored: ECHO %d ICANON %d, window %dx%d, foreground group %d, our group %d\n", !!(back.lflag & 8),
	       !!(back.lflag & 0x100), w.col, w.row, tcgetpgrp(0), getpgrp());
	return 0;
}
