// darwin_syscalls.c - Darwin system calls emulated on Linux: Syscall User Dispatch traps the program's syscall instructions here
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#define _GNU_SOURCE
#include <errno.h>
#include <sys/wait.h>
#include <pwd.h>
#include <stdatomic.h>
#include <poll.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdio_ext.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <linux/futex.h>
#include <sched.h>
#include <sys/socket.h>
#include <semaphore.h>
#include <sys/sem.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/resource.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

#include "arch.h"
#include "vmmap.h"
#include "attrlist.h"
#include "darwin_syscalls.h"
#include "rootpath.h"
#include "sandbox.h"
#include "foreign.h"
#include "memobj.h"
#include "drm.h"
#include "mach_kernel.h"
#include "semaphores.h"
#include "signals.h"
#include "sockets.h"
#include "sysinfo.h"
#include "iokit_registry.h"
#include "kevent.h"
#include "machc.h"
#include "threads.h"
#include "tty.h"

#ifndef PR_SET_SYSCALL_USER_DISPATCH
#define PR_SET_SYSCALL_USER_DISPATCH 59
#define PR_SYS_DISPATCH_OFF 0
#define PR_SYS_DISPATCH_ON 1
#define SYSCALL_DISPATCH_FILTER_ALLOW 0
#define SYSCALL_DISPATCH_FILTER_BLOCK 1
#endif

// Darwin puts the call's class in the top byte of rax: 2 is a BSD system call, 1 a Mach trap
#define DARWIN_CLASS_SHIFT 24
#define DARWIN_CLASS_MACH 1
#define DARWIN_CLASS_UNIX 2
#define DARWIN_CLASS_MACHDEP 3

#define EFLAGS_CF 0x1
#ifdef PD_ARM64
// arm64: x16 is the call number, negative for a Mach trap, 0x80000000 for a machine-dependent call (number in x3)
#define MACHDEP_X16 0x80000000L
#endif
// arch_prctl's code for setting the %gs base
#define ARCH_SET_GS_CODE 0x1001

// while it is ALLOW, every syscall goes straight to Linux: set for the loader and the trap handler, BLOCK for the program
// one per thread: each thread registers its own with syscall user dispatch
__thread volatile char dispatch_selector = SYSCALL_DISPATCH_FILTER_ALLOW;
// the loader's own code, where system calls are always let through
extern char pdlinux_allowed_start[], pdlinux_allowed_end[];

// Linux errno to Darwin errno: the first 34 agree, the rest are renumbered
static long darwin_errno(long linux_errno)
{
	switch (linux_errno) {
	case EAGAIN: return 35;
	case EINPROGRESS: return 36;
	case EALREADY: return 37;
	case ENOTSOCK: return 38;
	case EDESTADDRREQ: return 39;
	case EMSGSIZE: return 40;
	case EPROTOTYPE: return 41;
	case ENOPROTOOPT: return 42;
	case EPROTONOSUPPORT: return 43;
	case EOPNOTSUPP: return 45;
	case EAFNOSUPPORT: return 47;
	case EADDRINUSE: return 48;
	case EADDRNOTAVAIL: return 49;
	case ENETDOWN: return 50;
	case ENETUNREACH: return 51;
	case ECONNABORTED: return 53;
	case ECONNRESET: return 54;
	case ENOBUFS: return 55;
	case EISCONN: return 56;
	case ENOTCONN: return 57;
	case ETIMEDOUT: return 60;
	case ECONNREFUSED: return 61;
	case ELOOP: return 62;
	case ENAMETOOLONG: return 63;
	case EHOSTUNREACH: return 65;
	case ENOTEMPTY: return 66;
	case EDQUOT: return 69;
	case ESTALE: return 70;
	case ENOLCK: return 77;
	case ENODATA: return 93; // ENOATTR
	case ENOSYS: return 78;
	case EOVERFLOW: return 84;
	case ECANCELED: return 89;
	case EILSEQ: return 92;
	default: return linux_errno <= 34 ? linux_errno : 78;
	}
}

static const char *rooted(const char *path, char *buf, size_t size);
static const char *rooted_base(const char *path, char *buf, size_t size);

static long darwin_xattr(long number, long *a, char *buf, size_t size);

// Darwin open flags to Linux: the access mode and O_NONBLOCK, O_APPEND agree, the rest move
static int linux_open_flags(long f)
{
	int out = f & 3;

	if (f & 0x0004) out |= O_NONBLOCK;
	if (f & 0x0008) out |= O_APPEND;
	if (f & 0x0200) out |= O_CREAT;
	if (f & 0x0400) out |= O_TRUNC;
	if (f & 0x0800) out |= O_EXCL;
	if (f & 0x8000) out |= O_NOCTTY;
	if (f & 0x100000) out |= O_DIRECTORY;
	if (f & 0x1000000) out |= O_CLOEXEC;
	if (f & 0x100) out |= O_NOFOLLOW;
	return out;
}

// Darwin mmap flags: MAP_SHARED, MAP_PRIVATE and MAP_FIXED agree, MAP_ANON is 0x1000 instead of 0x20
static int linux_mmap_flags(long f)
{
	int out = f & (MAP_SHARED | MAP_PRIVATE | MAP_FIXED);

	if (f & 0x1000) out |= MAP_ANONYMOUS;
	return out;
}

// a call that already wrote its own Darwin result to the registers
#define NO_ERRNO_DONE (-1000000L)

// a result in Linux form, -errno on failure, becomes Darwin's: carry set and the Darwin errno in rax
static void set_result(ucontext_t *uc, long ret)
{
	if (ret == NO_ERRNO_DONE)
		return;

	if (ret < 0 && ret > -4096) {
		arch_set_ret0(uc, darwin_errno(-ret));
		arch_set_carry(uc, 1);
	} else {
		arch_set_ret0(uc, ret);
		arch_set_carry(uc, 0);
	}
}

static long raw(long number, long a, long b, long c, long d, long e, long f)
{
	long ret = syscall(number, a, b, c, d, e, f);

	return ret == -1 ? -errno : ret;
}

// absolute paths are looked up in the PureDarwin root first, then on the host: dyld asks for /usr/lib/libSystem.B.dylib
static const char *pd_root;
static char pd_root_real[4096]; // the root with its symlinks resolved, empty when it has none to resolve
static int trace;

// PDLINUX_LOG=file: diagnostics go there, a program's own terminal stays free of them
void pd_log(const char *fmt, ...)
{
	static int fd = -2;
	char line[1024];
	va_list ap;

	if (fd == -2) {
		const char *name = getenv("PDLINUX_LOG");
		fd = name && name[0] ? open(name, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644) : -1;
	}
	va_start(ap, fmt);
	int n = vsnprintf(line, sizeof(line), fmt, ap);
	va_end(ap);
	if (n < 0)
		return;
	if ((size_t)n >= sizeof(line))
		n = sizeof(line) - 1;
	if (write(fd >= 0 ? fd : 2, line, (size_t)n) < 0)
		return;
}

// Darwin's AT_FDCWD is -2 in a 32-bit int, the register holds 0xfffffffe

static int semaphore_signal_one(uint32_t name)
{
	return semaphore_signal_name(name, 0);
}

// arguments past the sixth: the stub's caller left them on the stack above the return address
static long stack_arg(ucontext_t *uc, int i)
{
	return arch_stack_arg(uc, i);
}

// Darwin's struct kevent (32 bytes) and kevent64_s (48) carried as kevent_qos_s and back
static void kevent_in(const void *src, int wide, struct kevent_qos_s *out)
{
	const uint8_t *e = src;

	memset(out, 0, sizeof(*out));
	memcpy(&out->ident, e, 8);
	memcpy(&out->filter, e + 8, 2);
	memcpy(&out->flags, e + 10, 2);
	memcpy(&out->fflags, e + 12, 4);
	memcpy(&out->data, e + 16, 8);
	memcpy(&out->udata, e + 24, 8);
	if (wide)
		memcpy(out->ext, e + 32, 16);
}

static void kevent_out(const struct kevent_qos_s *in, int wide, void *dst)
{
	uint8_t *e = dst;

	memcpy(e, &in->ident, 8);
	memcpy(e + 8, &in->filter, 2);
	memcpy(e + 10, &in->flags, 2);
	memcpy(e + 12, &in->fflags, 4);
	memcpy(e + 16, &in->data, 8);
	memcpy(e + 24, &in->udata, 8);
	if (wide)
		memcpy(e + 32, in->ext, 16);
}

// kevent and kevent64 on a kqueue() descriptor: the changes and events converted, a timespec timeout or none
static long kevent_compat(long *a, int wide, const struct timespec *ts)
{
	static __thread struct kevent_qos_s ch[64], ev[64];
	int nch = (int)a[2] > 64 ? 64 : (int)a[2], nev = (int)a[4] > 64 ? 64 : (int)a[4];
	size_t size = wide ? 48 : 32;

	for (int i = 0; i < nch; i++)
		kevent_in((const uint8_t *)a[1] + i * size, wide, &ch[i]);
	int64_t timeout = ts ? (int64_t)ts->tv_sec * 1000000000ll + ts->tv_nsec : -1;
	long n = darwin_kevent_fd((int)a[0], ch, nch, a[3] ? ev : NULL, nev, timeout);
	if (trace) {
		for (int i = 0; i < nch; i++)
			pd_log("pdlinux:   kq %ld change ident %llx filter %d flags %x fflags %x\n", a[0],
			        (unsigned long long)ch[i].ident, ch[i].filter, ch[i].flags, ch[i].fflags);
		for (long i = 0; i < n; i++)
			pd_log("pdlinux:   kq %ld event ident %llx filter %d flags %x fflags %x data %lld\n", a[0],
			        (unsigned long long)ev[i].ident, ev[i].filter, ev[i].flags, ev[i].fflags, (long long)ev[i].data);
	}
	for (long i = 0; i < n; i++)
		kevent_out(&ev[i], wide, (uint8_t *)a[3] + i * size);
	return n;
}

// pids cross between Linux and Darwin through the broker's table: Darwin pids stay under 100000 as launchd
// requires, and the --pid1 process is 1
static long pid_out(long pid)
{
	return machc_pid_to_darwin(pid);
}

// a pid argument: 0, -1 and negative process groups keep their meaning, the numbers are translated
static long pid_in(long pid)
{
	pid = (int)pid; // a pid_t: the register's upper half is not part of it
	if (pid == 0 || pid == -1)
		return pid;
	if (pid < -1) {
		long l = machc_pid_to_linux(-pid);
		return l > 0 ? -l : pid;
	}
	long l = machc_pid_to_linux(pid);
	return l > 0 ? l : 0x7fffffff; // an unknown pid: ESRCH from the kernel
}


// select: kqueue descriptors are readable when their kqueue has events, which the host cannot see, so a select
// that watches one runs in short slices, checking the kqueues between them
static long darwin_select(int nfds, uint64_t *rd, uint64_t *wr, uint64_t *ex, const struct timespec *timeout,
			  const uint32_t *sigmask)
{
	uint64_t lmask = sigmask ? darwin_mask_to_linux(*sigmask) : 0;
	struct { const uint64_t *set; size_t len; } sm = { &lmask, 8 };
	long smp = sigmask ? (long)&sm : 0;
	uint64_t r0[16] = { 0 }, w0[16] = { 0 }, e0[16] = { 0 };
	int words = (nfds + 63) / 64, kqs = 0;

	if (nfds < 0 || nfds > 1024)
		return -EINVAL;
	if (rd)
		memcpy(r0, rd, (size_t)words * 8);
	if (wr)
		memcpy(w0, wr, (size_t)words * 8);
	if (ex)
		memcpy(e0, ex, (size_t)words * 8);
	for (int fd = 0; fd < nfds; fd++)
		if ((r0[fd / 64] >> (fd % 64) & 1) && darwin_kqueue_ready(fd) >= 0)
			kqs = 1;
	if (!kqs)
		return raw(SYS_pselect6, nfds, (long)rd, (long)wr, (long)ex, (long)timeout, smp);
	struct timespec start;
	clock_gettime(CLOCK_MONOTONIC, &start);
	for (;;) {
		int n = 0;
		uint64_t rk[16] = { 0 };
		for (int fd = 0; fd < nfds; fd++)
			if ((r0[fd / 64] >> (fd % 64) & 1) && darwin_kqueue_ready(fd) == 1) {
				rk[fd / 64] |= 1ull << (fd % 64);
				n++;
			}
		// the real descriptors, without the kqueues, for one slice or not at all when a kqueue is ready
		uint64_t rr[16], ww[16], ee[16];
		memcpy(rr, r0, sizeof(rr));
		memcpy(ww, w0, sizeof(ww));
		memcpy(ee, e0, sizeof(ee));
		for (int fd = 0; fd < nfds; fd++)
			if (darwin_kqueue_ready(fd) >= 0)
				rr[fd / 64] &= ~(1ull << (fd % 64));
		struct timespec slice = { 0, n ? 0 : 10000000 };
		long m = raw(SYS_pselect6, nfds, (long)rr, (long)ww, (long)ee, (long)&slice, smp);
		if (m < 0 && m != -EINTR)
			return m;
		if (m > 0 || n > 0) {
			for (int i = 0; i < words; i++)
				rr[i] |= rk[i];
			if (rd)
				memcpy(rd, rr, (size_t)words * 8);
			if (wr)
				memcpy(wr, ww, (size_t)words * 8);
			if (ex)
				memcpy(ex, ee, (size_t)words * 8);
			return (m > 0 ? m : 0) + n;
		}
		if (m == -EINTR)
			return m;
		if (timeout) {
			struct timespec now;
			clock_gettime(CLOCK_MONOTONIC, &now);
			int64_t spent = (now.tv_sec - start.tv_sec) * 1000000000ll + (now.tv_nsec - start.tv_nsec);
			if (spent >= timeout->tv_sec * 1000000000ll + timeout->tv_nsec) {
				if (rd)
					memset(rd, 0, (size_t)words * 8);
				if (wr)
					memset(wr, 0, (size_t)words * 8);
				if (ex)
					memset(ex, 0, (size_t)words * 8);
				return 0;
			}
		}
	}
}

// poll(fds, nfds, timeout in ms): the host's poll, with the kqueue descriptors answered here in short slices
static long poll_sliced(struct pollfd *fds, unsigned long nfds, int timeout, struct pollfd *real)
{
	struct timespec start;
	clock_gettime(CLOCK_MONOTONIC, &start);
	for (;;) {
		long n = 0;
		for (unsigned long i = 0; i < nfds; i++) {
			real[i] = fds[i];
			fds[i].revents = 0;
			if (fds[i].fd >= 0 && darwin_kqueue_ready(fds[i].fd) >= 0) {
				real[i].fd = -1;
				if (darwin_kqueue_ready(fds[i].fd) == 1 && (fds[i].events & POLLIN)) {
					fds[i].revents = POLLIN;
					n++;
				}
			}
		}
		long m = raw(SYS_poll, (long)real, (long)nfds, n ? 0 : 10, 0, 0, 0);
		if (m < 0)
			return m;
		for (unsigned long i = 0; i < nfds; i++)
			if (real[i].fd >= 0 && real[i].revents) {
				fds[i].revents = real[i].revents;
				n++;
			}
		if (n > 0)
			return n;
		if (timeout >= 0) {
			struct timespec now;
			clock_gettime(CLOCK_MONOTONIC, &now);
			int64_t spent = (now.tv_sec - start.tv_sec) * 1000ll + (now.tv_nsec - start.tv_nsec) / 1000000;
			if (spent >= timeout)
				return 0;
		}
	}
}

static long darwin_poll(struct pollfd *fds, unsigned long nfds, int timeout)
{
	int kqs = 0;

	for (unsigned long i = 0; i < nfds; i++)
		if (fds[i].fd >= 0 && darwin_kqueue_ready(fds[i].fd) >= 0) {
			kqs = 1;
			break;
		}
	if (!kqs)
		return raw(SYS_poll, (long)fds, (long)nfds, timeout, 0, 0, 0);
	struct pollfd *real = malloc(nfds * sizeof(*real));
	if (!real)
		return -ENOMEM;
	long r = poll_sliced(fds, nfds, timeout, real);
	free(real);
	return r;
}

// gethostuuid: the host's machine id as 16 bytes, a fixed one without /etc/machine-id
static long darwin_gethostuuid(uint8_t *out)
{
	char text[64] = { 0 };
	int fd = (int)raw(SYS_open, (long)"/etc/machine-id", O_RDONLY, 0, 0, 0, 0);

	if (fd >= 0) {
		raw(SYS_read, fd, (long)text, sizeof(text) - 1, 0, 0, 0);
		raw(SYS_close, fd, 0, 0, 0, 0, 0);
	}
	for (int i = 0; i < 16; i++) {
		unsigned v = 0x10 + (unsigned)i;
		if (sscanf(text + 2 * i, "%2x", &v) != 1)
			v = 0x10 + (unsigned)i;
		out[i] = (uint8_t)v;
	}
	return 0;
}

// rootless (--root-user, PDLINUX_ROOTLESS): the host user and group are Darwin's root and wheel, as a user
// namespace would map them. Nothing gains privilege, programs see the identity a system process has
int rootless(void)
{
	static int on = -1;

	if (on < 0)
		on = getenv("PDLINUX_ROOTLESS") != NULL;
	return on;
}

// rootless, the host user is Darwin's root unless PDLINUX_GUEST_UID and PDLINUX_GUEST_GID name an ordinary user,
// for programs that refuse to run as root
// a setuid program runs with the effective user set apart from the real one, as sudo needs
static long guest_uid = -1, guest_gid = -1, guest_euid = -1;

static long guest_id(const char *name)
{
	const char *v = getenv(name);
	return v && *v ? strtol(v, NULL, 10) : 0;
}

int rootless_session(void)
{
	return rootless();
}

static long ruid_cur(void)
{
	return guest_uid >= 0 ? guest_uid : guest_id("PDLINUX_GUEST_UID");
}

static long euid_cur(void)
{
	if (guest_euid >= 0)
		return guest_euid;
	const char *v = getenv("PDLINUX_GUEST_EUID");
	return v && *v ? strtol(v, NULL, 10) : ruid_cur();
}

// the files and processes of the host user are the effective user's, so a setuid program sees its files as root's
long uid_out(long uid)
{
	return rootless() && uid == (long)getuid() ? euid_cur() : uid;
}

long gid_out(long gid)
{
	return rootless() && gid == (long)getgid() ? (guest_gid >= 0 ? guest_gid : guest_id("PDLINUX_GUEST_GID")) : gid;
}

static long rootless_setid(long number, uint32_t id)
{
	long euid = euid_cur(), ruid = ruid_cur();

	if (number == 23) {
		if (euid == 0)
			guest_uid = guest_euid = id;
		else if ((long)id == ruid || (long)id == euid)
			guest_euid = id;
		else
			return -EPERM;
		return 0;
	}
	if (euid != 0 && id != (uint32_t)gid_out(getgid()))
		return -EPERM;
	guest_gid = id;
	return 0;
}

// seteuid and setreuid: root may set either to anything, others only to what they already are
static long rootless_seteuid(long number, uint32_t r, uint32_t e)
{
	long ru = ruid_cur(), eu = euid_cur();
	int priv = eu == 0 || ru == 0;

	if (number == 183) {
		if (!priv && (long)e != ru && (long)e != eu)
			return -EPERM;
		guest_uid = ru;
		guest_euid = e;
		return 0;
	}
	if (r != (uint32_t)-1 && !priv && (long)r != ru && (long)r != eu)
		return -EPERM;
	if (e != (uint32_t)-1 && !priv && (long)e != ru && (long)e != eu)
		return -EPERM;
	guest_uid = r != (uint32_t)-1 ? (long)r : ru;
	guest_euid = e != (uint32_t)-1 ? (long)e : eu;
	return 0;
}

// a fork as the kernel would make it: Linux clears syscall user dispatch in the child, so it is switched back on
// there before any Darwin code runs, and the child becomes a Mach task of its own
static long darwin_fork(void)
{
	// glibc's fork, so its own fork handlers reset malloc and stdio locks another thread may hold
	machc_before_fork();
	long pid = fork();

	if (pid < 0)
		return -errno;
	if (pid == 0) {
		// glibc resets its stream list across fork but not each stream's own lock: another thread may have held
		// stderr's while it printed. The child is single-threaded, so stderr goes unlocked here
		__fsetlocking(stderr, FSETLOCKING_BYCALLER);
		machc_after_fork();
		darwin_kevent_after_fork();
		darwin_workq_after_fork();
#ifndef PD_ARM64
		if (raw(SYS_prctl, PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_ON, (long)pdlinux_allowed_start,
		        (long)(pdlinux_allowed_end - pdlinux_allowed_start), (long)&dispatch_selector, 0) != 0)
			raw(SYS_exit_group, 127, 0, 0, 0, 0, 0);
#endif
	}
	return pid;
}

static long darwin_execve(const char *path, char **argv, char **envp);
static const char *sb_guest(long fd, const char *path, int nofollow, char *out, size_t size);
static const char *chdir_path(const char *path, char *buf, size_t size);
static const char *rooted(const char *path, char *buf, size_t size);

// posix_spawn's attributes and actions, in xnu's layouts (bsd/sys/spawn_internal.h): the args descriptor is
// size/pointer pairs, the attributes start with the flags, the signal default and mask sets and the process group
#define PS_SETPGROUP 0x0002
#define PS_SETSIGDEF 0x0004
#define PS_SETSIGMASK 0x0008
#define PS_SETEXEC 0x0040
#define PS_SETSID 0x0400
#define PS_CLOEXEC_DEFAULT 0x4000
#define PSFA_SIZE 1040 // type, fd, then the open arguments with a PATH_MAX path

static void spawn_apply(const uint8_t *attr, const uint8_t *fa, size_t fa_size)
{
	char buf[2048];
	int keep[1024] = { 0 };

	if (attr) {
		short flags = *(const short *)attr;
		uint32_t sigdef = *(const uint32_t *)(attr + 4), sigmask = *(const uint32_t *)(attr + 8);
		int pgroup = *(const int *)(attr + 12);
		if (flags & PS_SETSID)
			raw(SYS_setsid, 0, 0, 0, 0, 0, 0);
		if (flags & PS_SETPGROUP)
			raw(SYS_setpgid, 0, pgroup ? pid_in(pgroup) : 0, 0, 0, 0, 0);
		if (flags & PS_SETSIGDEF)
			for (int sig = 1; sig < 32; sig++)
				if (sigdef & (1u << (sig - 1))) {
					// SIG_DFL through the emulation, so the program's view and the host agree
					struct { uint64_t handler, tramp; uint32_t mask; int32_t flags; } dfl = { 0, 0, 0, 0 };
					darwin_sigaction(sig, &dfl, NULL);
				}
		if (flags & PS_SETSIGMASK)
			darwin_sigprocmask(3, &sigmask, NULL);
	}
	if (fa && fa_size >= 8) {
		int count = *(const int *)(fa + 4);
		for (int i = 0; i < count && 8 + (size_t)(i + 1) * PSFA_SIZE <= fa_size; i++) {
			const uint8_t *act = fa + 8 + (size_t)i * PSFA_SIZE;
			int type = *(const int *)act, fd = *(const int *)(act + 4);
			switch (type) {
			case 0: { // open: flags, mode, path
				int oflag = *(const int *)(act + 8);
				uint16_t mode = *(const uint16_t *)(act + 12);
				const char *path = (const char *)(act + 14);
				int nfd = (int)raw(SYS_openat, AT_FDCWD, (long)rooted(path, buf, sizeof(buf)), linux_open_flags(oflag), mode, 0, 0);
				if (nfd >= 0 && nfd != fd) {
					raw(SYS_dup3, nfd, fd, 0, 0, 0, 0);
					raw(SYS_close, nfd, 0, 0, 0, 0, 0);
				}
				if (fd >= 0 && fd < 1024)
					keep[fd] = 1;
				break;
			}
			case 1: raw(SYS_close, fd, 0, 0, 0, 0, 0); break;
			case 2: { // dup2: the new descriptor
				int nfd = *(const int *)(act + 8);
				raw(SYS_dup3, fd, nfd, 0, 0, 0, 0);
				if (nfd >= 0 && nfd < 1024)
					keep[nfd] = 1;
				break;
			}
			case 3: // inherit: keep across exec
				raw(SYS_fcntl, fd, F_SETFD, 0, 0, 0, 0);
				if (fd >= 0 && fd < 1024)
					keep[fd] = 1;
				break;
			case 5: raw(SYS_chdir, (long)chdir_path((const char *)(act + 8), buf, sizeof(buf)), 0, 0, 0, 0, 0); break;
			case 6: raw(SYS_fchdir, fd, 0, 0, 0, 0, 0); break;
			}
		}
	}
	if (attr && (*(const short *)attr & PS_CLOEXEC_DEFAULT))
		for (int fd = 3; fd < 1024; fd++)
			if (!keep[fd])
				raw(SYS_fcntl, fd, F_SETFD, FD_CLOEXEC, 0, 0, 0);
}

// port actions: the special ports to give the new process (bootstrap among them). Each action is the port type,
// a mask, the port name, behavior, flavor and which; PSPA_SPECIAL (0) is the kind handled here
static void spawn_ports(const uint8_t *pa, size_t pa_size, int self)
{
	if (!pa || pa_size < 8)
		return;
	int count = *(const int *)(pa + 4);
	for (int i = 0; i < count && 8 + (size_t)(i + 1) * 24 <= pa_size; i++) {
		const uint8_t *act = pa + 8 + (size_t)i * 24;
		if (*(const int *)act != 0)
			continue;
		uint32_t name = *(const uint32_t *)(act + 8);
		int which = *(const int *)(act + 20);
		if (self)
			machc_set_special((uint32_t)which, name);
		else
			machc_set_child_special((uint32_t)which, name);
	}
}

static long darwin_posix_spawn(int *pidp, const char *path, const void *desc, char **argv, char **envp)
{
	const uint64_t *d = desc;
	const uint8_t *attr = d && d[0] ? (const uint8_t *)d[1] : NULL;
	const uint8_t *fa = d && d[2] ? (const uint8_t *)d[3] : NULL;
	const uint8_t *pa = d && d[4] ? (const uint8_t *)d[5] : NULL;
	size_t fa_size = d ? d[2] : 0, pa_size = d ? d[4] : 0;
	short flags = attr ? *(const short *)attr : 0;

	if (flags & PS_SETEXEC) {
		spawn_ports(pa, pa_size, 1);
		spawn_apply(attr, fa, fa_size);
		return darwin_execve(path, argv, envp);
	}
	spawn_ports(pa, pa_size, 0);
	// the child reports a failed exec through a close-on-exec pipe: nothing comes if the exec worked
	int ep[2] = { -1, -1 };
	if (pipe2(ep, O_CLOEXEC) == 0)
		for (int k = 0; k < 2; k++) {
			// out of the way of the descriptors the file actions name
			int hi = (int)raw(SYS_fcntl, ep[k], F_DUPFD_CLOEXEC, 512, 0, 0, 0);
			if (hi >= 0) {
				raw(SYS_close, ep[k], 0, 0, 0, 0, 0);
				ep[k] = hi;
			}
		}
	long pid = darwin_fork();
	if (pid < 0) {
		raw(SYS_close, ep[0], 0, 0, 0, 0, 0);
		raw(SYS_close, ep[1], 0, 0, 0, 0, 0);
		return pid;
	}
	if (pid == 0) {
		spawn_apply(attr, fa, fa_size);
		int err = (int)-darwin_execve(path, argv, envp);
		if (ep[1] >= 0)
			raw(SYS_write, ep[1], (long)&err, sizeof(err), 0, 0, 0);
		raw(SYS_exit_group, 127, 0, 0, 0, 0, 0);
	}
	raw(SYS_close, ep[1], 0, 0, 0, 0, 0);
	if (ep[0] >= 0) {
		int err = 0;
		long got;

		while ((got = raw(SYS_read, ep[0], (long)&err, sizeof(err), 0, 0, 0)) == -EINTR)
			;
		raw(SYS_close, ep[0], 0, 0, 0, 0, 0);
		if (got == (long)sizeof(err) && err > 0) {
			// the child never became the program: reap it and report why
			raw(SYS_wait4, pid, 0, 0, 0, 0, 0);
			return -err;
		}
	}
	if (pidp)
		*pidp = (int)pid_out(pid);
	return 0;
}

static long dirfd(long fd)
{
	return (int)fd == -2 ? AT_FDCWD : (int)fd;
}

static const char *rooted(const char *path, char *buf, size_t size);
// where /var and /private live: the PureDarwin root is read-only, a program's run-time state needs to be written
static char state_dir[1024];

const char *pdlinux_state_dir(void);
static const char *state(void)
{
	if (!state_dir[0]) {
		const char *s = getenv("PDLINUX_STATE"), *rt = getenv("XDG_RUNTIME_DIR");
		if (s)
			snprintf(state_dir, sizeof(state_dir), "%s", s);
		else
			snprintf(state_dir, sizeof(state_dir), "%s/pdlinux-state", rt ? rt : "/tmp");
	}
	return state_dir;
}

const char *pdlinux_state_dir(void)
{
	return state();
}

// makes every directory above a path, as a program creating files under /var expects them there
static void make_parents(char *path)
{
	for (char *p = path + 1; *p; p++)
		if (*p == '/') {
			*p = 0;
			mkdir(path, 0755);
			*p = '/';
		}
}


// the host's filesystem is a volume of its own: /Volumes/Linux/<p> is the host's /<p>
// Darwin's largest stack, 64 MB less a page, as getrlimit reports it on macOS
#define DARWIN_MAXSSIZ 67104768ull

#define LINUX_VOLUME "/Volumes/Linux"

static int path_under(const char *p, const char *dir)
{
	size_t n = strlen(dir);
	return !strncmp(p, dir, n) && (p[n] == 0 || p[n] == '/');
}

// "." and ".." components removed from an absolute path, ".." at the top stays at the top
static void collapse(const char *in, char *out, size_t size)
{
	size_t len = 0;
	const char *p = in;

	out[0] = 0;
	while (*p) {
		while (*p == '/')
			p++;
		const char *e = p;
		while (*e && *e != '/')
			e++;
		size_t n = (size_t)(e - p);
		if (n == 2 && p[0] == '.' && p[1] == '.') {
			while (len > 0 && out[len - 1] != '/')
				len--;
			if (len > 0)
				len--;
			out[len] = 0;
		} else if (n > 0 && !(n == 1 && p[0] == '.') && len + n + 2 < size) {
			out[len++] = '/';
			memcpy(out + len, p, n);
			len += n;
			out[len] = 0;
		}
		p = e;
	}
	if (len == 0)
		strcpy(out, "/");
}

// a host path as the guest sees it: below the root it is the root's own path, in the state directory it is /var
// or /private, anything else is on the Linux volume
static const char *guest_path(const char *host, char *out, size_t size)
{
	static char canon_root[4096], canon_state[4096];
	char tmp[4096];
	const char *roots[2];
	size_t n;

	if (!host || host[0] != '/')
		return host;
	snprintf(tmp, sizeof(tmp), "%s", host);
	n = strlen(tmp);
	if (n > 10 && !strcmp(tmp + n - 10, " (deleted)"))
		tmp[n - 10] = 0;
	if (pd_root) {
		if (!canon_root[0] && !realpath(pd_root, canon_root))
			snprintf(canon_root, sizeof(canon_root), "%s", pd_root);
		roots[0] = pd_root, roots[1] = canon_root;
		for (int i = 0; i < 2; i++)
			if (path_under(tmp, roots[i])) {
				const char *rest = tmp + strlen(roots[i]);
				snprintf(out, size, "%s", *rest ? rest : "/");
				return out;
			}
	}
	if (!canon_state[0] && !realpath(state(), canon_state))
		snprintf(canon_state, sizeof(canon_state), "%s", state());
	roots[0] = state(), roots[1] = canon_state;
	for (int i = 0; i < 2; i++)
		if (path_under(tmp, roots[i])) {
			const char *rest = tmp + strlen(roots[i]);
			if (!*rest)
				snprintf(out, size, "/");
			else if (path_under(rest, "/var") || path_under(rest, "/Volumes") || path_under(rest, "/Library/Preferences") ||
			         path_under(rest, "/Users") || path_under(rest, "/dev"))
				snprintf(out, size, "%s", rest);
			else
				snprintf(out, size, "/private%s", rest);
			return out;
		}
	// a file the root reaches through a link into another store path, as /usr/lib/x of a second system tree: the same
	// file under the root is where the guest knows it
	if (pd_root && !strncmp(tmp, "/nix/store/", 11)) {
		const char *rest = strchr(tmp + 11, '/');
		char cand[4096];
		struct stat a, b;

		if (rest && snprintf(cand, sizeof(cand), "%s%s", pd_root, rest) < (int)sizeof(cand) && stat(tmp, &a) == 0 &&
		    stat(cand, &b) == 0 && a.st_dev == b.st_dev && a.st_ino == b.st_ino) {
			snprintf(out, size, "%s", rest);
			return out;
		}
	}
	snprintf(out, size, "%s%s", LINUX_VOLUME, !strcmp(tmp, "/") ? "" : tmp);
	return out;
}

// a host path as the guest names it, one outside the root and the state directory on the Linux volume
const char *pdlinux_guest_path(const char *host, char *out, size_t size)
{
	char tmp[4096];

	if (!pd_root)
		pd_root = getenv("PDLINUX_ROOT");
	const char *g = guest_path(host, tmp, sizeof(tmp));
	snprintf(out, size, "%s", g);
	return out;
}

// where a guest path really is, for a relative one the working directory is looked at too
static int on_linux_volume(const char *host_path)
{
	char real[4096], guest[4096];

	if (!realpath(host_path, real))
		snprintf(real, sizeof(real), "%s", host_path);
	guest_path(real, guest, sizeof(guest));
	return path_under(guest, LINUX_VOLUME);
}

// Darwin's statfs naming the mount: the root is "/", the host's filesystem the Linux volume
static void mount_fixup(char *out, int linux_volume)
{
	uint32_t flags, fsid;

	memcpy(&flags, out + 64, 4);
	memcpy(&fsid, out + 48, 4);
	if (linux_volume) {
		strcpy(out + 88, LINUX_VOLUME);
		strcpy(out + 1112, "linux");
		fsid ^= 0x4c696e78;
		memcpy(out + 48, &fsid, 4);
		flags |= 0x1000;
	} else
		flags |= 0x1000 | 0x4000;
	memcpy(out + 64, &flags, 4);
}

// getattrlist with volume attributes, for the volume that holds host: the common attributes a volume query may
// ask for, then the volume group, its strings after the fixed part. The root is "PureDarwin" at /, the host's
// filesystem "Linux" at the Linux volume
static long getattrlist_volume(const char *host, int fd, const void *attrlist, void *buf, size_t size)
{
	struct { uint16_t count, reserved; uint32_t common, vol, dir, file, fork; } al;
	uint8_t sf[2168], out[4096];
	char host_path[4096];

	memcpy(&al, attrlist, sizeof(al));
	// ATTR_VOL_INFO must be there, the common group limited to what a volume has here, no file or directory groups
	if (!(al.vol & 0x80000000u) || al.dir || al.file || al.fork || (al.common & ~0x8000000fu))
		return -EINVAL;
	long r = darwin_statfs64(host, host ? -1 : fd, sf);
	if (r != 0)
		return r;
	int linux_volume = 0;
	if (host)
		linux_volume = on_linux_volume(host);
	else {
		char link[64];
		snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
		ssize_t n = readlink(link, host_path, sizeof(host_path) - 1);
		linux_volume = n > 0 && (host_path[n] = 0, on_linux_volume(host_path));
	}
	mount_fixup((char *)sf, linux_volume);
	uint32_t bsize, iosize, fsid[2], mflags;
	uint64_t blocks, bfree, bavail, files, ffree;
	memcpy(&bsize, sf, 4);
	memcpy(&iosize, sf + 4, 4);
	memcpy(&blocks, sf + 8, 8);
	memcpy(&bfree, sf + 16, 8);
	memcpy(&bavail, sf + 24, 8);
	memcpy(&files, sf + 32, 8);
	memcpy(&ffree, sf + 40, 8);
	memcpy(fsid, sf + 48, 8);
	memcpy(&mflags, sf + 64, 4);
	const char *mountpoint = linux_volume ? LINUX_VOLUME : "/", *name = linux_volume ? "Linux" : "PureDarwin";
	const char *device = (const char *)sf + 1112;

	uint32_t vol = al.vol & 0xf007ffffu, common = al.common;
	uint32_t *w = (uint32_t *)out, *length = w++;
	struct { uint32_t *ref; const char *text; } strs[4];
	int nstr = 0;
	memset(out, 0, sizeof(out));
	if (common & 0x80000000u) { // ATTR_CMN_RETURNED_ATTRS
		*w++ = common, *w++ = vol, *w++ = 0, *w++ = 0, *w++ = 0;
	}
	if (common & 0x1) { // ATTR_CMN_NAME
		strs[nstr].ref = w, strs[nstr++].text = name;
		w += 2;
	}
	if (common & 0x2) // ATTR_CMN_DEVID
		*w++ = fsid[0];
	if (common & 0x4) // ATTR_CMN_FSID
		*w++ = fsid[0], *w++ = fsid[1];
	if (common & 0x8) // ATTR_CMN_OBJTYPE: VDIR
		*w++ = 2;
	uint64_t b = bsize;
#define PUT64(v) do { uint64_t _v = (v); memcpy(w, &_v, 8); w += 2; } while (0)
	if (vol & 0x1) *w++ = 0;                    // FSTYPE
	if (vol & 0x2) *w++ = 0;                    // SIGNATURE
	if (vol & 0x4) PUT64(blocks * b);           // SIZE
	if (vol & 0x8) PUT64(bfree * b);            // SPACEFREE
	if (vol & 0x10) PUT64(bavail * b);          // SPACEAVAIL
	if (vol & 0x20) PUT64(b);                   // MINALLOCATION
	if (vol & 0x40) PUT64(b);                   // ALLOCATIONCLUMP
	if (vol & 0x80) *w++ = iosize ? iosize : bsize; // IOBLOCKSIZE
	if (vol & 0x100) *w++ = (uint32_t)(files - ffree); // OBJCOUNT
	if (vol & 0x200) *w++ = (uint32_t)(files - ffree); // FILECOUNT
	if (vol & 0x400) *w++ = 0;                  // DIRCOUNT
	if (vol & 0x800) *w++ = (uint32_t)files;    // MAXOBJCOUNT
	if (vol & 0x1000) { strs[nstr].ref = w, strs[nstr++].text = mountpoint; w += 2; } // MOUNTPOINT
	if (vol & 0x2000) { strs[nstr].ref = w, strs[nstr++].text = name; w += 2; }       // NAME
	if (vol & 0x4000) *w++ = mflags;            // MOUNTFLAGS
	if (vol & 0x8000) { strs[nstr].ref = w, strs[nstr++].text = device; w += 2; }     // MOUNTEDDEVICE
	if (vol & 0x10000) PUT64(0);                // ENCODINGSUSED
	if (vol & 0x20000) {                        // CAPABILITIES: format then interfaces, both valid masks after
		// persistent ids, symbolic and hard links, case sensitive and preserving, fast statfs, 2TB files
		uint32_t fmt = 0x1 | 0x2 | 0x4 | 0x100 | 0x200 | 0x400 | 0x800;
		uint32_t caps[8] = { fmt, 0, 0, 0, 0xffffffffu, 0xffffffffu, 0, 0 };
		memcpy(w, caps, 32);
		w += 8;
	}
	if (vol & 0x40000) { memcpy(w, fsid, 8); w += 4; } // UUID, 16 bytes from the fsid
	if (vol & 0x10000000) PUT64(blocks * b);    // QUOTA_SIZE
	if (vol & 0x20000000) PUT64(0);             // RESERVED_SIZE
	if (vol & 0x40000000) {                     // ATTRIBUTES: valid then native, five words each
		uint32_t va[10] = { 0x8000000fu, 0xf007ffffu, 0, 0, 0, 0x8000000fu, 0xf007ffffu, 0, 0, 0 };
		memcpy(w, va, 40);
		w += 10;
	}
#undef PUT64
	for (int i = 0; i < nstr; i++) {
		size_t n = strlen(strs[i].text) + 1;
		if ((uint8_t *)w + n > out + sizeof(out))
			return -ENOMEM;
		strs[i].ref[0] = (uint32_t)((uint8_t *)w - (uint8_t *)strs[i].ref);
		strs[i].ref[1] = (uint32_t)n;
		memcpy(w, strs[i].text, n);
		w = (uint32_t *)((uint8_t *)w + ((n + 3) & ~(size_t)3));
	}
	size_t len = (uint8_t *)w - out;
	*length = (uint32_t)len;
	if (len > size)
		return -ERANGE;
	memcpy(buf, out, len);
	return 0;
}

// getfsstat64(buf, bufsize): the PureDarwin root and the Linux volume, 2168 bytes each
static long darwin_getfsstat(char *buf, long bufsize)
{
	long max = bufsize / 2168, n = 0;

	if (!buf)
		return 2;
	for (int i = 0; i < 2 && n < max; i++) {
		if (darwin_statfs64(i == 0 && pd_root ? pd_root : "/", -1, buf + n * 2168) != 0)
			continue;
		mount_fixup(buf + n * 2168, i == 1);
		n++;
	}
	return n;
}

// chdir: a relative path with ".." is worked out on the guest's own path, so the root and the volume are tops
static const char *chdir_path(const char *path, char *buf, size_t size)
{
	char cwd[4096], guest[4096], joined[8192];
	ssize_t n;

	if (!path || path[0] == '/' || !strstr(path, ".."))
		return rooted(path, buf, size);
	n = readlink("/proc/self/cwd", cwd, sizeof(cwd) - 1);
	if (n <= 0)
		return rooted(path, buf, size);
	cwd[n] = 0;
	guest_path(cwd, guest, sizeof(guest));
	snprintf(joined, sizeof(joined), "%s%s%s", guest, strcmp(guest, "/") ? "/" : "", path);
	collapse(joined, guest, sizeof(guest));
	return rooted(guest, buf, size);
}

// a top-level entry of the root that links to an absolute host path (a store directory) is that directory itself
// to the guest: the answer is kept per name, the root does not change
static const char *root_leak(const char *name, size_t n)
{
	static struct { char name[64]; char *target; } cache[64];
	static _Atomic int count;
	int seen = atomic_load_explicit(&count, memory_order_acquire);

	if (n == 0 || n >= sizeof(cache[0].name))
		return NULL;
	for (int i = 0; i < seen; i++)
		if (!strncmp(cache[i].name, name, n) && !cache[i].name[n])
			return cache[i].target;
	char link[4096], tgt[4096];
	ssize_t r;
	snprintf(link, sizeof(link), "%s/%.*s", pd_root, (int)n, name);
	r = readlink(link, tgt, sizeof(tgt) - 1);
	if (r > 0)
		tgt[r] = 0;
	// only a store directory: any other absolute target is a guest path, looked up inside the root
	char *keep = r > 0 && !strncmp(tgt, "/nix/store/", 11) ? strdup(tgt) : NULL;
	// the table is filled once: a lost race only means the answer is looked up again
	int slot = atomic_fetch_add(&count, 1);
	if (slot >= 64) {
		atomic_store(&count, 64);
		return keep;
	}
	cache[slot].target = keep;
	memcpy(cache[slot].name, name, n);
	cache[slot].name[n] = 0;
	atomic_thread_fence(memory_order_release);
	return keep;
}

// a file to be made in a directory of the root that can be written, as a sandbox's root or the home bound into it:
// the host has nothing at that path either
static int root_new_file(const char *path, const char *host, char *out, size_t size)
{
	char dir[4096], hostdir[4096];
	const char *slash = strrchr(path, '/');

	if (!slash || slash == path || (size_t)(slash - path) >= sizeof(dir) || faccessat(AT_FDCWD, host, F_OK, AT_SYMLINK_NOFOLLOW) == 0)
		return 0;
	memcpy(dir, path, (size_t)(slash - path));
	dir[slash - path] = 0;
	if (pd_root_resolve(pd_root, dir, 0, hostdir, sizeof(hostdir)) != 0 || access(hostdir, W_OK) != 0)
		return 0;
	return snprintf(out, size, "%s%s", hostdir, slash) < (int)size;
}

// a Darwin host (macOS under elftrans, or PureDarwin itself) has a /System, /Library, /usr and /Applications of its own
// where a Linux host has none: there a path the root does not hold is missing, not the host's file of that name, or the
// guest would load the host's frameworks. The host's devices and process files stay the host's, and all of the host is
// under /Volumes/Linux
static int host_is_darwin(void)
{
	static int known = -1;

	if (known < 0)
		known = access("/System/Library/CoreServices/SystemVersion.plist", F_OK) == 0;
	return known;
}

static __thread int base_nofollow; // the caller acts on a link itself, for the lookup inside the root
static const char *rooted_base(const char *path, char *buf, size_t size);

// "x/.." needs x to be there, as the kernel would have it, but the guest path is collapsed before it is mapped: the
// part before each ".." is looked up first, and a missing one leaves out a host path the kernel fails on as macOS does
static int dotdot_parents(const char *path, char *out, size_t size)
{
	char prefix[4096];

	for (const char *p = strstr(path, "/.."); p; p = strstr(p + 1, "/..")) {
		size_t n = (size_t)(p - path);
		if ((p[3] != '/' && p[3] != 0) || n == 0 || n >= sizeof(prefix))
			continue;
		memcpy(prefix, path, n);
		prefix[n] = 0;
		int saved = base_nofollow;
		base_nofollow = 0;
		const char *host = rooted_base(prefix, out, size);
		base_nofollow = saved;
		struct stat st;
		// a link counts as there: one with a guest target is followed later, not by the host kernel
		if (host && lstat(host, &st) == 0 && (S_ISDIR(st.st_mode) || S_ISLNK(st.st_mode)))
			continue;
		if (host != out)
			snprintf(out, size, "%s", host ? host : prefix);
		size_t l = strlen(out);
		snprintf(out + l, size - l, "/..");
		return 0;
	}
	return 1;
}

static const char *rooted_base(const char *path, char *buf, size_t size)
{
	char clean[4096];
	const char *orig = path;

	if (path == NULL || path[0] != '/')
		return path;
	// ".." never leaves the root nor the Linux volume's top, it is settled in the guest's own path
	if (strstr(path, "/.") && strlen(path) < sizeof(clean)) {
		if (strstr(path, "/..") && !dotdot_parents(path, buf, size))
			return buf;
		collapse(path, clean, sizeof(clean));
		path = clean;
	}
	// the guest shares the host's network, so it resolves names with the host's resolver settings
	if (!strcmp(path, "/etc/resolv.conf") || !strcmp(path, "/private/etc/resolv.conf") ||
	    !strcmp(path, "/var/run/resolv.conf")) {
		snprintf(buf, size, "/etc/resolv.conf");
		return buf;
	}
	// and the host's names, as a container's --add-host entries
	if ((!strcmp(path, "/etc/hosts") || !strcmp(path, "/private/etc/hosts")) && access("/etc/hosts", R_OK) == 0) {
		snprintf(buf, size, "/etc/hosts");
		return buf;
	}
	if (path_under(path, LINUX_VOLUME)) {
		const char *rest = path + sizeof(LINUX_VOLUME) - 1;
		snprintf(buf, size, "%s", *rest ? rest : "/");
		return buf;
	}
	// /Volumes is a directory of the state directory, its Linux entry links to the host's root for relative lookups
	if (!strcmp(path, "/Volumes") || !strcmp(path, "/Volumes/")) {
		snprintf(buf, size, "%s/Volumes/Linux", state());
		make_parents(buf);
		struct stat st;
		if (lstat(buf, &st) != 0)
			symlink("/", buf);
		snprintf(buf, size, "%s/Volumes", state());
		return buf;
	}
	// the host's X and ICE sockets are where the host keeps them, /tmp is the state directory's otherwise
	if (path_under(path, "/tmp/.X11-unix") || path_under(path, "/tmp/.ICE-unix") || path_under(path, "/tmp/.font-unix")) {
		if (path != orig) {
			snprintf(buf, size, "%s", clean);
			return buf;
		}
		return orig;
	}
	// /var, /private, /Users and /Library/Preferences go to the state directory, filled on first use from the root
	if (!strncmp(path, "/var/", 5) || !strcmp(path, "/var") || !strncmp(path, "/tmp/", 5) || !strcmp(path, "/tmp") ||
	    !strncmp(path, "/private/", 9) || !strncmp(path, "/Users/", 7) || !strcmp(path, "/Users") ||
	    !strncmp(path, "/Library/Preferences", 20)) {
		const char *p = !strncmp(path, "/private/", 9) ? path + 8 : path;
		snprintf(buf, size, "%s%s", state(), p);
		make_parents(buf);
		if (!strcmp(path, "/tmp") || !strcmp(path, "/private/tmp"))
			mkdir(buf, 01777);
		return buf;
	}
	// a Darwin ttys is the Linux pts of the same number
	if (!strncmp(path, "/dev/ttys", 9) && path[9] >= '0' && path[9] <= '9' && strspn(path + 9, "0123456789") == strlen(path + 9)) {
		snprintf(buf, size, "/dev/pts/%d", atoi(path + 9));
		return buf;
	}
	// the console is a file in the state directory: the host's console is root's, a Darwin system process writes to it
	if (!strcmp(path, "/dev/console") && getenv("PDLINUX_CONSOLE")) {
		snprintf(buf, size, "%s", getenv("PDLINUX_CONSOLE"));
		return buf;
	}
	if (!strcmp(path, "/dev/console")) {
		snprintf(buf, size, "%s/dev/console", state());
		make_parents(buf);
		int fd = open(buf, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
		if (fd >= 0)
			close(fd);
		return buf;
	}
	const char *host = orig;
	if (path != orig) {
		snprintf(buf, size, "%s", clean);
		host = buf;
	}
	if (pd_root == NULL)
		return host;
	char *root_buf = alloca(size);
	const char *lead = path + 1, *slash = strchr(lead, '/');
	const char *leak = slash || *lead ? root_leak(lead, slash ? (size_t)(slash - lead) : strlen(lead)) : NULL;
	if (leak) {
		snprintf(root_buf, size, "%s%s", leak, slash ? slash : "");
		if (faccessat(AT_FDCWD, root_buf, F_OK, AT_SYMLINK_NOFOLLOW) != 0)
			return host;
	} else if (pd_root_resolve(pd_root, path, base_nofollow, root_buf, size) < 0 && !root_new_file(path, host, root_buf, size)) {
		// not in the root at all: the host's own path, as /dev and /proc are
		if (!host_is_darwin() || path_under(path, "/dev") || path_under(path, "/proc") || path_under(path, "/sys"))
			return host;
		// on a Darwin host the name stays in the root, where nothing answers to it
		if (snprintf(root_buf, size, "%s%s", pd_root, path) >= (int)size)
			return host;
	}
	snprintf(buf, size, "%s", root_buf);
	return buf;
}

// symlinks with an absolute target store a guest path, which the host kernel would resolve against its own root: a
// path that is not found is walked here, each link followed with an absolute target mapped through the guest's root
static __thread int rooted_nofollow; // the caller acts on a link itself: lstat, readlink, unlink, rename

static int walk_links(const char *in, char *out, size_t size)
{
	char path[4096], prefix[4096], target[4096], next[4096], mapped[4096];
	int loops = 0;

	snprintf(path, sizeof(path), "%s", in);
	for (;;) {
		int changed = 0;
		const char *p = path;
		prefix[0] = 0;
		while (*p && !changed) {
			while (*p == '/')
				p++;
			const char *e = strchr(p, '/');
			size_t cl = e ? (size_t)(e - p) : strlen(p);
			if (!cl)
				break;
			size_t pl = strlen(prefix);
			if (pl + cl + 2 >= sizeof(prefix))
				return -1;
			prefix[pl] = '/';
			memcpy(prefix + pl + 1, p, cl);
			prefix[pl + 1 + cl] = 0;
			p += cl;
			if (!*p && rooted_nofollow)
				break;
			struct stat st;
			if (lstat(prefix, &st) != 0 || !S_ISLNK(st.st_mode))
				continue;
			ssize_t n = readlink(prefix, target, sizeof(target) - 1);
			if (n <= 0)
				continue;
			target[n] = 0;
			if (++loops > 40)
				return -2;
			if (target[0] == '/') {
				const char *m = rooted_base(target, mapped, sizeof(mapped));
				snprintf(next, sizeof(next), "%s%s", m, p);
			} else {
				prefix[pl] = 0;
				snprintf(next, sizeof(next), "%s/%s%s", prefix, target, p);
			}
			snprintf(path, sizeof(path), "%s", next);
			changed = 1;
		}
		if (!changed)
			break;
	}
	if (loops == 0)
		return -1;
	
	snprintf(out, size, "%s", path);
	return 0;
}

// a path the kernel answers with ELOOP: a link to itself, for a walk that ran out of links to follow
static const char *loop_path(char *buf, size_t size)
{
	struct stat st;

	snprintf(buf, size, "%s/.pdlinux-loop", state());
	if (lstat(buf, &st) != 0 && symlink(".pdlinux-loop", buf) != 0 && errno != EEXIST)
		return NULL;
	return buf;
}

static const char *rooted(const char *path, char *buf, size_t size)
{
	int nofollow = rooted_nofollow;
	char fixed[4096];

	// a relative path from a working directory inside the root is looked up as the guest's absolute path
	if (path && path[0] && path[0] != '/' && pd_root) {
		char cwd[4096], guest[4096], joined[8192];

		if (getcwd(cwd, sizeof(cwd)) && (path_under(cwd, pd_root) || (pd_root_real[0] && path_under(cwd, pd_root_real)))) {
			guest_path(cwd, guest, sizeof(guest));
			snprintf(joined, sizeof(joined), "%s%s%s", guest, strcmp(guest, "/") ? "/" : "", path);
			collapse(joined, fixed, sizeof(fixed));
			path = fixed;
		}
	}
	// a relative path keeps going from the working directory, a link with a guest target on the way is walked too
	if (path && path[0] && path[0] != '/') {
		char cwd[4096], full[8192];

		rooted_nofollow = 0;
		if (faccessat(AT_FDCWD, path, F_OK, nofollow ? AT_SYMLINK_NOFOLLOW : 0) == 0 || errno != ENOENT)
			return path;
		if (!getcwd(cwd, sizeof(cwd)) || snprintf(full, sizeof(full), "%s/%s", cwd, path) >= (int)sizeof(full))
			return path;
		rooted_nofollow = nofollow;
		int w = walk_links(full, fixed, sizeof(fixed));
		rooted_nofollow = 0;
		if (w == 0 && strlen(fixed) < size) {
			snprintf(buf, size, "%s", fixed);
			return buf;
		}
		if (w == -2 && loop_path(buf, size))
			return buf;
		return path;
	}
	rooted_nofollow = 0;
	base_nofollow = nofollow;
	const char *r = rooted_base(path, buf, size);
	base_nofollow = 0;

	if (r != buf || faccessat(AT_FDCWD, r, F_OK, nofollow ? AT_SYMLINK_NOFOLLOW : 0) == 0 || errno != ENOENT)
		return r;
	rooted_nofollow = nofollow;
	int w = walk_links(r, fixed, sizeof(fixed));
	rooted_nofollow = 0;
	if (w == 0 && strlen(fixed) < size) {
		snprintf(buf, size, "%s", fixed);
		return buf;
	}
	if (w == -2 && loop_path(buf, size))
		return buf;
	return r;
}

static const char *rooted_nf(const char *path, char *buf, size_t size)
{
	rooted_nofollow = 1;
	return rooted(path, buf, size);
}

// the PureDarwin root as one directory: a descriptor open on it is told apart by device and inode
int pdlinux_root_fd(int fd)
{
	struct stat a, b;

	return pd_root && fstat(fd, &a) == 0 && stat(pd_root, &b) == 0 && a.st_dev == b.st_dev && a.st_ino == b.st_ino;
}

// a descriptor open on the guest's /dev, whose listing also names the ttys
int pdlinux_dev_fd(int fd)
{
	char dev[4096];
	struct stat a, b;

	snprintf(dev, sizeof(dev), "%s/dev", pd_root ? pd_root : "");
	return fstat(fd, &a) == 0 && (stat(dev, &b) == 0 || stat("/dev", &b) == 0) && a.st_dev == b.st_dev && a.st_ino == b.st_ino;
}

// an entry of the root that links to an absolute host path, as the type of what it leads to: the guest does not see the host
int pdlinux_leak_type(int fd, const char *name)
{
	char tgt[4096];
	struct stat st;
	ssize_t n = readlinkat(fd, name, tgt, sizeof(tgt) - 1);

	if (n <= 0 || tgt[0] != '/' || fstatat(fd, name, &st, 0) != 0)
		return -1;
	return S_ISDIR(st.st_mode) ? 4 : S_ISREG(st.st_mode) ? 8 : -1;
}

// a path relative to a directory descriptor opened on the PureDarwin root or below it: the lookup has to go
// through the same mapping as an absolute path, so it is made absolute and rooted
static const char *rooted_at(long fd, const char *path, char *buf, size_t size, long *fdout)
{
	*fdout = dirfd(fd);
	if (!path || path[0] == '/' || *fdout == AT_FDCWD)
		return rooted(path, buf, size);
	char link[48], target[2048], guest[4096], joined[8192];
	snprintf(link, sizeof(link), "/proc/self/fd/%d", (int)*fdout);
	ssize_t n = readlink(link, target, sizeof(target) - 1);
	if (n <= 0 || target[0] != '/')
		return path;
	target[n] = 0;
	guest_path(target, guest, sizeof(guest));
	snprintf(joined, sizeof(joined), "%s%s%s", guest, strcmp(guest, "/") ? "/" : "", path);
	*fdout = AT_FDCWD;
	return rooted(joined, buf, size);
}

// extended attributes: Darwin names are plain, Linux wants a namespace, so they live under "user."
static long darwin_xattr(long number, long *a, char *buf, size_t size)
{
	int by_fd = number & 1; // the f* forms are the odd numbers: 235 fgetxattr, 237, 239, 241
	char name[300];
	long options;

	if (number == 234 || number == 235 || number == 236 || number == 237)
		options = a[5];
	else
		options = number == 238 || number == 239 ? a[2] : a[3];
	const char *path = by_fd ? NULL : rooted((const char *)a[0], buf, size);
	int follow = !(options & 1);

	if (number >= 234 && number <= 239) {
		snprintf(name, sizeof(name), "user.%s", (const char *)a[1]);
		switch (number) {
		case 234: case 235:
			return by_fd ? raw(SYS_fgetxattr, a[0], (long)name, a[2], a[3], 0, 0)
			             : raw(follow ? SYS_getxattr : SYS_lgetxattr, (long)path, (long)name, a[2], a[3], 0, 0);
		case 236: case 237: {
			long flags = (options & 2 ? 1 : 0) | (options & 4 ? 2 : 0);
			return by_fd ? raw(SYS_fsetxattr, a[0], (long)name, a[2], a[3], flags, 0)
			             : raw(follow ? SYS_setxattr : SYS_lsetxattr, (long)path, (long)name, a[2], a[3], flags, 0);
		}
		default:
			return by_fd ? raw(SYS_fremovexattr, a[0], (long)name, 0, 0, 0, 0)
			             : raw(follow ? SYS_removexattr : SYS_lremovexattr, (long)path, (long)name, 0, 0, 0, 0);
		}
	}
	// listxattr: only the names under "user.", without it. The list is rebuilt in a buffer of the full size
	long n = by_fd ? raw(SYS_flistxattr, a[0], 0, 0, 0, 0, 0)
	               : raw(follow ? SYS_listxattr : SYS_llistxattr, (long)path, 0, 0, 0, 0, 0);
	if (n <= 0)
		return n;
	char *all = malloc(n);
	if (!all)
		return -ENOMEM;
	n = by_fd ? raw(SYS_flistxattr, a[0], (long)all, n, 0, 0, 0)
	          : raw(follow ? SYS_listxattr : SYS_llistxattr, (long)path, (long)all, n, 0, 0, 0);
	long out = 0;
	for (long i = 0; i < n; i += strlen(all + i) + 1) {
		if (strncmp(all + i, "user.", 5) != 0)
			continue;
		size_t len = strlen(all + i + 5) + 1;
		if (a[1] && out + (long)len <= a[2])
			memcpy((char *)a[1] + out, all + i + 5, len);
		else if (a[1]) {
			free(all);
			return -ERANGE;
		}
		out += len;
	}
	free(all);
	return out;
}


// host programs: a guest runs what the Darwin root holds. A program that only exists on the host (or is not a Mach-O
// outside the root) is refused like a missing one, unless PDLINUX_HOST_ALLOW or $state/etc/pdlinux-host-allow lists
// it: entries are basenames or absolute host paths, "*" allows all
static int host_listed(const char *list, char sep, const char *path)
{
	const char *base = strrchr(path, '/');
	base = base ? base + 1 : path;
	size_t bl = strlen(base), pl = strlen(path);

	for (const char *e = list; *e;) {
		size_t n = strcspn(e, sep == ':' ? ":" : "\n");
		const char *end = e + n;
		while (e < end && (*e == ' ' || *e == '\t'))
			e++;
		size_t l = (size_t)(end - e);
		while (l && (e[l - 1] == ' ' || e[l - 1] == '\t' || e[l - 1] == '\r'))
			l--;
		if (l && *e != '#' && ((l == 1 && *e == '*') || (e[0] == '/' ? l == pl && !memcmp(e, path, l) : l == bl && !memcmp(e, base, l))))
			return 1;
		e = end + (*end ? 1 : 0);
	}
	return 0;
}

static int host_allowed(const char *path)
{
	const char *env = getenv("PDLINUX_HOST_ALLOW");
	char file[1200], text[4096];

	if (env && host_listed(env, ':', path))
		return 1;
	snprintf(file, sizeof(file), "%s/etc/pdlinux-host-allow", state());
	int fd = open(file, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return 0;
	ssize_t n = read(fd, text, sizeof(text) - 1);
	close(fd);
	if (n <= 0)
		return 0;
	text[n] = 0;
	return host_listed(text, '\n', path);
}

static void host_refused(const char *path)
{
	static char *seen[32];
	static int nseen;
	char line[2300];

	for (int i = 0; i < nseen; i++)
		if (!strcmp(seen[i], path))
			return;
	if (nseen < 32)
		seen[nseen++] = strdup(path);
	int n = snprintf(line, sizeof(line), "pdlinux: host program %s refused (not in PDLINUX_HOST_ALLOW)\n", path);
	raw(SYS_write, 2, (long)line, n, 0, 0, 0);
}

// whether the program at target (already mapped through the root) may run: 0 or a negative errno
static int host_exec_check(const char *target, int depth)
{
	char head[256] = { 0 };
	int in_root = 0;
	size_t rl = pd_root ? strlen(pd_root) : 0;

	size_t rr = strlen(pd_root_real);

	if (rl && !strncmp(target, pd_root, rl) && (target[rl] == '/' || !target[rl]))
		in_root = 1;
	else if (rr && !strncmp(target, pd_root_real, rr) && (target[rr] == '/' || !target[rr]))
		in_root = 1; // the root's own tree by its resolved name, such as its store path
	else if (!strncmp(target, state(), strlen(state())))
		in_root = 1;
	int fd = open(target, O_RDONLY | O_CLOEXEC);
	ssize_t n = 0;
	if (fd >= 0) {
		n = read(fd, head, sizeof(head) - 1);
		close(fd);
	}
	uint32_t magic = n >= 4 ? *(uint32_t *)head : 0;
	if (magic == 0xfeedfacf || magic == 0xfeedface || magic == 0xbebafeca || magic == 0xcafebabe)
		return 0;
	int script = n >= 3 && head[0] == '#' && head[1] == '!';
	// a script anywhere is the guest's own to run, only its interpreter decides, and that is looked up in the root
	if (!in_root && !script) {
		if (host_allowed(target))
			return 0;
		host_refused(target);
		return -ENOENT;
	}
	if (!script || depth > 4)
		return 0;
	char *interp = head + 2;
	while (*interp == ' ' || *interp == '\t')
		interp++;
	interp[strcspn(interp, "\n \t")] = 0;
	if (interp[0] != '/')
		return 0;
	char ibuf[2048];
	return host_exec_check(rooted(interp, ibuf, sizeof(ibuf)), depth + 1);
}

// opening a web link: the guest has no browser, so its LaunchServices runs this stand-in, which hands http, https and
// mailto links to the host's xdg-open with the host's environment, which the launcher passed on as PDLINUX_HOSTENV_*
static long host_open_url(char **argv)
{
	static const char *const names[] = { "PATH", "DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "DBUS_SESSION_BUS_ADDRESS",
	                                     "XDG_RUNTIME_DIR", "XDG_DATA_DIRS", "XDG_CURRENT_DESKTOP", "XDG_SESSION_TYPE", "BROWSER", "LANG" };
	const char *url = argv && argv[0] && argv[1] ? argv[1] : NULL;
	char *env[16], vars[14][1024], hostpath[2048], cand[2300];
	int ne = 0;

	if (!url || (strncmp(url, "http://", 7) && strncmp(url, "https://", 8) && strncmp(url, "mailto:", 7)))
		return -EINVAL;
	hostpath[0] = 0;
	for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
		char key[64];
		snprintf(key, sizeof(key), "PDLINUX_HOSTENV_%s", names[i]);
		const char *v = getenv(key);
		if (!v)
			continue;
		snprintf(vars[ne], sizeof(vars[ne]), "%s=%s", names[i], v);
		if (!strcmp(names[i], "PATH"))
			snprintf(hostpath, sizeof(hostpath), "%s", v);
		env[ne] = vars[ne];
		ne++;
	}
	// the host user's home, not the guest's /var/root the launcher may have set
	struct passwd *pw = getpwuid(getuid());
	if (pw && pw->pw_dir) {
		snprintf(vars[ne], sizeof(vars[ne]), "HOME=%s", pw->pw_dir);
		env[ne] = vars[ne];
		ne++;
	}
	env[ne] = NULL;
	strncat(hostpath, ":/run/current-system/sw/bin:/usr/local/bin:/usr/bin:/bin", sizeof(hostpath) - strlen(hostpath) - 1);
	for (char *dir = hostpath, *next; dir; dir = next) {
		next = strchr(dir, ':');
		if (next)
			*next++ = 0;
		if (!*dir)
			continue;
		snprintf(cand, sizeof(cand), "%s/xdg-open", dir);
		if (access(cand, X_OK) == 0) {
			char *av[] = { "xdg-open", (char *)url, NULL };
			return raw(SYS_execve, (long)cand, (long)av, (long)env, 0, 0, 0);
		}
	}
	return -ENOENT;
}

// URL schemes an app declares: the host should hand them back to this session, so a launched app's Info.plist is read
// for CFBundleURLTypes (XML or binary) and each scheme gets a per-user host handler that desktop.sh open-url answers,
// undone by the launcher's stop. The state is $XDG_RUNTIME_DIR/schemes/<scheme> holding the executable, .prev the old default
static int plist_xml_schemes(const char *buf, size_t n, char out[][64], int max)
{
	const char *p = memmem(buf, n, "CFBundleURLSchemes", 18), *end;
	int k = 0;

	while (p && k < max) {
		const char *s = memmem(p, n - (size_t)(p - buf), "<string>", 8);
		const char *a = memmem(p, n - (size_t)(p - buf), "</array>", 8);
		if (!s || (a && a < s))
			break;
		s += 8;
		end = memmem(s, n - (size_t)(s - buf), "</string>", 9);
		if (!end)
			break;
		if (end - s < 64) {
			memcpy(out[k], s, (size_t)(end - s));
			out[k++][end - s] = 0;
		}
		p = end;
	}
	return k;
}

struct bplist {
	const uint8_t *b;
	size_t n, offsize, refsize, count, table;
};

static uint64_t bp_be(const uint8_t *p, size_t len)
{
	uint64_t v = 0;

	while (len--)
		v = v << 8 | *p++;
	return v;
}

static const uint8_t *bp_obj(const struct bplist *b, uint64_t ref)
{
	if (ref >= b->count)
		return NULL;
	uint64_t off = bp_be(b->b + b->table + ref * b->offsize, b->offsize);
	return off < b->n ? b->b + off : NULL;
}

// the element count that follows a marker, and where the elements start
static int bp_len(const struct bplist *b, const uint8_t *o, size_t *count, const uint8_t **data)
{
	size_t c = o[0] & 0xf;

	*data = o + 1;
	if (c == 0xf) {
		size_t w = (size_t)1 << (o[1] & 0xf);
		if (o + 2 + w > b->b + b->n)
			return 0;
		c = (size_t)bp_be(o + 2, w);
		*data = o + 2 + w;
	}
	*count = c;
	return *data <= b->b + b->n;
}

static int bp_string(const struct bplist *b, uint64_t ref, char *out, size_t size)
{
	const uint8_t *o = bp_obj(b, ref), *d;
	size_t c;

	if (!o || (o[0] & 0xf0) != 0x50 || !bp_len(b, o, &c, &d) || c >= size || d + c > b->b + b->n)
		return 0;
	memcpy(out, d, c);
	out[c] = 0;
	return 1;
}

// the value of key in a dictionary object, as a reference
static int bp_dict_get(const struct bplist *b, const uint8_t *o, const char *key, uint64_t *val)
{
	const uint8_t *d;
	size_t c;
	char name[128];

	if (!o || (o[0] & 0xf0) != 0xd0 || !bp_len(b, o, &c, &d) || d + 2 * c * b->refsize > b->b + b->n)
		return 0;
	for (size_t i = 0; i < c; i++)
		if (bp_string(b, bp_be(d + i * b->refsize, b->refsize), name, sizeof(name)) && !strcmp(name, key)) {
			*val = bp_be(d + (c + i) * b->refsize, b->refsize);
			return 1;
		}
	return 0;
}

static int plist_binary_schemes(const uint8_t *buf, size_t n, char out[][64], int max)
{
	struct bplist b = { buf, n, 0, 0, 0, 0 };
	uint64_t top, types, ref;
	const uint8_t *t, *d, *e;
	size_t tc, k = 0;

	if (n < 40 || memcmp(buf, "bplist00", 8))
		return 0;
	b.offsize = buf[n - 26], b.refsize = buf[n - 25];
	b.count = (size_t)bp_be(buf + n - 24, 8);
	top = bp_be(buf + n - 16, 8);
	b.table = (size_t)bp_be(buf + n - 8, 8);
	if (!b.offsize || !b.refsize || b.offsize > 8 || b.refsize > 8 || b.table + b.count * b.offsize > n - 32)
		return 0;
	if (!bp_dict_get(&b, bp_obj(&b, top), "CFBundleURLTypes", &types))
		return 0;
	t = bp_obj(&b, types);
	if (!t || (t[0] & 0xf0) != 0xa0 || !bp_len(&b, t, &tc, &d) || d + tc * b.refsize > buf + n)
		return 0;
	for (size_t i = 0; i < tc; i++) {
		const uint8_t *dict = bp_obj(&b, bp_be(d + i * b.refsize, b.refsize));
		size_t sc;
		if (!bp_dict_get(&b, dict, "CFBundleURLSchemes", &ref))
			continue;
		e = bp_obj(&b, ref);
		const uint8_t *sd;
		if (!e || (e[0] & 0xf0) != 0xa0 || !bp_len(&b, e, &sc, &sd) || sd + sc * b.refsize > buf + n)
			continue;
		for (size_t j = 0; j < sc && k < (size_t)max; j++)
			if (bp_string(&b, bp_be(sd + j * b.refsize, b.refsize), out[k], 64))
				k++;
	}
	return (int)k;
}

// run a host program with the host environment, its first output line in line
static int host_run(const char *prog, char *const argv[], char *const env[], char *line, size_t size)
{
	int fd[2], status = 0;
	ssize_t n = 0;

	if (line)
		line[0] = 0;
	if (pipe(fd) != 0)
		return -1;
	pid_t pid = fork();
	if (pid < 0)
		return -1;
	if (pid == 0) {
		dup2(fd[1], 1);
		int nul = open("/dev/null", O_RDWR);
		dup2(nul, 0);
		dup2(nul, 2);
		execve(prog, argv, env);
		_exit(127);
	}
	close(fd[1]);
	if (line && size > 1)
		n = read(fd[0], line, size - 1);
	close(fd[0]);
	waitpid(pid, &status, 0);
	if (line) {
		line[n > 0 ? n : 0] = 0;
		line[strcspn(line, "\n")] = 0;
	}
	return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

// the loader's own lookups of the program, dyld and an interpreter: an absolute guest path resolved inside the root,
// the host's path when the root does not have it
const char *pdlinux_root_lookup(const char *guest, char *out, size_t size)
{
	if (!pd_root)
		pd_root = getenv("PDLINUX_ROOT");
	if (!pd_root || !guest || guest[0] != '/' || pd_root_resolve(pd_root, guest, 0, out, size) < 0)
		snprintf(out, size, "%s", guest ? guest : "");
	return out;
}

// a path of the root or the state directory as the guest names it, anything else unchanged
const char *pdlinux_guest_path_in_root(const char *host, char *out, size_t size)
{
	char tmp[4096];

	if (!pd_root)
		pd_root = getenv("PDLINUX_ROOT");
	const char *g = guest_path(host, tmp, sizeof(tmp));
	if (!strncmp(g, LINUX_VOLUME "/", sizeof(LINUX_VOLUME)) && strncmp(host, LINUX_VOLUME, sizeof(LINUX_VOLUME) - 1))
		g = host;
	snprintf(out, size, "%s", g);
	return out;
}

void pdlinux_register_schemes(const char *given)
{
	char exe_real[4096];
	const char *exe = realpath(given, exe_real) ? exe_real : given;
	static const char *const hostnames[] = { "PATH", "DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "DBUS_SESSION_BUS_ADDRESS",
	                                         "XDG_RUNTIME_DIR", "XDG_DATA_DIRS", "XDG_DATA_HOME", "XDG_CONFIG_HOME",
	                                         "XDG_CURRENT_DESKTOP", "XDG_SESSION_TYPE", "BROWSER", "LANG" };
	const char *run = getenv("XDG_RUNTIME_DIR"), *script = getenv("PDLINUX_SESSION_SCRIPT"), *root = getenv("PDLINUX_ROOT");
	char plist[4096], schemes[16][64], path[4096];
	char *env[20], vars[18][1024];
	int ne = 0, ns = 0;
	const char *cut = exe ? strstr(exe, ".app/Contents/MacOS/") : NULL;

	if (!cut || !run || !script || !root || getenv("PD_NO_SCHEME_ROUTING"))
		return;
	snprintf(plist, sizeof(plist), "%.*s.app/Contents/Info.plist", (int)(cut - exe), exe);
	int fd = open(plist, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return;
	static uint8_t buf[1 << 20];
	ssize_t n = read(fd, buf, sizeof(buf));
	close(fd);
	if (n <= 0)
		return;
	ns = plist_binary_schemes(buf, (size_t)n, schemes, 16);
	if (!ns)
		ns = plist_xml_schemes((const char *)buf, (size_t)n, schemes, 16);
	for (int i = 0; i < ns; i++) {
		char *c = schemes[i];
		for (; *c; c++)
			if (*c >= 'A' && *c <= 'Z')
				*c += 32;
	}
	// the host's own session, as for opening links
	char hostpath[2048] = "";
	for (size_t i = 0; i < sizeof(hostnames) / sizeof(hostnames[0]); i++) {
		char key[64];
		snprintf(key, sizeof(key), "PDLINUX_HOSTENV_%s", hostnames[i]);
		const char *v = getenv(key);
		if (!v || ne >= 16)
			continue;
		snprintf(vars[ne], sizeof(vars[ne]), "%s=%s", hostnames[i], v);
		if (!strcmp(hostnames[i], "PATH"))
			snprintf(hostpath, sizeof(hostpath), "%s", v);
		env[ne] = vars[ne];
		ne++;
	}
	struct passwd *pw = getpwuid(getuid());
	const char *home = pw && pw->pw_dir ? pw->pw_dir : NULL;
	if (!home)
		return;
	snprintf(vars[ne], sizeof(vars[ne]), "HOME=%s", home);
	env[ne] = vars[ne];
	env[++ne] = NULL;
	strncat(hostpath, ":/run/current-system/sw/bin:/usr/local/bin:/usr/bin:/bin", sizeof(hostpath) - strlen(hostpath) - 1);
	char xdgmime[2300] = "";
	for (char *dir = hostpath, *next; dir && !xdgmime[0]; dir = next) {
		next = strchr(dir, ':');
		if (next)
			*next++ = 0;
		if (!*dir)
			continue;
		snprintf(path, sizeof(path), "%s/xdg-mime", dir);
		if (access(path, X_OK) == 0)
			snprintf(xdgmime, sizeof(xdgmime), "%s", path);
	}
	if (!xdgmime[0])
		return;
	const char *dh = getenv("PDLINUX_HOSTENV_XDG_DATA_HOME");
	char data[2048], dir[2300], file[2300], prevfile[2300], desk[160], cur[512], mime[160];
	if (dh && *dh)
		snprintf(data, sizeof(data), "%s", dh);
	else
		snprintf(data, sizeof(data), "%s/.local/share", home);
	snprintf(dir, sizeof(dir), "%s/schemes", run);
	mkdir(dir, 0700);
	for (int i = 0; i < ns; i++) {
		const char *s = schemes[i];
		int ok = s[0] != 0 && strcmp(s, "http") && strcmp(s, "https") && strcmp(s, "file") && strcmp(s, "ftp") &&
		         strcmp(s, "mailto");
		for (const char *c = s; ok && *c; c++)
			ok = (*c >= 'a' && *c <= 'z') || (*c >= '0' && *c <= '9') || *c == '+' || *c == '.' || *c == '-';
		if (!ok)
			continue;
		snprintf(file, sizeof(file), "%s/schemes/%s", run, s);
		snprintf(prevfile, sizeof(prevfile), "%s.prev", file);
		// an app that is already registered with this executable is left alone
		int rf = open(file, O_RDONLY | O_CLOEXEC);
		if (rf >= 0) {
			char old[4096] = "";
			ssize_t m = read(rf, old, sizeof(old) - 1);
			close(rf);
			old[m > 0 ? m : 0] = 0;
			old[strcspn(old, "\n")] = 0;
			if (!strcmp(old, exe))
				continue;
		}
		snprintf(desk, sizeof(desk), "pdlinux-url-%s.desktop", s);
		snprintf(mime, sizeof(mime), "x-scheme-handler/%s", s);
		char *qa[] = { "xdg-mime", "query", "default", mime, NULL };
		host_run(xdgmime, qa, env, cur, sizeof(cur));
		FILE *f;
		if (strcmp(cur, desk) && (f = fopen(prevfile, "w"))) {
			fprintf(f, "%s\n", cur);
			fclose(f);
		}
		if ((f = fopen(file, "w"))) {
			fprintf(f, "%s\n", exe);
			fclose(f);
		}
		snprintf(path, sizeof(path), "%s/applications", data);
		mkdir(data, 0755);
		mkdir(path, 0755);
		snprintf(path, sizeof(path), "%s/applications/%s", data, desk);
		if ((f = fopen(path, "w"))) {
			const char *d = getenv("PDLINUX_HOSTENV_DISPLAY"), *w = getenv("PDLINUX_HOSTENV_WAYLAND_DISPLAY"),
			           *x = getenv("PDLINUX_HOSTENV_XAUTHORITY");
			char self[2048];
			ssize_t sl = readlink("/proc/self/exe", self, sizeof(self) - 1);
			self[sl > 0 ? sl : 0] = 0;
			fprintf(f, "[Desktop Entry]\nType=Application\nName=PureDarwin %s links\nNoDisplay=true\n", s);
			fprintf(f, "Exec=env PD_RUN=\"%s\" PD_ROOT=\"%s\" PDLINUX=\"%s\" DISPLAY=\"%s\" XAUTHORITY=\"%s\" "
			           "WAYLAND_DISPLAY=\"%s\" bash \"%s\" open-url %%u\nMimeType=%s;\n",
			        run, root, self, d ? d : "", x ? x : "", w ? w : "", script, mime);
			fclose(f);
		}
		char *da[] = { "xdg-mime", "default", desk, mime, NULL };
		host_run(xdgmime, da, env, NULL, 0);
	}
}

// a symlink's absolute target is a guest path, which the host kernel would resolve against its own root: it is stored as
// the host path it maps to, and read back as the guest path, so the link works for the guest and for the host
static const char *link_target_store(const char *target, char *out, size_t size)
{
	if (!target || target[0] != '/')
		return target;
	const char *m = rooted(target, out, size);
	return m;
}

static long link_target_read(long number, long a0, long a1, long a2, long a3)
{
	char host[4096], guest[4096];
	long n = number == 58 ? raw(SYS_readlink, a0, (long)host, sizeof(host) - 1, 0, 0, 0)
	                      : raw(SYS_readlinkat, a0, a1, (long)host, sizeof(host) - 1, 0, 0);
	size_t cap = (size_t)(number == 58 ? a2 : a3);
	char *dst = (char *)(number == 58 ? a1 : a2);

	if (n < 0)
		return n;
	host[n] = 0;
	const char *r = host;
	if (host[0] == '/' && strncmp(host, LINUX_VOLUME, sizeof(LINUX_VOLUME) - 1)) {
		const char *g = guest_path(host, guest, sizeof(guest));
		if (strncmp(g, LINUX_VOLUME "/", sizeof(LINUX_VOLUME)) != 0 || !strncmp(host, "/Volumes/", 9))
			r = g;
		// a store target that maps back to this very link would loop, so the guest gets the store path
		char self[4096], back[4096];
		ssize_t bn;
		if (r == g && pd_root && !strncmp(host, "/nix/store/", 11) &&
		    snprintf(self, sizeof(self), "%s%s", pd_root, g) < (int)sizeof(self) &&
		    (bn = readlink(self, back, sizeof(back) - 1)) > 0 && (back[bn] = 0, !strcmp(back, host)))
			r = host;
	}
	size_t len = strlen(r);
	if (len > cap)
		len = cap;
	memcpy(dst, r, len);
	return (long)len;
}

// a program that runs with root as its effective user: one with the setuid bit that the host user owns, or one the tree
// lists in /etc/pdlinux-setuid, as the store keeps no setuid bit. Rootless, root is only a name for the host user
static int setuid_root_exec(const char *target)
{
	struct stat st, ls;
	char lb[4096], line[4096], hb[4096];
	int hit = 0;

	if (!rootless() || stat(target, &st) != 0)
		return 0;
	if ((st.st_mode & S_ISUID) && st.st_uid == getuid())
		return 1;
	FILE *f = fopen(rooted("/etc/pdlinux-setuid", lb, sizeof(lb)), "r");
	if (!f)
		return 0;
	while (!hit && fgets(line, sizeof(line), f)) {
		line[strcspn(line, "\n")] = 0;
		if (line[0] != '/')
			continue;
		if (stat(rooted(line, hb, sizeof(hb)), &ls) == 0 && ls.st_dev == st.st_dev && ls.st_ino == st.st_ino)
			hit = 1;
	}
	fclose(f);
	return hit;
}

// execve: a Darwin program runs again through this loader, which maps it fresh; Linux programs and scripts are sorted out there
static long darwin_execve(const char *path, char **argv, char **envp)
{
	char buf[2048], self[2048];
	ssize_t sl = readlink("/proc/self/exe", self, sizeof(self) - 1);
	int argc = 0;

	if (sl < 0)
		return -ENOEXEC;
	self[sl] = 0;
	if (!strcmp(path, "/usr/libexec/pdlinux-open-url"))
		return host_open_url(argv);
	if (sandbox_active()) {
		char g[4096];
		const char *gp = sb_guest(-2, path, 0, g, sizeof(g));
		long denied = gp ? sandbox_check_path(SB_PROCESS_EXEC, gp) : 0;
		if (denied)
			return denied;
	}
	const char *target = rooted(path, buf, sizeof(buf));
	if (access(target, X_OK) != 0)
		return -errno;
	int allowed = host_exec_check(target, 0);
	if (allowed < 0)
		return allowed;
	while (argv && argv[argc])
		argc++;
	// the task's Mach names survive the exec: the new image rejoins its broker task
	char task[16];
	snprintf(task, sizeof(task), "%u", machc_task());
	char **nargv = calloc((size_t)argc + 9, sizeof(char *));
	int at = 0;
	nargv[at++] = self;
	// a sandboxed program's profile goes on with it, read by the new loader before anything runs
	char sbfd[16];
	int sfd = sandbox_export_fd();
	if (sandbox_active() && sfd < 0)
		return -ENOMEM;
	if (sfd >= 0) {
		snprintf(sbfd, sizeof(sbfd), "%d", sfd);
		nargv[at++] = "--sandbox-fd";
		nargv[at++] = sbfd;
	}
	nargv[at++] = "--task";
	nargv[at++] = task;
	nargv[at++] = "--argv0";
	nargv[at++] = argc > 0 ? argv[0] : (char *)path;
	nargv[at++] = (char *)target;
	for (int k = 1; k < argc; k++)
		nargv[at++] = argv[k];
	// a job's setuid and setgid follow it into the new loader, a setuid program's effective user is root's
	char uid[48], gid[48], euid[48];
	snprintf(uid, sizeof(uid), "PDLINUX_GUEST_UID=%ld", rootless() ? ruid_cur() : guest_uid);
	snprintf(euid, sizeof(euid), "PDLINUX_GUEST_EUID=%ld", setuid_root_exec(target) ? 0L : euid_cur());
	snprintf(gid, sizeof(gid), "PDLINUX_GUEST_GID=%ld", guest_gid);
	// what the loader itself needs stays in the environment, whatever the program passes on
	static const char *const keep[] = {
		"PDLINUX_ROOT", "PDLINUX_ROOTLESS", "PDLINUX_HOST_ALLOW", "XDG_RUNTIME_DIR",
		"PDLINUX_TRACE", "PDLINUX_TRACE_ONLY", "PDLINUX_TRACE_FILE", "PDLINUX_LOG",
	};
	int envc = 0;
	while (envp && envp[envc])
		envc++;
	char **nenv = calloc((size_t)envc + sizeof(keep) / sizeof(keep[0]) + 4, sizeof(char *));
	int ne = 0;
	if (rootless()) {
		nenv[ne++] = uid;
		nenv[ne++] = euid;
	} else if (guest_uid >= 0) {
		nenv[ne++] = uid;
	}
	if (guest_gid >= 0)
		nenv[ne++] = gid;
	for (int k = 0; k < envc; k++) {
		if (rootless() && !strncmp(envp[k], "PDLINUX_GUEST_EUID=", sizeof("PDLINUX_GUEST_EUID=") - 1))
			continue;
		if (((guest_uid >= 0 || rootless()) && !strncmp(envp[k], "PDLINUX_GUEST_UID=", sizeof("PDLINUX_GUEST_UID=") - 1)) ||
		    (guest_gid >= 0 && !strncmp(envp[k], "PDLINUX_GUEST_GID=", sizeof("PDLINUX_GUEST_GID=") - 1)))
			continue;
		nenv[ne++] = envp[k];
	}
	for (size_t k = 0; k < sizeof(keep) / sizeof(keep[0]); k++) {
		size_t kl = strlen(keep[k]);
		int have = 0;
		for (int j = 0; j < envc; j++)
			if (strncmp(envp[j], keep[k], kl) == 0 && envp[j][kl] == '=')
				have = 1;
		const char *v = getenv(keep[k]);
		if (!have && v) {
			size_t n = kl + strlen(v) + 2;
			char *e = malloc(n);
			snprintf(e, n, "%s=%s", keep[k], v);
			nenv[ne++] = e;
		}
	}
	long r = raw(SYS_execve, (long)self, (long)nargv, (long)nenv, 0, 0, 0);
	if (sfd >= 0)
		close(sfd);
	free(nargv);
	free(nenv);
	return r;
}

// Darwin's 64-bit stat, 144 bytes: the layout of __DARWIN_STRUCT_STAT64 in xnu's sys/stat.h
struct darwin_stat64 {
	int32_t st_dev;
	uint16_t st_mode, st_nlink;
	uint64_t st_ino;
	uint32_t st_uid, st_gid;
	int32_t st_rdev, pad;
	int64_t atime_sec, atime_nsec, mtime_sec, mtime_nsec, ctime_sec, ctime_nsec, btime_sec, btime_nsec;
	int64_t st_size, st_blocks;
	int32_t st_blksize;
	uint32_t st_flags, st_gen;
	int32_t st_lspare;
	int64_t st_qspare[2];
};

static long stat_into(int dirfd, const char *path, int flags, struct darwin_stat64 *out)
{
	struct statx sx;

	if (statx(dirfd, path, flags | AT_NO_AUTOMOUNT, STATX_BASIC_STATS | STATX_BTIME, &sx) != 0)
		return -errno;
	memset(out, 0, sizeof(*out));
	out->st_dev = (int32_t)((sx.stx_dev_major << 24) | (sx.stx_dev_minor & 0xffffff));
	out->st_mode = sx.stx_mode;
	out->st_nlink = sx.stx_nlink;
	out->st_ino = sx.stx_ino;
	out->st_uid = (uint32_t)uid_out(sx.stx_uid);
	out->st_gid = (uint32_t)gid_out(sx.stx_gid);
	out->st_rdev = (int32_t)((sx.stx_rdev_major << 24) | (sx.stx_rdev_minor & 0xffffff));
	out->atime_sec = sx.stx_atime.tv_sec, out->atime_nsec = sx.stx_atime.tv_nsec;
	out->mtime_sec = sx.stx_mtime.tv_sec, out->mtime_nsec = sx.stx_mtime.tv_nsec;
	out->ctime_sec = sx.stx_ctime.tv_sec, out->ctime_nsec = sx.stx_ctime.tv_nsec;
	if (sx.stx_mask & STATX_BTIME)
		out->btime_sec = sx.stx_btime.tv_sec, out->btime_nsec = sx.stx_btime.tv_nsec;
	out->st_size = sx.stx_size;
	out->st_blocks = sx.stx_blocks;
	out->st_blksize = sx.stx_blksize;
	return 0;
}

// Darwin's fcntl: the first four commands agree with Linux, the rest are Darwin's own
static long darwin_fcntl(long fd, long cmd, long arg)
{
	switch (cmd) {
	case 0: case 67: {
		long r = raw(SYS_fcntl, fd, cmd ? F_DUPFD_CLOEXEC : F_DUPFD, arg, 0, 0, 0);
		if (r >= 0)
			darwin_kevent_fd_dup((int)fd, (int)r);
		return r;
	}
	case 101: return 0; // F_SPECULATIVE_READ: a read-ahead hint
	case 51: case 85: return raw(SYS_fsync, fd, 0, 0, 0, 0, 0); // F_FULLFSYNC and F_BARRIERFSYNC: the host's fsync is as far as it goes
	case 1: case 2: case 3: return raw(SYS_fcntl, fd, cmd, arg, 0, 0, 0);
	case 4: return raw(SYS_fcntl, fd, F_SETFL, linux_open_flags(arg), 0, 0, 0);
	case 0x5044: return pdlinux_same_file((int)fd, (int)arg); // F_PD_SAMEFILE, mesa's two-fd check
	case 7: case 8: case 9: // F_GETLK, F_SETLK, F_SETLKW: Darwin's struct flock orders its fields and lock types otherwise
	case 90: case 91: case 92: { // F_OFD_SETLK, F_OFD_SETLKW, F_OFD_GETLK: the same structure, locks of the open file
		struct darwin_flock {
			int64_t start, len;
			int32_t pid;
			int16_t type, whence;
		} *d = (struct darwin_flock *)arg;
		struct flock l = { .l_type = d->type == 1 ? F_RDLCK : d->type == 3 ? F_WRLCK : F_UNLCK,
		                   .l_whence = d->whence, .l_start = d->start, .l_len = d->len, .l_pid = d->pid };
		int lcmd = cmd == 7 ? F_GETLK : cmd == 8 ? F_SETLK : cmd == 9 ? F_SETLKW : cmd == 90 ? F_OFD_SETLK : cmd == 91 ? F_OFD_SETLKW : F_OFD_GETLK;
		if (cmd >= 90)
			l.l_pid = 0;
		long r = raw(SYS_fcntl, fd, lcmd, (long)&l, 0, 0, 0);
		if (r == 0 && (cmd == 7 || cmd == 92)) {
			d->type = l.l_type == F_RDLCK ? 1 : l.l_type == F_WRLCK ? 3 : 2;
			d->whence = l.l_whence, d->start = l.l_start, d->len = l.l_len, d->pid = l.l_pid;
		}
		return r;
	}
	case 50: case 102: { // F_GETPATH, F_GETPATH_NOFIRMLINK: a MAXPATHLEN buffer, the path as the guest names it
		char link[64], host[4096], guest[4096];
		snprintf(link, sizeof(link), "/proc/self/fd/%ld", fd);
		long n = raw(SYS_readlink, (long)link, (long)host, sizeof(host) - 1, 0, 0, 0);
		if (n < 0)
			return n;
		host[n] = 0;
		guest_path(host, guest, sizeof(guest));
		if (strlen(guest) >= 1024)
			return -ERANGE;
		strcpy((char *)arg, guest);
		return 0;
	}
	// code-signature registration and caching hints: nothing here checks signatures
	case 97: // F_ADDFILESIGS_RETURN: the signed length comes back in fs_file_start, taken to reach the blob
		if (arg)
			((uint64_t *)arg)[0] = (uint64_t)((void **)arg)[1];
		return 0;
	case 48: case 59: case 61: case 98: case 99:
	case 95: // F_SETCONFINED: descriptors are not confined to the process here
		return 0;
	case 96: // F_GETCONFINED
		return 0;
	default:
		pd_log("pdlinux: fcntl command %ld not emulated yet\n", cmd);
		return -EINVAL;
	}
}

// ulock_wait(op, addr, value, timeout_us) and ulock_wake(op, addr, wake_value): a futex on the low 32 bits.
// A wait that returns without error answers with the number of other waiters left on the address: the user-space
// locks keep their waiters flag set when it is more than 0, else the next unlock would not wake them
#define ULOCK_BUCKETS 1024
static _Atomic int ulock_waiters[ULOCK_BUCKETS];

// the shared forms (3 and 6) wait on memory another process maps, an X server's fence for one, so the futex
// is not the private one
static int ulock_shared(long op)
{
	return (op & 0xff) == 3 || (op & 0xff) == 6;
}

static long ulock_wait(long op, long addr, long value, struct timespec *ts)
{
	_Atomic int *n = &ulock_waiters[(addr >> 2) % ULOCK_BUCKETS];

	atomic_fetch_add(n, 1);
	long r = raw(SYS_futex, addr, ulock_shared(op) ? FUTEX_WAIT : FUTEX_WAIT_PRIVATE, value, ts ? (long)ts : 0, 0, 0);
	int others = atomic_fetch_sub(n, 1) - 1;
	if (r == -EAGAIN || r == 0)
		return others;
	return r;
}

static long ulock(long number, long *a)
{
	// __ulock_wait2(op, addr, value, timeout in ns, value2): the same wait with a finer timeout
	// a timeout past 2^62 is a wait with no end, a deadline that overflowed on the way down: as a signed time it
	// would be negative and the futex would refuse it
	if (number == 544) {
		uint64_t t = (uint64_t)a[3];
		struct timespec ts = { t / 1000000000, t % 1000000000 };
		return ulock_wait(a[0], a[1], a[2], t && t < (1ull << 62) ? &ts : NULL);
	}
	if (number == 515) {
		uint64_t t = (uint64_t)a[3];
		struct timespec ts = { t / 1000000, (t % 1000000) * 1000 };
		return ulock_wait(a[0], a[1], a[2], t && t < (1ull << 62) ? &ts : NULL);
	}
	// ULF_WAKE_ALL is 0x100 in the op
	long r = raw(SYS_futex, a[1], ulock_shared(a[0]) ? FUTEX_WAKE : FUTEX_WAKE_PRIVATE, (a[0] & 0x100) ? 0x7fffffff : 1, 0, 0, 0);
	return r == 0 ? -ENOENT : 0;
}

static void abort_report(ucontext_t *uc);

// chown and its relatives
static long chown_at(int fd, const char *path, long uid, long gid, int flags)
{
	// the host user stands in for Darwin's root, which may give files to anyone: here the owner stays what it is
	if (getenv("PDLINUX_ROOTLESS")) {
		uid = -1;
		gid = -1;
	}
	long r = syscall(SYS_fchownat, fd, path, (uid_t)(int)uid, (gid_t)(int)gid, flags);
	return r == -1 ? -errno : r;
}

// ---- sandbox_init profiles: the guest's path, links resolved, is what a rule names ----

// the canonical guest path a call names: the directory's links resolved, the last component's too unless nofollow
static const char *sb_guest(long fd, const char *path, int nofollow, char *out, size_t size)
{
	char hbuf[4096], abs[4096], real[4096], dir[4096];
	long dfd;

	if (!path)
		return NULL;
	rooted_nofollow = nofollow;
	const char *h = rooted_at(fd, path, hbuf, sizeof(hbuf), &dfd);
	rooted_nofollow = 0;
	if (h[0] != '/') {
		char cwd[4096];
		if (dfd != AT_FDCWD) {
			char link[48];
			ssize_t n;
			snprintf(link, sizeof(link), "/proc/self/fd/%d", (int)dfd);
			n = readlink(link, cwd, sizeof(cwd) - 1);
			cwd[n > 0 ? n : 0] = 0;
		} else if (!getcwd(cwd, sizeof(cwd)))
			cwd[0] = 0;
		snprintf(abs, sizeof(abs), "%s/%s", cwd, h);
		h = abs;
	}
	if (!nofollow && realpath(h, real))
		return guest_path(real, out, size);
	// a file still to be made, or the link itself: its directory resolved and its own name
	const char *slash = strrchr(h, '/');
	size_t dl = (size_t)(slash - h);
	if (dl < sizeof(dir)) {
		memcpy(dir, h, dl);
		dir[dl] = 0;
		if (realpath(dl ? dir : "/", real) && strlen(real) + strlen(slash) < sizeof(real)) {
			strcat(real, slash);
			return guest_path(real, out, size);
		}
	}
	return guest_path(h, out, size);
}

// the host's /dev is the guest's /dev, not a file of the Linux volume
static const char *sb_dev(const char *p)
{
	return p && !strncmp(p, LINUX_VOLUME "/dev/", sizeof(LINUX_VOLUME) + 4) ? p + sizeof(LINUX_VOLUME) - 1 : p;
}

static long sb_file(long fd, long path, int nofollow, uint32_t ops)
{
	char g[4096];
	const char *p = sb_dev(sb_guest(fd, (const char *)path, nofollow, g, sizeof(g)));

	return p ? sandbox_check_path(ops, p) : 0;
}

// Darwin's open flags as operations: reading, writing, truncating and making the file
static long sb_open(long fd, long path, long flags)
{
	char g[4096], hbuf[4096];
	long dfd;
	uint32_t ops = 0;
	int acc = (int)(flags & 3);

	if (acc != 1)
		ops |= SB_READ_DATA;
	if (acc != 0 || (flags & 0x400))
		ops |= SB_WRITE_DATA;
	if (flags & 0x200) {
		const char *h = rooted_at(fd, (const char *)path, hbuf, sizeof(hbuf), &dfd);
		if (faccessat((int)dfd, h, F_OK, 0) != 0)
			ops |= SB_WRITE_CREATE;
	}
	const char *p = sb_dev(sb_guest(fd, (const char *)path, 0, g, sizeof(g)));
	return p ? sandbox_check_path(ops, p) : 0;
}

// a socket address: Darwin's sockaddr has its length first and a one-byte family
static long sb_net(uint32_t ops, long fd, const uint8_t *sa, uint32_t len)
{
	char g[4096], name[110];
	int type = 0;
	socklen_t tl = sizeof(type);

	if (!sa || len < 2)
		return 0;
	getsockopt((int)fd, SOL_SOCKET, SO_TYPE, &type, &tl);
	int proto = type == SOCK_STREAM ? 6 : type == SOCK_DGRAM ? 17 : 0;
	switch (sa[1]) {
	case 2: return sandbox_check_net(ops, 1, len >= 8 && sa[4] == 127, proto, NULL);
	case 30: {
		static const uint8_t lo[16] = { [15] = 1 };
		int loop = len >= 24 && (!memcmp(sa + 8, lo, 16) || (!memcmp(sa + 8, "\0\0\0\0\0\0\0\0\0\0\xff\xff", 12) && sa[20] == 127));
		return sandbox_check_net(ops, 1, loop, proto, NULL);
	}
	case 1: {
		size_t n = len > 2 ? len - 2 : 0;
		if (n >= sizeof(name))
			n = sizeof(name) - 1;
		memcpy(name, sa + 2, n);
		name[n] = 0;
		const char *p = name[0] ? sb_guest(AT_FDCWD, name, 1, g, sizeof(g)) : NULL;
		return sandbox_check_net(ops, 0, 0, 0, p ? p : name);
	}
	default: return 0;
	}
}

// the calls a profile can refuse, checked before they run
static long sb_precheck(long number, long *a)
{
	long r;

	switch (number) {
	case 5: case 398: return sb_open(-2, a[0], a[1]);
	case 463: case 464: return sb_open(a[0], a[1], a[2]);
	case 441: return sb_open(-2, a[0], a[3]);
	case 338: case 33: case 220: return sb_file(-2, a[0], 0, SB_READ_METADATA);
	case 340: case 58: return sb_file(-2, a[0], 1, SB_READ_METADATA);
	case 470: return sb_file(a[0], a[1], (a[3] & 0x20) != 0, SB_READ_METADATA);
	case 466: return sb_file(a[0], a[1], 0, SB_READ_METADATA);
	case 473: return sb_file(a[0], a[1], 1, SB_READ_METADATA);
	case 10: case 137: return sb_file(-2, a[0], 1, SB_WRITE_UNLINK);
	case 472: return sb_file(a[0], a[1], 1, SB_WRITE_UNLINK);
	case 136: case 14: case 132: return sb_file(-2, a[0], 1, SB_WRITE_CREATE);
	case 475: return sb_file(a[0], a[1], 1, SB_WRITE_CREATE);
	case 57: return sb_file(-2, a[1], 1, SB_WRITE_CREATE);
	case 474: return sb_file(a[1], a[2], 1, SB_WRITE_CREATE);
	case 9: return sb_file(-2, a[1], 1, SB_WRITE_CREATE);
	case 471: return sb_file(a[2], a[3], 1, SB_WRITE_CREATE);
	case 128:
		r = sb_file(-2, a[0], 1, SB_WRITE_UNLINK);
		return r ? r : sb_file(-2, a[1], 1, SB_WRITE_CREATE);
	case 465:
		r = sb_file(a[0], a[1], 1, SB_WRITE_UNLINK);
		return r ? r : sb_file(a[2], a[3], 1, SB_WRITE_CREATE);
	case 15: case 16: case 138: case 221: return sb_file(-2, a[0], 0, SB_WRITE_ATTR);
	case 364: return sb_file(-2, a[0], 1, SB_WRITE_ATTR);
	case 467: case 468: return sb_file(a[0], a[1], 0, SB_WRITE_ATTR);
	case 200: return sb_file(-2, a[0], 0, SB_WRITE_DATA);
	case 98: case 409: return sb_net(SB_NET_OUTBOUND, a[0], (const uint8_t *)a[1], (uint32_t)a[2]);
	case 104: return sb_net(SB_NET_INBOUND, a[0], (const uint8_t *)a[1], (uint32_t)a[2]);
	case 133: case 413: return a[4] ? sb_net(SB_NET_OUTBOUND, a[0], (const uint8_t *)a[4], (uint32_t)a[5]) : 0;
	default: return 0;
	}
}

// a named POSIX semaphore's name as a host one: a single leading slash, the rest flat, under the session's broker so
// a killed session's semaphores never reach the next one and its broker's sweep can remove them
static const char *sem_name(const char *name, char *out, size_t size)
{
	size_t k = 0;

	if (!name)
		return NULL;
	k = (size_t)snprintf(out, size, "/pd.%u.", (unsigned)machc_broker_pid());
	for (const char *c = name; *c && k < size - 1; c++)
		if (!(c == name && *c == '/'))
			out[k++] = *c == '/' ? '_' : *c;
	out[k] = 0;
	return out;
}

// waitid(idtype, id, siginfo, options): Darwin's option bits and siginfo layout around the host call
static long darwin_waitid(long idtype, long id, void *dinfo, long options)
{
	siginfo_t si;
	int o = 0;

	if (options & 0x1) o |= WNOHANG;
	if (options & 0x4) o |= WEXITED;
	if (options & 0x8) o |= WSTOPPED;
	if (options & 0x10) o |= WCONTINUED;
	if (options & 0x20) o |= WNOWAIT;
	memset(&si, 0, sizeof(si));
	long r = raw(SYS_waitid, idtype, idtype == P_PID ? pid_in(id) : id, (long)&si, o, 0, 0);
	if (r < 0 || !dinfo)
		return r;
	// struct __siginfo: signo, errno, code, pid, uid, status, addr, value, band, pad
	int32_t *d = dinfo;
	memset(dinfo, 0, 104);
	d[0] = si.si_signo ? darwin_signal_from_linux(si.si_signo) : 0;
	d[1] = si.si_errno;
	d[2] = si.si_code;
	d[3] = si.si_pid ? (int32_t)pid_out(si.si_pid) : 0;
	d[4] = (int32_t)uid_out(si.si_uid);
	d[5] = si.si_code == CLD_EXITED ? si.si_status : (si.si_status ? darwin_signal_from_linux(si.si_status) : 0);
	return r;
}

static long unix_call(long number, long *a, ucontext_t *uc)
{
	char buf[4096];

	(void)uc;
	if (sandbox_active()) {
		long denied = sb_precheck(number, a);
		if (denied)
			return denied;
	}
	switch (number) {
	case 1: // exit
		raw(SYS_exit_group, a[0], 0, 0, 0, 0, 0);
		return 0;
	case 3: case 396: return raw(SYS_read, a[0], a[1], a[2], 0, 0, 0);
	case 4: case 397: return raw(SYS_write, a[0], a[1], a[2], 0, 0, 0);
	// System V semaphores: the same flags and sembuf as Linux, only the semctl commands are numbered differently
	case 255: return raw(SYS_semget, a[0], a[1], a[2], 0, 0, 0);
	case 256: return raw(SYS_semop, a[0], a[1], a[2], 0, 0, 0);
	case 254: {
		static const int cmd[] = { [0] = IPC_RMID, [3] = GETNCNT, [4] = GETPID, [5] = GETVAL, [6] = GETALL, [7] = GETZCNT, [8] = SETVAL, [9] = SETALL };
		// IPC_SET and IPC_STAT take a semid_ds laid out differently: not translated
		if (a[2] >= sizeof(cmd) / sizeof(cmd[0]) || (a[2] != 0 && !cmd[a[2]]))
			return -EINVAL;
		long r = raw(SYS_semctl, a[0], a[1], cmd[a[2]], a[3], 0, 0);
		// the last process to operate is a host pid, the program knows its Darwin one
		return a[2] == 4 && r > 0 ? pid_out(r) : r;
	}
	// named POSIX semaphores: the host's, the guest's handle is the host sem_t pointer, which is the same address space
	case 268: {
		char n[300];
		sem_t *sem = a[1] & 0x200 ? sem_open(sem_name((const char *)a[0], n, sizeof(n)), linux_open_flags(a[1]), (mode_t)a[2], (unsigned)a[3])
		                          : sem_open(sem_name((const char *)a[0], n, sizeof(n)), linux_open_flags(a[1]));
		return sem == SEM_FAILED ? -errno : (long)sem;
	}
	case 269: return sem_close((sem_t *)a[0]) == 0 ? 0 : -errno;
	case 270: {
		char n[300];
		return sem_unlink(sem_name((const char *)a[0], n, sizeof(n))) == 0 ? 0 : -errno;
	}
	case 271: case 420: return sem_wait((sem_t *)a[0]) == 0 ? 0 : -errno;
	case 272: return sem_trywait((sem_t *)a[0]) == 0 ? 0 : -errno;
	case 273: return sem_post((sem_t *)a[0]) == 0 ? 0 : -errno;
	case 173: return darwin_waitid(a[0], a[1], (void *)a[2], a[3]);
	// sigreturn with no context only switches the alternate stack's in-use mark, which the host keeps
	case 184: return a[0] == 0 ? 0 : -EINVAL;
	// syscall(2): the number first, the arguments after it
	case 0: {
		long b[6] = { a[1], a[2], a[3], a[4], a[5], 0 };
		return a[0] > 0 && a[0] != 0 ? unix_call(a[0], b, uc) : -ENOSYS;
	}
	case 266: case 267: { // shm_open, shm_unlink: a file under /dev/shm, the name made flat and named for the session's broker
		char shm[300];
		const char *n = (const char *)a[0];
		size_t k = (size_t)snprintf(shm, sizeof(shm), "/dev/shm/pdlinux.%u.%u.ps.", (unsigned)getuid(), (unsigned)machc_broker_pid());
		for (; *n && k < sizeof(shm) - 1; n++)
			shm[k++] = *n == '/' ? '_' : *n;
		shm[k] = 0;
		if (number == 267)
			return raw(SYS_unlink, (long)shm, 0, 0, 0, 0, 0);
		return raw(SYS_openat, AT_FDCWD, (long)shm, linux_open_flags(a[1]) | O_CLOEXEC, a[2], 0, 0);
	}
	case 5: case 398: {
		// /dev/pdmem/<entry>: the dma-buf behind a GPU memory entry
		int pm = memobj_open_path((const char *)a[0]);

		if (pm != -2)
			return pm >= 0 ? pm : -ENOENT;
		return raw(SYS_openat, AT_FDCWD, (long)rooted((const char *)a[0], buf, sizeof(buf)), linux_open_flags(a[1]), a[2], 0, 0);
	}
	// the fd-relative calls: Darwin's AT_ flags are EACCESS 0x10, SYMLINK_NOFOLLOW 0x20, SYMLINK_FOLLOW 0x40, REMOVEDIR 0x80
	case 9: { // link(from, to)
		char buf2[2048];
		return raw(SYS_linkat, AT_FDCWD, (long)rooted((const char *)a[0], buf, sizeof(buf)), AT_FDCWD,
		           (long)rooted((const char *)a[1], buf2, sizeof(buf2)), 0, 0);
	}
	case 465: { // renameat(fromfd, from, tofd, to)
		char buf2[2048];
		return raw(SYS_renameat, dirfd(a[0]), (long)rooted_nf((const char *)a[1], buf, sizeof(buf)), dirfd(a[2]),
		           (long)rooted_nf((const char *)a[3], buf2, sizeof(buf2)), 0, 0);
	}
	case 467: { // fchmodat(fd, path, mode, flags)
		long afd;
		const char *ap = rooted_at(a[0], (const char *)a[1], buf, sizeof(buf), &afd);
		return raw(SYS_fchmodat, afd, (long)ap, a[2], 0, 0, 0);
	}
	case 468: { // fchownat(fd, path, uid, gid, flags)
		long afd;
		const char *ap = rooted_at(a[0], (const char *)a[1], buf, sizeof(buf), &afd);
		return chown_at(afd, ap, a[2], a[3], (a[4] & 0x20) ? AT_SYMLINK_NOFOLLOW : 0);
	}
	case 16: return chown_at(AT_FDCWD, rooted((const char *)a[0], buf, sizeof(buf)), a[1], a[2], 0); // chown
	case 364: return chown_at(AT_FDCWD, rooted((const char *)a[0], buf, sizeof(buf)), a[1], a[2], AT_SYMLINK_NOFOLLOW); // lchown
	case 123: return chown_at((int)a[0], "", a[1], a[2], AT_EMPTY_PATH); // fchown
	case 471: { // linkat(fd1, from, fd2, to, flags)
		char buf2[2048];
		return raw(SYS_linkat, dirfd(a[0]), (long)rooted((const char *)a[1], buf, sizeof(buf)), dirfd(a[2]),
		           (long)rooted((const char *)a[3], buf2, sizeof(buf2)), (a[4] & 0x40) ? AT_SYMLINK_FOLLOW : 0, 0);
	}
	case 472: { // unlinkat(fd, path, flags)
		long afd;
		rooted_nofollow = 1;
		const char *ap = rooted_at(a[0], (const char *)a[1], buf, sizeof(buf), &afd);
		return raw(SYS_unlinkat, afd, (long)ap, (a[2] & 0x80) ? AT_REMOVEDIR : 0, 0, 0, 0);
	}
	case 473: { // readlinkat(fd, path, buf, size)
		long afd;
		rooted_nofollow = 1;
		const char *ap = rooted_at(a[0], (const char *)a[1], buf, sizeof(buf), &afd);
		return link_target_read(473, afd, (long)ap, a[2], a[3]);
	}
	case 474: { // symlinkat(target, fd, path)
		long afd;
		const char *ap = rooted_at(a[1], (const char *)a[2], buf, sizeof(buf), &afd);
		char tb[4096];
		return raw(SYS_symlinkat, (long)link_target_store((const char *)a[0], tb, sizeof(tb)), afd, (long)ap, 0, 0, 0);
	}
	case 463: case 464: { // openat: a path relative to the root's descriptor is rooted like an absolute one
		long afd;
		const char *ap = rooted_at(a[0], (const char *)a[1], buf, sizeof(buf), &afd);
		return raw(SYS_openat, afd, (long)ap, linux_open_flags(a[2]), a[3], 0, 0);
	}
	case 6: case 399: {
		// the kqueue and knote records go first: once the descriptor is closed another thread can be handed the
		// number by kqueue(), and clearing afterwards would take that new kqueue's record away
		darwin_kevent_fd_closed((int)a[0]);
		return raw(SYS_close, a[0], 0, 0, 0, 0, 0);
	}
	case 20: return pid_out(raw(SYS_getpid, 0, 0, 0, 0, 0, 0));
	case 24: return rootless() ? ruid_cur() : getuid();
	case 25: return uid_out(geteuid());
	case 43: return gid_out(getegid());
	case 47: return gid_out(getgid());
	case 79: { // getgroups(count, list): the gids are 32-bit on both sides
		gid_t g[64];
		int n = getgroups(64, g);
		if (n < 0)
			return -errno;
		if (a[0] == 0)
			return n;
		if (a[0] < n)
			return -EINVAL;
		for (int i = 0; i < n; i++)
			((uint32_t *)a[1])[i] = (uint32_t)gid_out(g[i]);
		return n;
	}
	// setuid and setgid change the guest identity without changing the host credentials
	case 23: case 181: case 182: case 183: case 126: case 127:
		if (rootless()) {
			if (number == 126 || number == 183)
				return rootless_seteuid(number, (uint32_t)a[0], (uint32_t)a[1]);
			return number == 23 || number == 181 ? rootless_setid(number, (uint32_t)a[0]) : 0;
		}
		if (number == 126 || number == 127)
			return raw(number == 126 ? SYS_setreuid : SYS_setregid, a[0], a[1], 0, 0, 0, 0);
		return raw(number == 23 ? SYS_setuid : number == 181 ? SYS_setgid : number == 182 ? SYS_setresgid : SYS_setresuid,
		           number >= 182 ? -1 : a[0], a[0], -1, 0, 0, 0);
	case 33: return raw(SYS_faccessat, AT_FDCWD, (long)rooted((const char *)a[0], buf, sizeof(buf)), a[1], 0, 0, 0);
	case 466: {
		long afd;
		const char *ap = rooted_at(a[0], (const char *)a[1], buf, sizeof(buf), &afd);
		return raw(SYS_faccessat, afd, (long)ap, a[2], 0, 0, 0);
	}
	case 57: { // symlink(target, path): an absolute target is stored as its host path, the link goes under the root
		char tb[4096];
		return raw(SYS_symlink, (long)link_target_store((const char *)a[0], tb, sizeof(tb)), (long)rooted((const char *)a[1], buf, sizeof(buf)), 0, 0, 0, 0);
	}
	case 15: return raw(SYS_chmod, (long)rooted((const char *)a[0], buf, sizeof(buf)), a[1] & 07777, 0, 0, 0, 0); // chmod
	case 14: // mknod(path, mode, dev): FIFOs and plain files; device nodes are the host's business
		if ((a[1] & 0170000) != 0010000 && (a[1] & 0170000) != 0100000 && (a[1] & 0170000) != 0)
			return -EPERM;
		return raw(SYS_mknodat, AT_FDCWD, (long)rooted((const char *)a[0], buf, sizeof(buf)), a[1], 0, 0, 0);
	case 34: case 35: return 0; // chflags, fchflags: no BSD file flags on the host file systems, kept as asked
	case 131: return raw(SYS_flock, a[0], a[1], 0, 0, 0, 0); // flock: LOCK_SH 1, EX 2, NB 4, UN 8 on both
	case 132: return raw(SYS_mknodat, AT_FDCWD, (long)rooted((const char *)a[0], buf, sizeof(buf)), S_IFIFO | (a[1] & 07777), 0, 0, 0); // mkfifo
	case 83: case 86: { // setitimer(which, new, old), getitimer(which, cur): Darwin's timeval is a long and an int
		struct itimerval n, o;
		const int64_t *in = (const int64_t *)a[1];
		if (number == 83 && in) {
			n.it_interval.tv_sec = in[0], n.it_interval.tv_usec = (int32_t)in[1];
			n.it_value.tv_sec = in[2], n.it_value.tv_usec = (int32_t)in[3];
		}
		long r = number == 83 ? raw(SYS_setitimer, a[0], in ? (long)&n : 0, (long)&o, 0, 0, 0)
		                      : raw(SYS_getitimer, a[0], (long)&o, 0, 0, 0, 0);
		int64_t *out = (int64_t *)(number == 83 ? a[2] : a[1]);
		if (r == 0 && out) {
			out[0] = o.it_interval.tv_sec, out[1] = o.it_interval.tv_usec;
			out[2] = o.it_value.tv_sec, out[3] = o.it_value.tv_usec;
		}
		return r;
	}
	case 58: rooted_nofollow = 1; return link_target_read(58, (long)rooted((const char *)a[0], buf, sizeof(buf)), a[1], a[2], 0);
	// munmap and mprotect: Darwin truncates the address to its page and stretches the length to match, Linux refuses
	case 73: return pd_munmap((void *)a[0], a[1]);
	case 74: return pd_mprotect((void *)a[0], a[1], (int)a[2]);
	case 75: return 0; // madvise: advice only
	case 92: case 406: return darwin_fcntl(a[0], a[1], a[2]);
	case 220: { // getattrlist: the name is the guest's last component, the host's root is "Linux" on the volume
		const char *guest = (const char *)a[0], *slash = guest ? strrchr(guest, '/') : NULL;
		const char *name = guest && guest[0] == '/' && slash && slash[1] && strcmp(slash + 1, ".") && strcmp(slash + 1, "..") ? slash + 1 : NULL;
		const char *host = rooted(guest, buf, sizeof(buf));
		if (a[1] && ((const uint32_t *)a[1])[2])
			return getattrlist_volume(host, -1, (const void *)a[1], (void *)a[2], a[3]);
		return darwin_getattrlist_named(-1, host, name, (const void *)a[1], (void *)a[2], a[3], a[4]);
	}
	case 221: return darwin_setattrlist(-1, AT_FDCWD, rooted((const char *)a[0], buf, sizeof(buf)), (const void *)a[1], (const void *)a[2], a[3], a[4]);
	case 222: return darwin_setattrlist((int)a[0], 0, NULL, (const void *)a[1], (const void *)a[2], a[3], a[4]);
	case 524: {
		long afd;
		const char *ap = rooted_at(a[0], (const char *)a[1], buf, sizeof(buf), &afd);
		return darwin_setattrlist(-1, (int)afd, ap, (const void *)a[2], (const void *)a[3], a[4], a[5]);
	}
	case 228:
		if (a[1] && ((const uint32_t *)a[1])[2])
			return getattrlist_volume(NULL, (int)a[0], (const void *)a[1], (void *)a[2], a[3]);
		return darwin_getattrlist((int)a[0], NULL, (const void *)a[1], (void *)a[2], a[3], a[4]);
	case 461: return darwin_getattrlistbulk((int)a[0], (const void *)a[1], (void *)a[2], a[3], a[4]);
	case 540: case 541: case 542: case 543: {
		int fd = (int)a[0], count = (int)a[2];
		const struct iovec *iov = (const struct iovec *)a[1];
		off_t offset = (off_t)a[3];
		ssize_t r = (number == 540 || number == 542) ? preadv(fd, iov, count, offset) :
		    pwritev(fd, iov, count, offset);

		return r < 0 ? -errno : r;
	}
	case 153: case 414: return raw(SYS_pread64, a[0], a[1], a[2], a[3], 0, 0);
	// the guarded descriptor calls: the guard is not checked, the call is the plain one
	case 441: return raw(SYS_openat, AT_FDCWD, (long)rooted((const char *)a[0], buf, sizeof(buf)), linux_open_flags(a[3]), a[4], 0, 0);
	case 484: return raw(SYS_openat, AT_FDCWD, (long)rooted((const char *)a[0], buf, sizeof(buf)), linux_open_flags(a[3]), a[6], 0, 0);
	case 442: return raw(SYS_close, a[0], 0, 0, 0, 0, 0);
	case 443: return darwin_kqueue();
	case 444: return 0; // change_fdguard_np
	case 485: return raw(SYS_write, a[0], a[2], a[3], 0, 0, 0);
	case 486: return raw(SYS_pwrite64, a[0], a[2], a[3], a[4], 0, 0);
	case 487: return raw(SYS_writev, a[0], a[2], a[3], 0, 0, 0);
	case 440: return -EPERM; // memorystatus_control: no memory pressure controls here
	case 538: case 539: { // task_inspect_for_pid, task_read_for_pid: the same task ports as task_for_pid
		uint32_t name = 0;
		if (foreign_task_for_pid((int)a[1], &name) != 0)
			return -EPERM;
		*(uint32_t *)a[2] = name;
		return 0;
	}
	case 154: case 415: return raw(SYS_pwrite64, a[0], a[1], a[2], a[3], 0, 0);
	case 95: case 408: return raw(SYS_fsync, a[0], 0, 0, 0, 0, 0);
	case 138: case 139: { // utimes, futimes: Darwin's timeval is a long and an int, with the int's upper half unset
		struct timeval tv[2];
		const int64_t *in = (const int64_t *)a[1];
		if (in)
			for (int i = 0; i < 2; i++)
				tv[i] = (struct timeval){ in[i * 2], (int32_t)in[i * 2 + 1] };
		if (number == 138)
			return raw(SYS_utimes, (long)rooted((const char *)a[0], buf, sizeof(buf)), in ? (long)tv : 0, 0, 0, 0, 0);
		return raw(SYS_futimesat, a[0], 0, in ? (long)tv : 0, 0, 0, 0);
	}
	case 234 ... 241: return darwin_xattr(number, a, buf, sizeof(buf));
	case 169: case 170: // csops: no code-signing flags, any status buffer reads back zeroed
		if (a[2] && a[3] > 0)
			memset((void *)a[2], 0, a[3]);
		return 0;
	case 177: case 179: return 0; // kdebug: no tracing here
	case 197: return pd_mmap((void *)a[0], a[1], (int)a[2], linux_mmap_flags(a[3]), (int)a[4], a[5], (a[3] & PD_MAP_JIT) != 0);
	case 294: return -ENOMEM; // shared_region_check_np: no shared cache is mapped
	case 327: return 0; // issetugid: never set-id here
	case 331: { // __disable_threadsignal(on): pthread_exit calls it so no handler runs on a thread being torn down
		if (a[0]) {
			// everything but what the emulation itself rides on: SIGSYS traps, and the faults the loader reports
			uint64_t all = ~0ULL;
			all &= ~((1ULL << (SIGSYS - 1)) | (1ULL << (SIGSEGV - 1)) | (1ULL << (SIGBUS - 1)) | (1ULL << (SIGILL - 1)) |
			         (1ULL << (SIGFPE - 1)));
#ifdef PD_ARM64
			all &= ~(1ULL << (SIGTRAP - 1));
#endif
			syscall(SYS_rt_sigprocmask, SIG_BLOCK, &all, NULL, 8);
			// the handler's return restores the mask it was entered with, so the new one goes there too
			uint64_t cur;
			if (syscall(SYS_rt_sigprocmask, SIG_BLOCK, NULL, &cur, 8) == 0)
				memcpy(&uc->uc_sigmask, &cur, 8);
		}
		return 0;
	}
	case 332: return 0; // __pthread_markcancel: cancellation is delivered by the library, nothing is marked here
	case 333: return -EINVAL; // __pthread_canceled: no thread is ever found cancelled by the kernel
	case 338: case 340: // stat64 and lstat64
		rooted_nofollow = number == 340;
		return stat_into(AT_FDCWD, rooted((const char *)a[0], buf, sizeof(buf)), number == 340 ? AT_SYMLINK_NOFOLLOW : 0,
		                 (struct darwin_stat64 *)a[1]);
	case 339: return stat_into((int)a[0], "", AT_EMPTY_PATH, (struct darwin_stat64 *)a[1]);
	case 341: case 342: case 343: { // the _extended forms: no file carries an ACL here, so the security size is 0
		long r;
		if (number == 343)
			r = stat_into((int)a[0], "", AT_EMPTY_PATH, (struct darwin_stat64 *)a[1]);
		else {
			rooted_nofollow = number == 342;
			r = stat_into(AT_FDCWD, rooted((const char *)a[0], buf, sizeof(buf)), number == 342 ? AT_SYMLINK_NOFOLLOW : 0,
			              (struct darwin_stat64 *)a[1]);
		}
		if (r == 0 && a[3])
			*(uint64_t *)a[3] = 0;
		return r;
	}
	case 470: { // fstatat64, Darwin AT_SYMLINK_NOFOLLOW is 0x20
		long afd;
		rooted_nofollow = (a[3] & 0x20) != 0;
		const char *ap = rooted_at(a[0], (const char *)a[1], buf, sizeof(buf), &afd);
		return stat_into(afd, ap, (a[3] & 0x20) ? AT_SYMLINK_NOFOLLOW : 0, (struct darwin_stat64 *)a[2]);
	}
	case 372: return raw(SYS_gettid, 0, 0, 0, 0, 0, 0); // thread_selfid
	case 366: // bsdthread_register(thread_start, wqthread, pthread size, init data, data size, queue offset)
		darwin_bsdthread_register(a[0], (const void *)a[3], a[4]);
		darwin_workq_register(a[1], a[2]);
		// DISPATCHFUNC, FINEPRIO, BSDTHREADCTL, SETSELF, QOS_MAINTENANCE, KEVENT and QOS_DEFAULT; release libdispatch
		// requires KEVENT, worker threads are what the global queues need, event delivery to them comes later
		return 0x01 | 0x02 | 0x04 | 0x08 | 0x10 | 0x40 | 0x80 | 0x40000000; // and WORKLOOP
	case 367: return 0; // workq_open
	case 368: // workq_kernreturn(op, item, arg2, arg3)
		switch (a[0]) {
		case 0x20: case 0x30: return darwin_workq_request((int)a[2], (uint64_t)a[3]);
		case 0x40: // THREAD_KEVENT_RETURN(events, count): what the worker hands back goes in as changes, then it parks
		case 0x100: { // THREAD_WORKLOOP_RETURN(events, count): the same for a workloop worker, then the workloop is free
			// changes that failed come back to the worker as its next events instead
			struct kevent_qos_s errs[16];
			uint64_t regs[8];
			int nerr = a[0] == 0x100
			               ? darwin_kevent_workloop_return(darwin_workq_current_workloop(), (const struct kevent_qos_s *)a[1],
			                                               (int)a[2], errs, 16)
			               : (int)darwin_kevent_changes((const struct kevent_qos_s *)a[1], (int)a[2], errs, 16, 0);
			if (nerr > 0)
				darwin_workq_reenter(regs, errs, nerr);
			else
				darwin_workq_park(regs);
			threads_set_entry_regs(uc, regs);
			return NO_ERRNO_DONE;
		}
		case 0x04: {
			uint64_t regs[8];
			darwin_workq_park(regs);
			threads_set_entry_regs(uc, regs);
			return NO_ERRNO_DONE;
		}
		default: return 0; // NEWSPISUPP, SHOULD_NARROW, SET_EVENT_MANAGER_PRIORITY, SETUP_DISPATCH
		}
	case 301: return psynch_mutexwait(a[0], (uint32_t)a[1]); // psynch_mutexwait(mutex, mgen, ugen, tid, flags)
	case 302: return psynch_mutexdrop(a[0]); // psynch_mutexdrop(mutex, mgen, ugen, tid, flags)
	// psynch_cvbroad(cv, lsgen, udgen, flags, mutex, mugen, tid), psynch_cvsignal(cv, lsgen, ugen, thread, mutex, ...)
	case 303: return psynch_cvsignal(a[0], a[1], 1);
	case 304: return psynch_cvsignal(a[0], a[1], 0);
	// psynch_cvwait(cv, lsgen, ugen, mutex, mugen, flags, sec, nsec): the last two are on the stack in Darwin's ABI
	case 305: return psynch_cvwait(a[0], a[1], a[3], a[4], stack_arg(uc, 0), (int32_t)stack_arg(uc, 1));
	// psynch_rw_rdlock and psynch_rw_wrlock(rwlock, lgenval, ugenval, rw_wc, flags), psynch_rw_unlock(rwlock, ...same)
	case 306: case 307: return psynch_rwwait(a[0], (uint32_t)a[1], (int)a[4], number == 307);
	case 308: return psynch_rwunlock(a[0], (int)a[4]);
	case 312: return 0; // psynch_cvclrprepost: nothing is preposted here
	// kevent_qos(kq, changes, nchanges, events, nevents, data_out, data_available, flags): the workqueue kqueue (-1)
	case 362: return darwin_kqueue();
	case 363: return kevent_compat(a, 0, (const struct timespec *)a[5]); // kevent(kq, changes, n, events, n, timeout)
	// kevent64(kq, changes, n, events, n, flags, timeout): KEVENT_FLAG_IMMEDIATE (1) is a zero timeout
	case 369: {
		struct timespec zero = { 0, 0 };
		return kevent_compat(a, 1, (a[5] & 1) ? &zero : (const struct timespec *)stack_arg(uc, 0));
	}
	case 374:
		if ((int)a[0] != -1) {
			unsigned flags = (unsigned)stack_arg(uc, 1);
			return darwin_kevent_fd((int)a[0], (const struct kevent_qos_s *)a[1], (int)a[2], (struct kevent_qos_s *)a[3],
			                        (int)a[4], (flags & 1) ? 0 : -1);
		}
		return darwin_kevent_changes((const struct kevent_qos_s *)a[1], (int)a[2], (struct kevent_qos_s *)a[3],
		                             (int)a[4], (unsigned)stack_arg(uc, 1));
	// kevent_id(workloop, changes, n, events, n, data_out, data_available, flags): a workloop's own kqueue
	case 375:
		return darwin_kevent_id((uint64_t)a[0], (const struct kevent_qos_s *)a[1], (int)a[2], (struct kevent_qos_s *)a[3],
		                        (int)a[4]);
	case 360: return darwin_bsdthread_create(a[0], a[1], a[2], a[3], a[4]);
	case 361: return darwin_bsdthread_terminate(a[0], a[1], (uint32_t)a[2], (uint32_t)a[3], semaphore_signal_one);
	case 500: return getentropy((void *)a[0], a[1]) == 0 ? 0 : -errno;
	case 515: case 516: case 544: {
		long r = ulock(number, a);
		// ULF_NO_ERRNO: the error comes back as a plain negative Darwin errno, carry clear
		if (r < 0 && (a[0] & 0x01000000)) {
			arch_set_ret0(uc, -(long)darwin_errno(-r));
			arch_set_carry(uc, 0);
			return NO_ERRNO_DONE;
		}
		return r;
	}
	case 520: case 521: // terminate_with_payload, abort_with_payload: the reason string is in the payload
		if (getenv("PDLINUX_TRACE_ABORT"))
			abort_report(uc);
		// abort_with_payload(namespace, code, payload, size, reason, flags), terminate_with_payload has the pid first
		{
			int o = number == 520;
			const char *why = (const char *)a[4 + o];
			pd_log("pdlinux: the program aborted (namespace %ld, code 0x%lx)%s%.200s\n", a[o], a[1 + o], why ? ": " : "", why ? why : "");
		}
		raw(SYS_exit_group, 134, 0, 0, 0, 0, 0);
		return 0;
	case 46: return darwin_sigaction((int)a[0], (const void *)a[1], (void *)a[2]);
	case 48: case 329: {
		long r = darwin_sigprocmask((int)a[0], (const uint32_t *)a[1], (uint32_t *)a[2]);
		// the handler's return restores the mask it was entered with, so the new one goes there too
		if (r == 0 && a[1]) {
			uint64_t cur;
			if (syscall(SYS_rt_sigprocmask, SIG_BLOCK, NULL, &cur, 8) == 0)
				memcpy(&uc->uc_sigmask, &cur, 8);
		}
		return r;
	}
	case 111: case 410: return darwin_sigsuspend((uint32_t)a[0]);
	case 330: return darwin_sigwait((const uint32_t *)a[0], (int *)a[1]);
	case 52: return darwin_sigpending((uint32_t *)a[0]);
	case 53: return darwin_sigaltstack((const void *)a[0], (void *)a[1]);
	case 328: // __pthread_kill(thread port, sig)
		if (a[1] == 6 && getenv("PDLINUX_TRACE_ABORT"))
			abort_report(uc);
		return raw(SYS_tgkill, getpid(), darwin_thread_port_tid((uint32_t)a[0]), darwin_signal_to_linux((int)a[1]), 0, 0, 0);
	case 478: return 0; // bsdthread_ctl: QoS adjustments
	case 81: return pid_out(raw(SYS_getpgid, 0, 0, 0, 0, 0, 0)); // getpgrp
	case 82: return raw(SYS_setpgid, a[0] ? pid_in(a[0]) : 0, a[1] ? pid_in(a[1]) : 0, 0, 0, 0, 0); // setpgid
	case 151: { long r = raw(SYS_getpgid, a[0] ? pid_in(a[0]) : 0, 0, 0, 0, 0, 0); return r > 0 ? pid_out(r) : r; }
	case 310: { long r = raw(SYS_getsid, a[0] ? pid_in(a[0]) : 0, 0, 0, 0, 0, 0); return r > 0 ? pid_out(r) : r; }
	case 54: return darwin_ioctl((int)a[0], (unsigned long)a[1], (void *)a[2], pid_in, pid_out);
	case 194: { // getrlimit: Darwin numbers 5 as AS, 6 as MEMLOCK, 7 as NPROC and 8 as NOFILE, 0 to 4 agree
		static const int map[] = { RLIMIT_CPU, RLIMIT_FSIZE, RLIMIT_DATA, RLIMIT_STACK, RLIMIT_CORE, RLIMIT_AS,
		                           RLIMIT_MEMLOCK, RLIMIT_NPROC, RLIMIT_NOFILE };
		long res = a[0] & 0xff;
		if (res < 0 || res > 8)
			return -EINVAL;
		long r = raw(SYS_getrlimit, map[res], a[1], 0, 0, 0, 0);
		if (r == 0) // Darwin's infinity is the largest signed value, Linux's is all ones
			for (int k = 0; k < 2; k++) {
				if (res == 3 && ((uint64_t *)a[1])[k] > DARWIN_MAXSSIZ)
					((uint64_t *)a[1])[k] = DARWIN_MAXSSIZ;
				if (((uint64_t *)a[1])[k] == ~0ull)
					((uint64_t *)a[1])[k] = 0x7fffffffffffffffull;
			}
		return r;
	}
	case 195: { // setrlimit: the same numbering; Darwin's infinity is the largest signed value
		static const int map[] = { RLIMIT_CPU, RLIMIT_FSIZE, RLIMIT_DATA, RLIMIT_STACK, RLIMIT_CORE, RLIMIT_AS,
		                           RLIMIT_MEMLOCK, RLIMIT_NPROC, RLIMIT_NOFILE };
		long res = a[0] & 0xff;
		if (res < 0 || res > 8)
			return -EINVAL;
		uint64_t lim[2];
		memcpy(lim, (void *)a[1], sizeof(lim));
		for (int k = 0; k < 2; k++) {
			// an unlimited stack would switch Linux to its legacy mmap layout for the programs this one starts,
			// where pdlinux can't map them; Darwin's stack never goes past MAXSSIZ anyway
			if (res == 3 && lim[k] > DARWIN_MAXSSIZ)
				lim[k] = DARWIN_MAXSSIZ;
			if (lim[k] == 0x7fffffffffffffffull)
				lim[k] = ~0ull;
		}
		long r = raw(SYS_setrlimit, map[res], (long)lim, 0, 0, 0, 0);
		return r == -EPERM || r == -EINVAL ? 0 : r; // raising past the host's hard limit: kept as it is
	}
	case 200: return raw(SYS_truncate, (long)rooted((const char *)a[0], buf, sizeof(buf)), a[1], 0, 0, 0, 0);
	case 201: return raw(SYS_ftruncate, a[0], a[1], 0, 0, 0, 0);
	case 423: { // __semwait_signal_nocancel(cond, mutex, timeout, relative, sec, nsec): a sleep that times out
		struct timespec ts = { a[4], a[5] };
		if (a[2])
			nanosleep(&ts, NULL);
		return -ETIMEDOUT;
	}
	case 2: case 66: { // fork and vfork: rdx says which side, 0 in the parent and 1 in the child
		long pid = darwin_fork();
		if (pid >= 0)
			arch_set_ret1(uc, pid == 0);
		return pid == 0 ? pid_out(getppid()) : pid_out(pid);
	}
	case 244: // posix_spawn(&pid, path, args desc, argv, envp)
		return darwin_posix_spawn((int *)a[0], (const char *)a[1], (const void *)a[2], (char **)a[3], (char **)a[4]);
	case 42: { // pipe: the two ends come back in rax and rdx
		int fds[2];
		long r = raw(SYS_pipe2, (long)fds, 0, 0, 0, 0, 0);
		if (r < 0)
			return r;
		arch_set_ret1(uc, fds[1]);
		return fds[0];
	}
	case 39: return pid_out(getppid());
	case 37: // kill(pid, sig, posix): signal numbers 1 to 15 match Linux, the rest are mapped where they exist
		return raw(SYS_kill, pid_in(a[0]), darwin_signal_to_linux((int)a[1]), 0, 0, 0, 0);
	case 117: // getrusage(who, usage): Darwin's struct rusage has the Linux layout
		return raw(SYS_getrusage, a[0], a[1], 0, 0, 0, 0);
	case 49: { // getlogin(buf, size)
		const char *u = getenv("USER");
		if (!u)
			u = "root";
		if (strlen(u) + 1 > (size_t)a[1])
			return -ERANGE;
		strcpy((char *)a[0], u);
		return 0;
	}
	case 7: case 400: { // wait4(pid, status, options, rusage): Darwin's status word and WNOHANG/WUNTRACED match Linux
		long r;
		do
			r = raw(SYS_wait4, pid_in(a[0]), a[1], a[2] & 3, a[3], 0, 0);
		while (r == -EINTR && number == 400);
		return r > 0 ? pid_out(r) : r;
	}
	case 59: return darwin_execve((const char *)a[0], (char **)a[1], (char **)a[2]);
	case 10: rooted_nofollow = 1; return raw(SYS_unlink, (long)rooted((const char *)a[0], buf, sizeof(buf)), 0, 0, 0, 0, 0);
	case 128: { // rename(from, to)
		char buf2[2048];
		return raw(SYS_rename, (long)rooted_nf((const char *)a[0], buf, sizeof(buf)), (long)rooted_nf((const char *)a[1], buf2, sizeof(buf2)), 0, 0, 0, 0);
	}
	// select(nfds, read, write, except, timeout): fd_set bits line up; Darwin's timeval is a long and an int
	case 93: case 407: {
		struct timespec ts, *tp = NULL;
		if (a[4]) {
			ts.tv_sec = *(int64_t *)a[4];
			ts.tv_nsec = (long)*(int32_t *)(a[4] + 8) * 1000;
			tp = &ts;
		}
		return darwin_select((int)a[0], (uint64_t *)a[1], (uint64_t *)a[2], (uint64_t *)a[3], tp, NULL);
	}
	case 230: case 417: return darwin_poll((struct pollfd *)a[0], (unsigned long)a[1], (int)a[2]); // poll
	case 286: case 394: // pselect(nfds, read, write, except, timespec, sigmask)
		return darwin_select((int)a[0], (uint64_t *)a[1], (uint64_t *)a[2], (uint64_t *)a[3], (const struct timespec *)a[4],
				     (const uint32_t *)a[5]);
	case 89: { // getdtablesize
		struct rlimit rl;
		return getrlimit(RLIMIT_NOFILE, &rl) == 0 ? (long)(rl.rlim_cur > 0x7fffffff ? 0x7fffffff : rl.rlim_cur) : -errno;
	}
	case 142: return darwin_gethostuuid((uint8_t *)a[0]);
	case 428: return 0; // audit_session_self: no audit sessions, a null port as with auditing off
	case 429: return -EINVAL; // audit_session_join: there are no audit session ports
	case 357: case 358: // getaudit_addr, setaudit_addr: auditing is off
		if (number == 357 && a[0])
			memset((void *)a[0], 0, (size_t)a[1]);
		return 0;
	case 97: return darwin_socket((int)a[0], (int)a[1], (int)a[2]);
	case 135: return darwin_socketpair((int)a[0], (int)a[1], (int)a[2], (int *)a[3]);
	case 104: return darwin_bind_connect(0, (int)a[0], (const void *)a[1], (uint32_t)a[2], rooted);
	case 98: case 409: return darwin_bind_connect(1, (int)a[0], (const void *)a[1], (uint32_t)a[2], rooted);
	case 106: return raw(SYS_listen, a[0], a[1], 0, 0, 0, 0);
	case 30: case 404: return darwin_accept((int)a[0], (void *)a[1], (uint32_t *)a[2]);
	case 31: return darwin_name(1, (int)a[0], (void *)a[1], (uint32_t *)a[2]);
	case 32: return darwin_name(0, (int)a[0], (void *)a[1], (uint32_t *)a[2]);
	case 105: return darwin_sockopt(1, (int)a[0], (int)a[1], (int)a[2], (void *)a[3], (uint32_t *)(uintptr_t)a[4]);
	case 118: return darwin_sockopt(0, (int)a[0], (int)a[1], (int)a[2], (void *)a[3], (uint32_t *)a[4]);
	case 27: case 401: return darwin_recvmsg((int)a[0], (void *)a[1], (int)a[2]);
	case 28: case 402: return darwin_sendmsg((int)a[0], (const void *)a[1], (int)a[2], rooted);
	case 29: case 403: return darwin_recvfrom((int)a[0], (void *)a[1], a[2], (int)a[3], (void *)a[4], (uint32_t *)a[5]);
	case 133: case 413: return darwin_sendto((int)a[0], (const void *)a[1], a[2], (int)a[3], (const void *)a[4], (uint32_t)a[5], rooted);
	case 134: return raw(SYS_shutdown, a[0], a[1], 0, 0, 0, 0);
	case 12: return raw(SYS_chdir, (long)chdir_path((const char *)a[0], buf, sizeof(buf)), 0, 0, 0, 0, 0);
	case 124: return raw(SYS_fchmod, a[0], a[1], 0, 0, 0, 0); // fchmod
	case 242: case 245: return -ENOTTY; // fsctl, ffsctl: no file system here has controls
	case 13: return raw(SYS_fchdir, a[0], 0, 0, 0, 0, 0);
	case 137: rooted_nofollow = 1; return raw(SYS_rmdir, (long)rooted((const char *)a[0], buf, sizeof(buf)), 0, 0, 0, 0, 0);
	case 147: return raw(SYS_setsid, 0, 0, 0, 0, 0, 0);
	case 36: sync(); return 0;
	case 100: { // getpriority(which, who): the nice value itself, where Linux's call answers 20 minus it
		if (a[0] > 2)
			return 0; // PRIO_DARWIN_THREAD, PROCESS, GPU: background policy has nothing to read here
		long who = a[0] == 0 || a[0] == 1 ? pid_in(a[1]) : a[1];
		long r = raw(SYS_getpriority, a[0], who == 0x7fffffff ? a[1] : who, 0, 0, 0, 0);
		return r < 0 ? r : 20 - r;
	}
	case 96: { // setpriority(which, who, prio)
		if (a[0] > 2)
			return 0; // PRIO_DARWIN_BG and the like: a hint, nothing to apply
		long who = a[0] == 0 || a[0] == 1 ? pid_in(a[1]) : a[1];
		return raw(SYS_setpriority, a[0], who, a[2], 0, 0, 0);
	}
	case 243: case 80: // initgroups, setgroups: the groups of the process stay as they are rootless
		if (rootless())
			return 0;
		return -EPERM;
	case 50: return 0; // setlogin: the login name is the user's here
	case 322: return 0; // iopolicysys: I/O priorities are a hint
	// readv and writev: Darwin's iovec matches
	case 120: case 411: return raw(SYS_readv, a[0], a[1], a[2], 0, 0, 0);
	case 121: case 412: return raw(SYS_writev, a[0], a[1], a[2], 0, 0, 0);
	case 167: return -EPERM; // mount: the host's file systems are mounted already
	case 199: return raw(SYS_lseek, a[0], a[1], a[2], 0, 0, 0);
	case 60: return raw(SYS_umask, a[0], 0, 0, 0, 0, 0);
	case 475: { // mkdirat(fd, path, mode)
		long afd;
		const char *ap = rooted_at(a[0], (const char *)a[1], buf, sizeof(buf), &afd);
		return raw(SYS_mkdirat, afd, (long)ap, a[2], 0, 0, 0);
	}
	case 136: return raw(SYS_mkdir, (long)rooted((const char *)a[0], buf, sizeof(buf)), a[1], 0, 0, 0, 0);
	case 116: { // gettimeofday(tv, tz, mach_time): Darwin's timeval is a 64-bit second and a 32-bit microsecond
		struct timespec ts;
		clock_gettime(CLOCK_REALTIME, &ts);
		if (a[0]) {
			*(int64_t *)a[0] = ts.tv_sec;
			*(int32_t *)(a[0] + 8) = (int32_t)(ts.tv_nsec / 1000);
		}
		if (a[1])
			memset((void *)a[1], 0, 8);
		// the third argument gets mach_absolute_time read alongside, our mach clock is CLOCK_MONOTONIC_RAW
		if (a[2]) {
			struct timespec m;
			clock_gettime(CLOCK_MONOTONIC_RAW, &m);
			*(uint64_t *)a[2] = (uint64_t)m.tv_sec * 1000000000ull + (uint64_t)m.tv_nsec;
		}
		return 0;
	}
	case 381: { // __mac_syscall: dyld asks AMFI (call 90) what a process may do, everything is allowed, nothing is quarantined
		const char *policy = (const char *)a[0];
		if (policy && !strcmp(policy, "AMFI") && (int)a[1] == 90) {
			uint64_t *args = (uint64_t *)a[2];
			if (args && args[1])
				*(uint64_t *)args[1] = ~0ull;
			return 0;
		}
		if (policy && !strcmp(policy, "Quarantine"))
			return 0;
		// sandbox_init: libsandbox hands over the compiled profile, { address, size }
		if (policy && !strcmp(policy, "Sandbox") && (int)a[1] == 0) {
			const uint64_t *args = (const uint64_t *)a[2];
			return args ? sandbox_load((const void *)(uintptr_t)args[0], (size_t)args[1]) : -EINVAL;
		}
		// sandbox_check: { &answer, pid, operation, filter type, name, flags }, the answer 1 for refused
		if (policy && !strcmp(policy, "Sandbox") && (int)a[1] == 2) {
			const uint64_t *w = (const uint64_t *)a[2];
			if (!w || !w[0])
				return -EINVAL;
			int pid = (int)w[1];
			long host = pid == 0 ? 0 : pid_in(pid);
			return sandbox_query(host == getpid() ? 0 : (int)host, pid ? pid : pid_out(getpid()), (const char *)(uintptr_t)w[2], (int)w[3],
			                     (const char *)(uintptr_t)w[4], (uint32_t)w[5], (uint64_t *)(uintptr_t)w[0]);
		}
		// the container path of a process: none here
		if (policy && !strcmp(policy, "Sandbox") && (int)a[1] == 4)
			return -ENOENT;
		return -ENOSYS;
	}
	// clonefile, clonefileat and fclonefileat: a volume without copy-on-write clones says ENOTSUP, as HFS+ and msdos do,
	// and callers copy the bytes instead
	case 462: case 477: case 517:
		return -EOPNOTSUPP;
	case 482: { // thread_selfusage: the calling thread's cpu time in nanoseconds
		struct timespec ts;
		if (raw(SYS_clock_gettime, CLOCK_THREAD_CPUTIME_ID, (long)&ts, 0, 0, 0, 0) < 0)
			return 0;
		return ts.tv_sec * 1000000000L + ts.tv_nsec;
	}
	case 430: { // fileport_makeport(fd, &name): a port standing for the open file, which any task holding it can turn back into a descriptor
		uint32_t n;
		int fd = (int)a[0];

		if (raw(SYS_fcntl, fd, F_GETFD, 0, 0, 0, 0) < 0)
			return -EBADF;
		if (machc_alloc(1, &n) != 0)
			return -EAGAIN;
		if (machc_memfd_put(n, fd) != 0) {
			machc_destruct(n, 1);
			return -EAGAIN;
		}
		machc_mod_refs(n, 1, -1); // only the send right stays, the file lives while one does
		*(uint32_t *)a[1] = n;
		return 0;
	}
	case 431: { // fileport_makefd(name): a new descriptor of the file the port stands for
		int fd = -1;

		if (machc_memfd_get((uint32_t)a[0], &fd) != 0)
			return -EINVAL;
		raw(SYS_fcntl, fd, F_SETFD, 0, 0, 0, 0);
		return fd;
	}
	case 483: return -EPERM; // csrctl: no System Integrity Protection configuration to read
	case 347: return darwin_getfsstat((char *)a[0], a[1]);
	case 426: return darwin_getfsstat((char *)a[0], a[1]);
	case 202: return darwin_sysctl((const int *)a[0], (unsigned)a[1], (void *)a[2], (size_t *)a[3], (const void *)a[4], (size_t)a[5]);
	case 274: return darwin_sysctlbyname((const char *)a[0], a[1], (void *)a[2], (size_t *)a[3], (const void *)a[4]);
	case 41: {
		long r = raw(SYS_dup, a[0], 0, 0, 0, 0, 0);
		if (r >= 0)
			darwin_kevent_fd_dup((int)a[0], (int)r);
		return r;
	}
	case 90: {
		long r;
		if (a[0] != a[1])
			darwin_kevent_fd_closed((int)a[1]);
		r = raw(SYS_dup2, a[0], a[1], 0, 0, 0, 0);
		if (r >= 0 && a[0] != a[1])
			darwin_kevent_fd_dup((int)a[0], (int)r);
		return r;
	}
	case 344: return darwin_getdirentries64((int)a[0], (char *)a[1], a[2], (int64_t *)a[3]);
	case 345: {
		const char *host = rooted((const char *)a[0], buf, sizeof(buf));
		long r = darwin_statfs64(host, -1, (void *)a[1]);
		if (r == 0)
			mount_fixup((char *)a[1], on_linux_volume(host));
		return r;
	}
	case 346: {
		char link[64], host[4096];
		long r = darwin_statfs64(NULL, (int)a[0], (void *)a[1]);
		snprintf(link, sizeof(link), "/proc/self/fd/%d", (int)a[0]);
		ssize_t n = readlink(link, host, sizeof(host) - 1);
		if (r == 0)
			mount_fixup((char *)a[1], n > 0 && (host[n] = 0, on_linux_volume(host)));
		return r;
	}
	// proc_info(call, pid, flavor, arg, buffer, size)
	case 336: return darwin_proc_info(a[0], a[1], a[2], a[3], (void *)a[4], (size_t)a[5], pid_in, pid_out);
	case 427: case 550:
		// sysctl, sysctlbyname, proc_info, getattrlist, fsgetpath, map_with_linking_np: not here yet
		return -ENOTSUP;
	default:
		pd_log("pdlinux: Darwin system call %ld not emulated yet\n", number);
		return -ENOSYS;
	}
}

// Mach traps return a kern_return_t, or a port name, in rax with no carry convention
#define KERN_SUCCESS 0
#define KERN_INVALID_ARGUMENT 4
#define KERN_FAILURE 5
#define KERN_NO_SPACE 3

static uint32_t next_port_name = 0x1003;

// copy trace data without faulting on unreadable guest addresses
static long trace_read(void *out, const void *guest, size_t size)
{
	struct iovec local = { out, size }, remote = { (void *)guest, size };

	return raw(SYS_process_vm_readv, getpid(), (long)&local, 1, (long)&remote, 1, 0);
}

// check_in2 and look_up2 carry an inline MIG string after the NDR record
static void trace_lookup(int32_t id, const void *msg, uint32_t size)
{
	char name[128];
	const size_t offset = 32;

	if ((id != 402 && id != 404) || size <= offset)
		return;
	size_t len = size - offset;
	if (len > sizeof(name))
		len = sizeof(name);
	long n = trace_read(name, (const char *)msg + offset, len);
	if (n > 0)
		pd_log("pdlinux: [%d]   bootstrap id %d name \"%.*s\"\n", (int)gettid(), id, (int)n, name);
}

static long mach_call(long number, long *a, ucontext_t *uc)
{
	switch (number) {
	case 28: return 0x103; // task_self_trap
	case 27: return thread_port; // thread_self_trap
	case 29: return 0x303; // host_self_trap
	case 26: case 50: { // mach_reply_port, thread_get_special_reply_port: a receive right from the broker
		uint32_t name = 0;
		return machc_alloc(0, &name) == 0 ? name : 0;
	}
	case 46: { // pid_for_task(task, &pid): our own task, or a task port received from another process
		int pid = 0;
		if ((uint32_t)a[0] == 0x103) {
			*(int *)a[1] = (int)pid_out(raw(SYS_getpid, 0, 0, 0, 0, 0, 0));
			return KERN_SUCCESS;
		}
		if (foreign_is_name((uint32_t)a[0]))
			return foreign_pid_for_task((uint32_t)a[0], (int *)a[1]);
		int r = machc_pid_for_task((uint32_t)a[0], &pid);
		if (r == 0)
			*(int *)a[1] = pid;
		return r;
	}
	case 44: case 45: { // task_name_for_pid, task_for_pid(target, pid, &task): own user's processes, or any for root
		uint32_t name = 0;
		long kr = foreign_task_for_pid((int)a[1], &name);
		if (kr == KERN_SUCCESS)
			*(uint32_t *)a[2] = name;
		return kr;
	}
	case 91: return machc_timer_create(); // mk_timer_create
	case 92: return machc_timer_destroy((uint32_t)a[0]); // mk_timer_destroy(name)
	case 93: return machc_timer_arm((uint32_t)a[0], (uint64_t)a[1], NULL, 0); // mk_timer_arm(name, expire time)
	case 94: return machc_timer_arm((uint32_t)a[0], 0, (uint64_t *)a[1], 1); // mk_timer_cancel(name, &armed time)
	case 16: { // mach_port_allocate(task, right, &name): receive rights live in the broker; sets and dead names are local
		uint32_t *name = (uint32_t *)a[2];
		if (a[1] == 1)
			return machc_alloc(0, name);
		if (a[1] == 3)
			return machc_alloc_set(name);
		next_port_name += 0x100;
		*name = next_port_name;
		return KERN_SUCCESS;
	}
	case 24: { // mach_port_construct(task, options, context, &name): MPO_INSERT_SEND_RIGHT is 0x10 in the flags
		uint32_t flags = a[1] ? *(uint32_t *)a[1] : 0;
		long kr = machc_alloc((flags & 0x10) != 0, (uint32_t *)a[3]);
		if (kr)
			pd_log("pdlinux: mach_port_construct failed with %ld\n", kr);
		return kr;
	}
	case 25: // mach_port_destruct(task, name, send right delta, guard)
		return machc_is_broker_name((uint32_t)a[1]) ? machc_destruct((uint32_t)a[1], (int32_t)a[2]) : KERN_SUCCESS;
	case 40: { // mach_port_get_attributes(task, name, flavor, info, &count): the receive status, with the queued count
		uint32_t *info = (uint32_t *)a[3], *count = (uint32_t *)a[4];
		if (a[2] != 2 || !info || !count) // MACH_PORT_RECEIVE_STATUS; limits and the rest are not kept
			return 4; // KERN_INVALID_ARGUMENT
		int q = machc_peek((uint32_t)a[1]);
		if (q < 0)
			return 15; // KERN_INVALID_NAME
		uint32_t n = *count < 10 ? *count : 10;
		uint32_t status[10] = { 0, 0, 0, 5, (uint32_t)q, 0, 0, 0, 0, 0 }; // qlimit default, msgcount
		memcpy(info, status, n * 4);
		*count = n;
		return 0;
	}
	case 76: { // mach_port_type(task, name, &type): MACH_PORT_TYPE_ bits, send 1 << 16 up to dead name 1 << 20
		uint32_t rights = 0, type = 0;
		if (!a[1])
			return 15; // KERN_INVALID_NAME
		if (machc_is_broker_name((uint32_t)a[1])) {
			int kr = machc_type((uint32_t)a[1], &rights);
			if (kr)
				return kr;
			type = (rights & 1 ? 0x10000u : 0) | (rights & 2 ? 0x20000u : 0) | (rights & 4 ? 0x40000u : 0) |
			       (rights & 8 ? 0x80000u : 0);
		} else
			type = 0x10000u; // task, thread, clock and semaphore ports here are send rights
		if (a[2])
			*(uint32_t *)a[2] = type;
		return 0;
	}
	case 18: // mach_port_deallocate(task, name)
		if (foreign_is_name((uint32_t)a[1]))
			return foreign_mod_refs((uint32_t)a[1], -1);
		return machc_is_broker_name((uint32_t)a[1]) ? machc_dealloc((uint32_t)a[1]) : KERN_SUCCESS;
	case 19: // mach_port_mod_refs(task, name, right, delta)
		if (foreign_is_name((uint32_t)a[1]))
			return a[2] == 0 ? foreign_mod_refs((uint32_t)a[1], (int32_t)a[3]) : KERN_SUCCESS;
		return machc_is_broker_name((uint32_t)a[1]) ? machc_mod_refs((uint32_t)a[1], (uint32_t)a[2], (int32_t)a[3])
		                                            : KERN_SUCCESS;
	case 21: // mach_port_insert_right(task, name, poly, disposition): a send right from the receive right of the name
		if (!machc_is_broker_name((uint32_t)a[1]))
			return KERN_SUCCESS;
		if ((uint32_t)a[1] != (uint32_t)a[2])
			return 17; // KERN_INVALID_RIGHT: names are not renamed here
		return machc_insert_send((uint32_t)a[1]);
	case 20: return machc_move_member((uint32_t)a[1], (uint32_t)a[2], 0); // mach_port_move_member(task, member, set)
	case 22: return machc_move_member((uint32_t)a[1], (uint32_t)a[2], 1); // mach_port_insert_member(task, name, set)
	case 23: return machc_move_member((uint32_t)a[1], (uint32_t)a[2], 2); // mach_port_extract_member(task, name, set)
	// mach_port_request_notification(task, name, id, sync, notify, poly, &previous)
	case 77: {
		uint32_t prev = 0;
		long kr = 0;

		if (machc_is_broker_name((uint32_t)a[1]) && (!a[4] || machc_is_broker_name((uint32_t)a[4])))
			kr = machc_request_notification((uint32_t)a[1], (uint32_t)a[2], (uint32_t)a[3], (uint32_t)a[4],
			                                (uint32_t)a[5], &prev);
		if (stack_arg(uc, 0))
			*(uint32_t *)stack_arg(uc, 0) = prev;
		return kr;
	}
	case 10: { // vm_allocate(task, &addr, size, flags): VM_FLAGS_ANYWHERE is bit 0
		uint64_t *addr = (uint64_t *)a[1];
		long p = pd_mmap((a[3] & 1) ? NULL : (void *)*addr, a[2], PROT_READ | PROT_WRITE,
		                 MAP_PRIVATE | MAP_ANONYMOUS | ((a[3] & 1) ? 0 : MAP_FIXED_NOREPLACE), -1, 0, 0);
		if (p < 0 && p > -4096)
			return KERN_NO_SPACE;
		*addr = (uint64_t)p;
		return KERN_SUCCESS;
	}
	case 15: { // vm_map(task, &addr, size, mask, flags, protection): anonymous memory aligned to mask + 1
		uint64_t *addr = (uint64_t *)a[1], size = PD_ROUND_UP((uint64_t)a[2]), mask = a[3];
		int anywhere = a[4] & 1;
		uint8_t *p;

		if (mask < PD_PAGE_MASK)
			mask = PD_PAGE_MASK;
		if (!anywhere) {
			long q = pd_mmap((void *)*addr, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0, 0);
			if (q < 0 && q > -4096)
				return KERN_NO_SPACE;
			p = (uint8_t *)q;
		} else {
			// libdispatch (tag 74) indexes its continuation heap by CPU number, which it reads from the low 12 bits
			// of the IDT limit with sidt as xnu arranges; on Linux that is 0xfff, so the heap gets address space
			// up to magazine 4095, reserved and only backed where touched
			uint64_t reserve = size;
			if ((a[4] >> 24) == 74 && mask == 0x7fffff)
				reserve = size > 4096ull << 23 ? size : 4096ull << 23;
			long q = pd_mmap(NULL, reserve + mask, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0, 0);
			if (q < 0 && q > -4096)
				return KERN_NO_SPACE;
			p = (uint8_t *)q;
			uint8_t *aligned = (uint8_t *)(((uint64_t)p + mask) & ~mask);
			if (aligned > p)
				munmap(p, aligned - p);
			if (mask > (uint64_t)(aligned - p))
				munmap(aligned + reserve, mask - (aligned - p));
			p = aligned;
		}
		if ((a[5] & 7) != 3)
			pd_mprotect(p, size, a[5] & 7);
		*addr = (uint64_t)p;
		return KERN_SUCCESS;
	}
	case 12: return pd_munmap((void *)a[1], a[2]) == 0 ? KERN_SUCCESS : KERN_INVALID_ARGUMENT; // vm_deallocate
	case 11: // vm_purgable_control(task, addr, control, &state): memory is never purged, it stays nonvolatile
		if (a[3])
			*(int *)a[3] = 0; // VM_PURGABLE_NONVOLATILE
		return KERN_SUCCESS;
	case 14: return pd_mprotect((void *)a[1], a[2], a[4] & 7) == 0 ? KERN_SUCCESS : KERN_INVALID_ARGUMENT; // vm_protect
	case 3: { // mach_absolute_time, read by the stub when the commpage has no user timebase
		struct timespec ts;
		clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
		return (long)((uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec);
	}
	case 4: { // mach_continuous_time
		struct timespec ts;
		clock_gettime(CLOCK_BOOTTIME, &ts);
		return (long)((uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec);
	}
	case 90: { // mach_wait_until(deadline) uses the same clock as mach_absolute_time
		uint64_t deadline = (uint64_t)a[0];

		// Linux can read CLOCK_MONOTONIC_RAW but cannot sleep on it
		for (;;) {
			struct timespec now;
			if (clock_gettime(CLOCK_MONOTONIC_RAW, &now) != 0)
				return KERN_FAILURE;
			uint64_t ns = (uint64_t)now.tv_sec * 1000000000ull + (uint64_t)now.tv_nsec;
			if (ns >= deadline)
				return KERN_SUCCESS;
			uint64_t remaining = deadline - ns;
			struct timespec wait = { remaining / 1000000000ull, remaining % 1000000000ull };
			int error = clock_nanosleep(CLOCK_MONOTONIC, 0, &wait, NULL);
			if (error != 0 && error != EINTR)
				return KERN_FAILURE;
		}
	}
	case 89: { // mach_timebase_info: nanoseconds already
		uint32_t *info = (uint32_t *)a[0];
		info[0] = 1, info[1] = 1;
		return KERN_SUCCESS;
	}
	case 59: sched_yield(); return 0; // swtch_pri
	case 60: sched_yield(); return 1; // swtch
	case 61: { // thread_switch(thread, option, time): a wait option sleeps the milliseconds, the others give the cpu up
		long option = a[1], ms = a[2];
		if ((option == 2 || option == 4) && ms > 0) {
			struct timespec t = { ms / 1000, (ms % 1000) * 1000000 };
			nanosleep(&t, NULL);
		} else
			sched_yield();
		return KERN_SUCCESS;
	}
	case 33: return semaphore_signal_name((uint32_t)a[0], 0); // semaphore_signal
	case 34: return semaphore_signal_name((uint32_t)a[0], 1); // semaphore_signal_all
	case 36: return semaphore_wait_name((uint32_t)a[0], -1); // semaphore_wait
	case 37: // semaphore_wait_signal(wait, signal)
		semaphore_signal_name((uint32_t)a[1], 0);
		return semaphore_wait_name((uint32_t)a[0], -1);
	case 38: // semaphore_timedwait(semaphore, seconds, nanoseconds)
		return semaphore_wait_name((uint32_t)a[0], (int64_t)(uint32_t)a[1] * 1000000000 + (uint32_t)a[2]);
	case 47: { // mach_msg2(data, options, bits|send size, remote|local, voucher|id, descs|rcv name, rcv size|prio, timeout)
		uint64_t opt = (uint64_t)a[1];
		uint32_t remote = (uint32_t)a[3], rcv_name = (uint32_t)((uint64_t)a[5] >> 32);
		void *send_buf = (void *)a[0], *rcv_buf = (void *)a[0];
		// the seventh and eighth arguments, receive size|priority and the timeout, are on the stack
		uint32_t send_size = (uint32_t)((uint64_t)a[2] >> 32), rcv_size = (uint32_t)stack_arg(uc, 0);
		int32_t timeout = (int32_t)stack_arg(uc, 1);
		// MACH64_MSG_VECTOR: the data is vectors, the first one the message and where to receive it
		if (opt & 0x100000000ull) {
			uint64_t *v = (uint64_t *)a[0];
			send_buf = (void *)v[0];
			rcv_buf = v[1] ? (void *)v[1] : (void *)v[0];
			if (((uint32_t *)v)[4])
				send_size = ((uint32_t *)v)[4];
			if (((uint32_t *)v)[5])
				rcv_size = ((uint32_t *)v)[5];
		}
		if (opt & 1) {
			if (trace)
				trace_lookup((int32_t)((uint64_t)a[4] >> 32), send_buf, send_size);
			if (foreign_handles(remote, (int32_t)((uint64_t)a[4] >> 32))) {
				uint32_t r = foreign_message(send_buf, remote, (uint32_t)((uint64_t)a[3] >> 32), (int32_t)((uint64_t)a[4] >> 32));
				if (rcv_buf != send_buf && (opt & 2))
					memcpy(rcv_buf, send_buf, ((uint32_t *)send_buf)[1]);
				return r;
			}
			if (remote == 0x103 || remote == 0x203 || remote == 0x303 || remote == 0x403 || remote == 0x503 || iokit_is_name(remote)) {
				uint32_t r = mach_kernel_message(send_buf, a[2], a[3], a[4], trace);
				if (rcv_buf != send_buf && (opt & 2))
					memcpy(rcv_buf, send_buf, ((uint32_t *)send_buf)[1]);
				return r;
			}
			struct machc_header h = { (uint32_t)a[2], remote, (uint32_t)((uint64_t)a[3] >> 32), (uint32_t)a[4],
			                          (int32_t)((uint64_t)a[4] >> 32) };
			int r = machc_send(&h, send_buf, send_size);
			if (r != 0 || !(opt & 2))
				return r;
		}
		if (opt & 2)
			return machc_recv(rcv_name, rcv_buf, rcv_size, (opt & 0x100) ? timeout : -1, (uint32_t)(opt >> 24) & 0xf,
			                  (opt & 4) != 0);
		return 0;
	}
	default:
		pd_log("pdlinux: Mach trap %ld not emulated yet\n", number);
		return KERN_FAILURE;
	}
}

// the last Mach traps and what they returned, for the crash report: what a program does just before it dies is
// often a trap that failed
#define RECENT_TRAPS 512
static struct { int tid; int cls; int number; long result; } recent_traps[RECENT_TRAPS];
static _Atomic unsigned recent_next;

static void record_call(long cls, long number, long result)
{
	unsigned slot = atomic_fetch_add(&recent_next, 1) % RECENT_TRAPS;

	recent_traps[slot].tid = (int)gettid();
	recent_traps[slot].cls = (int)cls;
	recent_traps[slot].number = (int)number;
	recent_traps[slot].result = result;
}

static int dump_on;
static __thread ucontext_t *in_call; // the trap the thread is inside, for PDLINUX_DUMP

static long machdep_call(long number, long *a);
static void trace_path(long number, const long *a);

// one trapped Darwin call: the class and number, the arguments and the result go through the context's registers
static void trap_dispatch(ucontext_t *uc, long cls, long number, long nr)
{
	long a[6];
	long ret;

	arch_args(uc, a);
	in_call = uc;
	if (dump_on) {
		uint64_t rt = 1ull << (SIGRTMAX - 1);
		syscall(SYS_rt_sigprocmask, SIG_UNBLOCK, &rt, NULL, 8);
	}
	if (trace)
		pd_log("pdlinux: [%d] %s %ld (%lx, %lx, %lx, %lx, %lx, %lx) from %llx\n", (int)gettid(), cls == DARWIN_CLASS_MACH ? "trap" : "call",
		        number, a[0], a[1], a[2], a[3], a[4], a[5], (unsigned long long)arch_pc(uc));
	if (trace && cls == DARWIN_CLASS_UNIX)
		trace_path(number, a);
	if (cls == DARWIN_CLASS_UNIX) {
		// the second result register is 0 unless the call sets it (pipe's write end, fork's child flag)
		arch_set_ret1(uc, 0);
		ret = unix_call(number, a, uc);
		record_call(cls, number, ret);
		if (trace)
			pd_log("pdlinux: [%d]   -> %ld\n", (int)gettid(), ret);
	} else if (cls == DARWIN_CLASS_MACHDEP) {
		ret = machdep_call(number, a);
		if (trace)
			pd_log("pdlinux: [%d]   -> %ld\n", (int)gettid(), ret);
	} else if (cls == DARWIN_CLASS_MACH) {
		long r = mach_call(number, a, uc);
		arch_set_ret0(uc, r);
		record_call(cls, number, r);
		if (trace && number != 15 && number != 47)
			pd_log("pdlinux: [%d]   -> %llx\n", (int)gettid(), (unsigned long long)r);
		if (trace && number == 15)
			pd_log("pdlinux:   -> %llx, address %llx\n", (unsigned long long)r, (unsigned long long)*(uint64_t *)a[1]);
		if (trace && number == 47) {
			const int32_t *m = (const int32_t *)a[0];
			pd_log("pdlinux:   -> %llx, reply bits %x size %d remote %x local %x id %d: %d %d %d %d %d\n",
			        (unsigned long long)r, m[0], m[1], m[2], m[3], m[5], m[8], m[9], m[10], m[11], m[12]);
		}
		in_call = NULL;
		return;
	} else {
		// a Linux-numbered call from the program: it means what it says, the hello test makes those
		ret = raw(nr, a[0], a[1], a[2], a[3], a[4], a[5]);
		record_call(cls, number, ret);
		arch_set_ret0(uc, ret);
		in_call = NULL;
		return;
	}
	set_result(uc, ret);
	in_call = NULL;
}

// the path argument of open, stat, access and readlink calls, for the trace
static void trace_path(long number, const long *a)
{
	int arg;

	switch (number) {
	case 5: case 33: case 58: case 220: case 338: case 340: case 398: arg = 0; break;
	case 463: case 464: case 466: case 470: arg = 1; break;
	default: return;
	}
	char path[300];
	long n = trace_read(path, (const void *)a[arg], sizeof(path));

	if (n > 0)
		pd_log("pdlinux: [%d]   path \"%.*s\"\n", (int)gettid(), (int)n, path);
}

// machine-dependent calls: the thread's TSD base
static long machdep_call(long number, long *a)
{
#ifdef PD_ARM64
	// 2 is thread_set_tsd_base(base): the base lives in TPIDR_EL0 while the program runs
	if (number == 2) {
		arch_set_tsd_base((uint64_t)a[0]);
		return 0;
	}
#else
	// 3 is thread_fast_set_cthread_self64: Darwin keeps a thread's TSD at %gs, Linux lets a thread set its own %gs base
	if (number == 3)
		return raw(SYS_arch_prctl, ARCH_SET_GS_CODE, a[0], 0, 0, 0, 0);
#endif
	pd_log("pdlinux: machine-dependent call %ld not emulated yet\n", number);
	return -ENOSYS;
}

#ifdef PD_ARM64
void pdlinux_trap_entry(ucontext_t *uc)
{
	// a 32-bit move leaves the upper half clear, so a Mach trap's negative number arrives as a 32-bit value
	uint32_t w = (uint32_t)uc->uc_mcontext.regs[16];
	int32_t n = (int32_t)w;

	if (w == (uint32_t)MACHDEP_X16)
		trap_dispatch(uc, DARWIN_CLASS_MACHDEP, (long)uc->uc_mcontext.regs[3], n);
	else if (n < 0)
		trap_dispatch(uc, DARWIN_CLASS_MACH, -(long)n, n);
	else
		trap_dispatch(uc, DARWIN_CLASS_UNIX, n, n);
}

// svc #0x80 lowered to brk #0x80 raises SIGTRAP, one the seccomp net leaves in the program raises SIGSYS
static void on_trap(int sig, siginfo_t *si, void *ctx)
{
	if (!arch_trap_syscall(sig, si, ctx, pdlinux_trap_entry))
		signals_chain(sig, si, ctx);
}
#else
static void on_sigsys(int sig, siginfo_t *si, void *ctx)
{
	ucontext_t *uc = ctx;
	long nr = si->si_syscall;

	(void)sig;
	dispatch_selector = SYSCALL_DISPATCH_FILTER_ALLOW;
	trap_dispatch(uc, (unsigned long)nr >> DARWIN_CLASS_SHIFT, nr & 0xffffff, nr);
	dispatch_selector = SYSCALL_DISPATCH_FILTER_BLOCK;
}
#endif

// the handler returns through this, in the region dispatch always allows, so rt_sigreturn itself is not trapped
extern void pdlinux_restorer(void);
#ifdef PD_ARM64
__asm__(".text\n"
        ".globl pdlinux_allowed_start, pdlinux_allowed_end, pdlinux_restorer\n"
        "pdlinux_allowed_start:\n"
        "pdlinux_restorer:\n"
        "  mov x8, #139\n"
        "  svc #0\n"
        "  brk #0\n"
        "pdlinux_allowed_end:\n");
#else
__asm__(".text\n"
        ".globl pdlinux_allowed_start, pdlinux_allowed_end, pdlinux_restorer\n"
        "pdlinux_allowed_start:\n"
        "pdlinux_restorer:\n"
        "  mov $15, %eax\n"
        "  syscall\n"
        "  hlt\n"
        "pdlinux_allowed_end:\n");
#endif

// the kernel's own sigaction layout: glibc's would put its own restorer outside the allowed region
struct kernel_sigaction {
	void (*handler)(int, siginfo_t *, void *);
	unsigned long flags;
	void (*restorer)(void);
	uint64_t mask;
};
#define SA_RESTORER_FLAG 0x04000000

// an address as the file it was mapped from and the offset in it, read from /proc/self/maps
static void describe(const char *what, unsigned long addr);
// for signals.c: where a fault happened, by image and symbol
void pd_describe_fault(const char *what, unsigned long addr) { describe(what, addr); }

static void describe(const char *what, unsigned long addr)
{
	char line[512];
	FILE *maps = fopen("/proc/self/maps", "r");

	if (maps == NULL)
		return;
	while (fgets(line, sizeof(line), maps)) {
		unsigned long lo, hi, off;
		char path[400] = "";
		if (sscanf(line, "%lx-%lx %*s %lx %*s %*s %399[^\n]", &lo, &hi, &off, path) >= 3 && addr >= lo && addr < hi) {
			const char *name = strrchr(path, '/');
			// an image's offset counts from its Mach header, its lowest mapping, as atos -l does: a file offset
			// would include a fat file's slice offset
			unsigned long base = lo - off;
			if (path[0] == '/') {
				char l2[512], p2[400];
				unsigned long lo2, hi2;
				rewind(maps);
				base = lo;
				while (fgets(l2, sizeof(l2), maps))
					if (sscanf(l2, "%lx-%lx %*s %*s %*s %*s %399[^\n]", &lo2, &hi2, p2) == 3 && !strcmp(p2, path) && lo2 < base && lo - lo2 < (1ul << 32))
						base = lo2;
			}
			pd_log("pdlinux:   %s %lx = %s+0x%lx\n", what, addr, name ? name + 1 : (path[0] ? path : "?"), addr - base);
			break;
		}
	}
	fclose(maps);
}

// abort() in Darwin code: who called it, from the frame chain at the system call
static void abort_report(ucontext_t *uc)
{
	uint64_t *fp = (uint64_t *)arch_fp(uc);

	pd_log("pdlinux: [%d] abort\n", (int)getpid());
	describe("rip", arch_pc(uc));
	pd_log("pdlinux:   thread %d, recent calls (class/number:result):", (int)gettid());
	for (unsigned i = 0, n = atomic_load(&recent_next); i < 40 && i < n; i++) {
		unsigned slot = (n - 1 - i) % RECENT_TRAPS;
		fprintf(stderr, " [%d]%d/%d:%lx", recent_traps[slot].tid, recent_traps[slot].cls, recent_traps[slot].number, recent_traps[slot].result);
	}
	fprintf(stderr, "\n");
	for (int i = 0; i < 24 && fp != NULL && ((uintptr_t)fp & 7) == 0 && (uintptr_t)fp > 0x1000; i++) {
		describe("ret", fp[1]);
		if ((uint64_t *)fp[0] <= fp)
			break;
		fp = (uint64_t *)fp[0];
	}
}

// a crash in the program: where, the frame-pointer chain above it, then out with the signal's status
// PDLINUX_DUMP: SIGRTMAX on the process makes every thread report where its program is, for hangs
static void on_dump(int sig, siginfo_t *si, void *ctx)
{
	static volatile int started;

	(void)sig, (void)ctx;
	if (si->si_code != SI_QUEUE) {
		if (__atomic_exchange_n(&started, 1, __ATOMIC_SEQ_CST))
			return;
		char ents[8192];
		int fd = open("/proc/self/task", O_RDONLY | O_DIRECTORY);
		long n = fd >= 0 ? syscall(SYS_getdents64, fd, ents, sizeof(ents)) : -1;
		for (long off = 0; off < n;) {
			// linux_dirent64: ino, off, reclen, type, then the name
			unsigned short reclen = *(unsigned short *)(ents + off + 16);
			const char *name = ents + off + 19;
			if (name[0] != '.')
				syscall(SYS_rt_tgsigqueueinfo, getpid(), atoi(name), SIGRTMAX, &(siginfo_t){ .si_signo = SIGRTMAX, .si_code = SI_QUEUE });
			off += reclen;
		}
		if (fd >= 0)
			close(fd);
		return;
	}
	static volatile int printing;

	while (__atomic_exchange_n(&printing, 1, __ATOMIC_ACQUIRE))
		syscall(SYS_sched_yield);
	if (in_call) {
		pd_log("pdlinux: thread %d waits in call %lld\n", (int)gettid(), (long long)arch_ret0(in_call));
		abort_report(in_call);
	} else
		pd_log("pdlinux: thread %d is in the program, not a call\n", (int)gettid());
	__atomic_store_n(&printing, 0, __ATOMIC_RELEASE);
}

static void on_fault(int sig, siginfo_t *si, void *ctx)
{
	ucontext_t *uc = ctx;
	unsigned long *r = arch_regs(uc);
	uint64_t *fp = (uint64_t *)arch_fp(uc);

#ifdef PD_ARM64
	if (sig == SIGILL && arch_emulate_ill(uc))
		return;
	char selector_was = 0;
#else
	char selector_was = dispatch_selector;
	dispatch_selector = SYSCALL_DISPATCH_FILTER_ALLOW;
#endif
	{
		// the Darwin program's name: what follows --argv0 on the loader's command line, else its last word
		char cl[1024], *name = "?";
		int f = open("/proc/self/cmdline", O_RDONLY);
		ssize_t n = f >= 0 ? read(f, cl, sizeof(cl) - 1) : 0;
		if (f >= 0)
			close(f);
		cl[n > 0 ? n : 0] = 0;
		for (char *w = cl; w < cl + n; w += strlen(w) + 1) {
			name = w;
			if (!strcmp(w, "--argv0") && w + strlen(w) + 1 < cl + n) {
				name = w + strlen(w) + 1;
				break;
			}
		}
		// the report also goes to the state directory's crash log: a daemon's stderr is often nowhere
		char log[512];
		snprintf(log, sizeof(log), "%s/var/log/pdlinux-crashes.log", state());
		int lf = open(log, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0644);
		if (lf >= 0) {
			pd_log("pdlinux: [%d %s] signal %d, address %p, report in %s\n", (int)getpid(), name, sig,
			        si->si_addr, log);
			fflush(stderr);
			dup2(lf, 2);
			close(lf);
		}
		pd_log("pdlinux: [%d %s] signal %d, address %p\n", (int)getpid(), name, sig, si->si_addr);
	}
	describe("rip", arch_pc(uc));
	{
		stack_t cur_ss;
		sigaltstack(NULL, &cur_ss);
#ifdef PD_ARM64
		pd_log("pdlinux:   blocked %lx, altstack flags %d, x0 %llx x1 %llx x16 %llx lr %llx sp %llx\n", *(unsigned long *)&uc->uc_sigmask,
		        cur_ss.ss_flags, (unsigned long long)r[0], (unsigned long long)r[1], (unsigned long long)r[16], (unsigned long long)r[30],
		        (unsigned long long)uc->uc_mcontext.sp);
#else
		pd_log("pdlinux:   blocked %lx, altstack flags %d, rax %llx rdi %llx rsi %llx rdx %llx rbx %llx\n", *(unsigned long *)&uc->uc_sigmask,
		        cur_ss.ss_flags, (unsigned long long)r[REG_RAX], (unsigned long long)r[REG_RDI], (unsigned long long)r[REG_RSI],
		        (unsigned long long)r[REG_RDX], (unsigned long long)r[REG_RBX]);
#endif
	}
	if (fp && ((uintptr_t)fp & 7) == 0 && (uintptr_t)fp > 0x1000 && getenv("PDLINUX_CRASH_CODE")) {
		const uint8_t *ra = (const uint8_t *)fp[1];
		pd_log("pdlinux:   code before %p:", (const void *)ra);
		for (int i = -256; i < 16; i++)
			fprintf(stderr, " %02x", ra[i]);
		fprintf(stderr, "\n");
	}
	pd_log("pdlinux:   thread %d, dispatch selector %d, recent calls (class/number:result):", (int)gettid(), selector_was);
	for (unsigned i = 0, n = atomic_load(&recent_next); i < 40 && i < n; i++) {
		unsigned slot = (n - 1 - i) % RECENT_TRAPS;
		fprintf(stderr, " [%d]%d/%d:%lx", recent_traps[slot].tid, recent_traps[slot].cls, recent_traps[slot].number, recent_traps[slot].result);
	}
	fprintf(stderr, "\n");
	for (int i = 0; i < 24 && fp != NULL && ((uintptr_t)fp & 7) == 0 && (uintptr_t)fp > 0x1000; i++) {
		describe("ret", fp[1]);
		if ((uint64_t *)fp[0] <= fp)
			break;
		fp = (uint64_t *)fp[0];
	}
	_exit(128 + sig);
}

void darwin_syscalls_start(void)
{
	pd_root = getenv("PDLINUX_ROOT");
	if (!pd_root || !realpath(pd_root, pd_root_real) || !strcmp(pd_root, pd_root_real))
		pd_root_real[0] = 0;
	trace = getenv("PDLINUX_TRACE") != NULL;
	// PDLINUX_TRACE_ONLY=name: trace just the programs whose command line has it
	if (!trace && getenv("PDLINUX_TRACE_ONLY")) {
		char cl[2048];
		FILE *f = fopen("/proc/self/cmdline", "r");
		size_t n = f ? fread(cl, 1, sizeof(cl) - 1, f) : 0;
		if (f)
			fclose(f);
		for (size_t i = 0; i < n; i++)
			if (!cl[i])
				cl[i] = ' ';
		cl[n] = 0;
		trace = strstr(cl, getenv("PDLINUX_TRACE_ONLY")) != NULL;
	}
	// PDLINUX_TRACE_FILE=path: the trace goes to a file, per program, for daemons that close or redirect stderr
	if (trace && getenv("PDLINUX_TRACE_FILE")) {
		char name[1100];
		snprintf(name, sizeof(name), "%s.%d", getenv("PDLINUX_TRACE_FILE"), (int)getpid());
		int fd = open(name, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
		FILE *tf = fd >= 0 ? fdopen(fcntl(fd, F_DUPFD_CLOEXEC, 900), "a") : NULL;
		if (tf) {
			setvbuf(tf, NULL, _IOLBF, 0);
			stderr = tf;
		}
	}
	// an exec from inside the trap handler hands this process a mask with SIGSYS blocked
	sigset_t sys;
	sigemptyset(&sys);
	sigaddset(&sys, SIGSYS);
	sigaddset(&sys, SIGSEGV);
	sigaddset(&sys, SIGILL);
	sigaddset(&sys, SIGBUS);
	sigprocmask(SIG_UNBLOCK, &sys, NULL);
#ifndef PD_ARM64
	static char altstack[TRAP_STACK];
	stack_t ss = { .ss_sp = altstack, .ss_size = sizeof(altstack) };
	if (sigaltstack(&ss, NULL) != 0)
		perror("pdlinux: sigaltstack");
	else
		darwin_set_trap_stack(altstack);
#endif
	struct kernel_sigaction ksa = {
#ifdef PD_ARM64
		.handler = on_trap,
#else
		.handler = on_sigsys,
#endif
		// NODEFER: a program's signal handler, run from inside the emulation, traps its own system calls here too
		.flags = SA_SIGINFO | SA_ONSTACK | SA_RESTORER_FLAG | SA_NODEFER,
		.restorer = pdlinux_restorer,
		.mask = 0,
	};

	struct kernel_sigaction fault = ksa;
	fault.handler = on_fault;
	if (getenv("PDLINUX_DUMP")) {
		struct sigaction da = { .sa_sigaction = on_dump, .sa_flags = SA_SIGINFO | SA_ONSTACK | SA_RESTART };
		sigaction(SIGRTMAX, &da, NULL);
		dump_on = 1;
	}
#ifdef PD_ARM64
	arch_install_handler(SIGSEGV, &fault);
	arch_install_handler(SIGBUS, &fault);
	arch_install_handler(SIGILL, &fault);
	arch_install_handler(SIGTRAP, &ksa);
	arch_install_handler(SIGSYS, &ksa);
#else
	syscall(SYS_rt_sigaction, SIGSEGV, &fault, NULL, 8);
	syscall(SYS_rt_sigaction, SIGBUS, &fault, NULL, 8);
	syscall(SYS_rt_sigaction, SIGILL, &fault, NULL, 8);
	if (syscall(SYS_rt_sigaction, SIGSYS, &ksa, NULL, 8) != 0) {
		perror("pdlinux: rt_sigaction");
		exit(127);
	}
	if (prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_ON, (unsigned long)pdlinux_allowed_start,
	          (unsigned long)(pdlinux_allowed_end - pdlinux_allowed_start), &dispatch_selector) != 0) {
		perror("pdlinux: syscall user dispatch");
		exit(127);
	}
#endif
}

// the last thing before entering the program: from here on its syscall instructions trap
void darwin_syscalls_block(void)
{
#ifdef PD_ARM64
	arch_seccomp_net();
#endif
	dispatch_selector = SYSCALL_DISPATCH_FILTER_BLOCK;
}
