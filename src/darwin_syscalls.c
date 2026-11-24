// darwin_syscalls.c - Darwin system calls emulated on Linux: Syscall User Dispatch traps the program's syscall instructions here
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <linux/futex.h>
#include <sched.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/resource.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

#include "darwin_syscalls.h"
#include "mach_kernel.h"
#include "semaphores.h"
#include "signals.h"
#include "sysinfo.h"
#include "kevent.h"
#include "threads.h"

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
	case ENOSYS: return 78;
	case EOVERFLOW: return 84;
	case ECANCELED: return 89;
	case EILSEQ: return 92;
	default: return linux_errno <= 34 ? linux_errno : 78;
	}
}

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
	greg_t *r = uc->uc_mcontext.gregs;

	if (ret == NO_ERRNO_DONE)
		return;

	if (ret < 0 && ret > -4096) {
		r[REG_RAX] = darwin_errno(-ret);
		r[REG_EFL] |= EFLAGS_CF;
	} else {
		r[REG_RAX] = ret;
		r[REG_EFL] &= ~(greg_t)EFLAGS_CF;
	}
}

static long raw(long number, long a, long b, long c, long d, long e, long f)
{
	long ret = syscall(number, a, b, c, d, e, f);

	return ret == -1 ? -errno : ret;
}

// absolute paths are looked up in the PureDarwin root first, then on the host: dyld asks for /usr/lib/libSystem.B.dylib
static const char *pd_root;
static int trace;

// Darwin's AT_FDCWD is -2 in a 32-bit int, the register holds 0xfffffffe

static int semaphore_signal_one(uint32_t name)
{
	return semaphore_signal_name(name, 0);
}

// arguments past the sixth: the stub's caller left them on the stack above the return address
static long stack_arg(ucontext_t *uc, int i)
{
	return *(long *)(uc->uc_mcontext.gregs[REG_RSP] + 8 + 8 * i);
}

static long dirfd(long fd)
{
	return (int)fd == -2 ? AT_FDCWD : (int)fd;
}

static const char *rooted(const char *path, char *buf, size_t size)
{
	if (pd_root == NULL || path == NULL || path[0] != '/')
		return path;
	snprintf(buf, size, "%s%s", pd_root, path);
	return faccessat(AT_FDCWD, buf, F_OK, AT_SYMLINK_NOFOLLOW) == 0 ? buf : path;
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
	const char *target = rooted(path, buf, sizeof(buf));
	if (access(target, X_OK) != 0)
		return -errno;
	while (argv && argv[argc])
		argc++;
	char **nargv = calloc((size_t)argc + 5, sizeof(char *));
	nargv[0] = self;
	nargv[1] = "--argv0";
	nargv[2] = argc > 0 ? argv[0] : (char *)path;
	nargv[3] = (char *)target;
	for (int k = 1; k < argc; k++)
		nargv[3 + k] = argv[k];
	long r = raw(SYS_execve, (long)self, (long)nargv, (long)envp, 0, 0, 0);
	free(nargv);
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
	out->st_uid = sx.stx_uid;
	out->st_gid = sx.stx_gid;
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
	case 0: return raw(SYS_fcntl, fd, F_DUPFD, arg, 0, 0, 0);
	case 101: return 0; // F_SPECULATIVE_READ: a read-ahead hint
	case 1: case 2: case 3: return raw(SYS_fcntl, fd, cmd, arg, 0, 0, 0);
	case 4: return raw(SYS_fcntl, fd, F_SETFL, linux_open_flags(arg), 0, 0, 0);
	case 67: return raw(SYS_fcntl, fd, F_DUPFD_CLOEXEC, arg, 0, 0, 0);
	case 50: { // F_GETPATH: a MAXPATHLEN buffer
		char link[64];
		snprintf(link, sizeof(link), "/proc/self/fd/%ld", fd);
		long n = raw(SYS_readlink, (long)link, arg, 1023, 0, 0, 0);
		if (n < 0)
			return n;
		((char *)arg)[n] = 0;
		return 0;
	}
	// code-signature registration and caching hints: nothing here checks signatures
	case 48: case 59: case 61: case 97: case 98: case 99: case 102:
		return 0;
	default:
		fprintf(stderr, "pdlinux: fcntl command %ld not emulated yet\n", cmd);
		return -EINVAL;
	}
}

// ulock_wait(op, addr, value, timeout_us) and ulock_wake(op, addr, wake_value): a futex on the low 32 bits
static long ulock(long number, long *a)
{
	// __ulock_wait2(op, addr, value, timeout in ns, value2): the same wait with a finer timeout
	if (number == 544) {
		struct timespec ts = { a[3] / 1000000000, a[3] % 1000000000 };
		long r = raw(SYS_futex, a[1], FUTEX_WAIT_PRIVATE, a[2], a[3] ? (long)&ts : 0, 0, 0);
		return r == -EAGAIN ? 0 : r;
	}
	if (number == 515) {
		struct timespec ts = { a[3] / 1000000, (a[3] % 1000000) * 1000 };
		long r = raw(SYS_futex, a[1], FUTEX_WAIT_PRIVATE, a[2], a[3] ? (long)&ts : 0, 0, 0);
		return r == -EAGAIN ? 0 : r;
	}
	// ULF_WAKE_ALL is 0x100 in the op
	long r = raw(SYS_futex, a[1], FUTEX_WAKE_PRIVATE, (a[0] & 0x100) ? 0x7fffffff : 1, 0, 0, 0);
	return r == 0 ? -ENOENT : 0;
}

static long unix_call(long number, long *a, ucontext_t *uc)
{
	char buf[4096];

	(void)uc;
	switch (number) {
	case 1: // exit
		raw(SYS_exit_group, a[0], 0, 0, 0, 0, 0);
		return 0;
	case 3: case 396: return raw(SYS_read, a[0], a[1], a[2], 0, 0, 0);
	case 4: case 397: return raw(SYS_write, a[0], a[1], a[2], 0, 0, 0);
	case 5: case 398:
		return raw(SYS_openat, AT_FDCWD, (long)rooted((const char *)a[0], buf, sizeof(buf)), linux_open_flags(a[1]), a[2], 0, 0);
	case 463: case 464: // openat: an fd-relative path is left alone, an absolute one is rooted
		return raw(SYS_openat, dirfd(a[0]), (long)rooted((const char *)a[1], buf, sizeof(buf)),
		           linux_open_flags(a[2]), a[3], 0, 0);
	case 6: case 399: return raw(SYS_close, a[0], 0, 0, 0, 0, 0);
	case 20: return raw(SYS_getpid, 0, 0, 0, 0, 0, 0);
	case 24: return getuid();
	case 25: return geteuid();
	case 43: return getegid();
	case 47: return getgid();
	case 33: return raw(SYS_faccessat, AT_FDCWD, (long)rooted((const char *)a[0], buf, sizeof(buf)), a[1], 0, 0, 0);
	case 466: return raw(SYS_faccessat, dirfd(a[0]), (long)rooted((const char *)a[1], buf, sizeof(buf)), a[2], 0, 0, 0);
	case 58: return raw(SYS_readlink, (long)rooted((const char *)a[0], buf, sizeof(buf)), a[1], a[2], 0, 0, 0);
	// munmap and mprotect: Darwin truncates the address to its page and stretches the length to match, Linux refuses
	case 73: case 74: {
		long off = a[0] & 4095;
		if (number == 73)
			return raw(SYS_munmap, a[0] - off, a[1] + off, 0, 0, 0, 0);
		return raw(SYS_mprotect, a[0] - off, a[1] + off, a[2], 0, 0, 0);
	}
	case 75: return 0; // madvise: advice only
	case 92: case 406: return darwin_fcntl(a[0], a[1], a[2]);
	case 153: case 414: return raw(SYS_pread64, a[0], a[1], a[2], a[3], 0, 0);
	case 169: case 170: // csops: no code-signing flags, any status buffer reads back zeroed
		if (a[2] && a[3] > 0)
			memset((void *)a[2], 0, a[3]);
		return 0;
	case 177: case 179: return 0; // kdebug: no tracing here
	case 197: return raw(SYS_mmap, a[0], a[1], a[2], linux_mmap_flags(a[3]), a[4], a[5]);
	case 294: return -ENOMEM; // shared_region_check_np: no shared cache is mapped
	case 327: return 0; // issetugid: never set-id here
	case 338: case 340: // stat64 and lstat64
		return stat_into(AT_FDCWD, rooted((const char *)a[0], buf, sizeof(buf)), number == 340 ? AT_SYMLINK_NOFOLLOW : 0,
		                 (struct darwin_stat64 *)a[1]);
	case 339: return stat_into((int)a[0], "", AT_EMPTY_PATH, (struct darwin_stat64 *)a[1]);
	case 470: // fstatat64, Darwin AT_SYMLINK_NOFOLLOW is 0x20
		return stat_into(dirfd(a[0]), rooted((const char *)a[1], buf, sizeof(buf)),
		                 (a[3] & 0x20) ? AT_SYMLINK_NOFOLLOW : 0, (struct darwin_stat64 *)a[2]);
	case 372: return raw(SYS_gettid, 0, 0, 0, 0, 0, 0); // thread_selfid
	case 366: // bsdthread_register(thread_start, wqthread, pthread size, init data, data size, queue offset)
		darwin_bsdthread_register(a[0], (const void *)a[3], a[4]);
		darwin_workq_register(a[1], a[2]);
		// DISPATCHFUNC, FINEPRIO, BSDTHREADCTL, SETSELF, QOS_MAINTENANCE, KEVENT and QOS_DEFAULT; release libdispatch
		// requires KEVENT, worker threads are what the global queues need, event delivery to them comes later
		return 0x01 | 0x02 | 0x04 | 0x08 | 0x10 | 0x40 | 0x40000000;
	case 367: return 0; // workq_open
	case 368: // workq_kernreturn(op, item, arg2, arg3)
		switch (a[0]) {
		case 0x20: case 0x30: return darwin_workq_request((int)a[2], (uint64_t)a[3]);
		case 0x40: // THREAD_KEVENT_RETURN(events, count): what the worker hands back goes in as changes, then it parks
			darwin_kevent_changes((const struct kevent_qos_s *)a[1], (int)a[2], NULL, 0, 0);
			/* fall through */
		case 0x04: {
			uint64_t regs[8];
			darwin_workq_park(regs);
			greg_t *g = uc->uc_mcontext.gregs;
			g[REG_RDI] = regs[0], g[REG_RSI] = regs[1], g[REG_RDX] = regs[2], g[REG_RCX] = regs[3];
			g[REG_R8] = regs[4], g[REG_R9] = regs[5], g[REG_RSP] = regs[6], g[REG_RIP] = regs[7];
			g[REG_RBP] = 0;
			return NO_ERRNO_DONE;
		}
		default: return 0; // NEWSPISUPP, SHOULD_NARROW, SET_EVENT_MANAGER_PRIORITY, SETUP_DISPATCH
		}
	case 301: return psynch_mutexwait(a[0], (uint32_t)a[1]); // psynch_mutexwait(mutex, mgen, ugen, tid, flags)
	case 302: return psynch_mutexdrop(a[0]); // psynch_mutexdrop(mutex, mgen, ugen, tid, flags)
	// psynch_cvbroad(cv, lsgen, udgen, flags, mutex, mugen, tid), psynch_cvsignal(cv, lsgen, ugen, thread, mutex, ...)
	case 303: return psynch_cvsignal(a[0], 1);
	case 304: return psynch_cvsignal(a[0], 0);
	// psynch_cvwait(cv, lsgen, ugen, mutex, mugen, flags, sec, nsec): the last two are on the stack in Darwin's ABI
	case 305: return psynch_cvwait(a[0], a[3], a[4], stack_arg(uc, 0), (int32_t)stack_arg(uc, 1));
	case 312: return 0; // psynch_cvclrprepost: nothing is preposted here
	// kevent_qos(kq, changes, nchanges, events, nevents, data_out, data_available, flags): the workqueue kqueue (-1)
	case 374:
		if ((int)a[0] != -1)
			return -ENOTSUP;
		return darwin_kevent_changes((const struct kevent_qos_s *)a[1], (int)a[2], (struct kevent_qos_s *)a[3],
		                             (int)a[4], (unsigned)stack_arg(uc, 1));
	case 360: return darwin_bsdthread_create(a[0], a[1], a[2], a[3], a[4]);
	case 361: return darwin_bsdthread_terminate(a[0], a[1], (uint32_t)a[2], (uint32_t)a[3], semaphore_signal_one);
	case 500: return getentropy((void *)a[0], a[1]) == 0 ? 0 : -errno;
	case 515: case 516: case 544: {
		long r = ulock(number, a);
		// ULF_NO_ERRNO: the error comes back as a plain negative Darwin errno, carry clear
		if (r < 0 && (a[0] & 0x01000000)) {
			uc->uc_mcontext.gregs[REG_RAX] = -(long)darwin_errno(-r);
			uc->uc_mcontext.gregs[REG_EFL] &= ~(greg_t)EFLAGS_CF;
			return NO_ERRNO_DONE;
		}
		return r;
	}
	case 520: case 521: // terminate_with_payload, abort_with_payload: the reason string is in the payload
		fprintf(stderr, "pdlinux: the program aborted (namespace %ld, code 0x%lx)\n", a[1], a[2]);
		raw(SYS_exit_group, 134, 0, 0, 0, 0, 0);
		return 0;
	case 46: return darwin_sigaction((int)a[0], (const void *)a[1], (void *)a[2]);
	case 48: case 329: return darwin_sigprocmask((int)a[0], (const uint32_t *)a[1], (uint32_t *)a[2]);
	case 111: case 410: return darwin_sigsuspend((uint32_t)a[0]);
	case 52: return darwin_sigpending((uint32_t *)a[0]);
	case 53: return darwin_sigaltstack((const void *)a[0], (void *)a[1]);
	case 328: // __pthread_kill(thread port, sig)
		return raw(SYS_tgkill, getpid(), darwin_thread_port_tid((uint32_t)a[0]), darwin_signal_to_linux((int)a[1]), 0, 0, 0);
	case 478: return 0; // bsdthread_ctl: QoS adjustments
	case 54: return -ENOTTY; // ioctl: terminal requests need their own translation, nothing is a terminal yet
	case 194: { // getrlimit: Darwin numbers 5 as AS, 6 as MEMLOCK, 7 as NPROC and 8 as NOFILE, 0 to 4 agree
		static const int map[] = { RLIMIT_CPU, RLIMIT_FSIZE, RLIMIT_DATA, RLIMIT_STACK, RLIMIT_CORE, RLIMIT_AS,
		                           RLIMIT_MEMLOCK, RLIMIT_NPROC, RLIMIT_NOFILE };
		long res = a[0] & 0xff;
		if (res < 0 || res > 8)
			return -EINVAL;
		return raw(SYS_getrlimit, map[res], a[1], 0, 0, 0, 0);
	}
	case 423: { // __semwait_signal_nocancel(cond, mutex, timeout, relative, sec, nsec): a sleep that times out
		struct timespec ts = { a[4], a[5] };
		if (a[2])
			nanosleep(&ts, NULL);
		return -ETIMEDOUT;
	}
	case 2: case 66: { // fork and vfork: rdx says which side, 0 in the parent and 1 in the child
		long pid = raw(SYS_fork, 0, 0, 0, 0, 0, 0);
		// Linux clears syscall user dispatch in the child, it is switched back on before any Darwin code runs there
		if (pid == 0 && raw(SYS_prctl, PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_ON, (long)pdlinux_allowed_start,
		                    (long)(pdlinux_allowed_end - pdlinux_allowed_start), (long)&dispatch_selector, 0) != 0)
			raw(SYS_exit_group, 127, 0, 0, 0, 0, 0);
		if (pid >= 0)
			uc->uc_mcontext.gregs[REG_RDX] = pid == 0;
		return pid == 0 ? getppid() : pid;
	}
	case 42: { // pipe: the two ends come back in rax and rdx
		int fds[2];
		long r = raw(SYS_pipe2, (long)fds, 0, 0, 0, 0, 0);
		if (r < 0)
			return r;
		uc->uc_mcontext.gregs[REG_RDX] = fds[1];
		return fds[0];
	}
	case 39: return getppid();
	case 37: // kill(pid, sig, posix): signal numbers 1 to 15 match Linux, the rest are mapped where they exist
		return raw(SYS_kill, a[0], darwin_signal_to_linux((int)a[1]), 0, 0, 0, 0);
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
			r = raw(SYS_wait4, a[0], a[1], a[2] & 3, a[3], 0, 0);
		while (r == -EINTR && number == 400);
		return r;
	}
	case 59: return darwin_execve((const char *)a[0], (char **)a[1], (char **)a[2]);
	case 199: return raw(SYS_lseek, a[0], a[1], a[2], 0, 0, 0);
	case 60: return raw(SYS_umask, a[0], 0, 0, 0, 0, 0);
	case 475: // mkdirat(fd, path, mode)
		return raw(SYS_mkdirat, dirfd(a[0]), (long)rooted((const char *)a[1], buf, sizeof(buf)), a[2], 0, 0, 0);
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
	case 381: return -ENOSYS; // __mac_syscall: no MAC policies here
	case 483: return -EPERM; // csrctl: no System Integrity Protection configuration to read
	case 347: return 0; // getfsstat64: no mounts reported yet
	case 202: return darwin_sysctl((const int *)a[0], (unsigned)a[1], (void *)a[2], (size_t *)a[3], (const void *)a[4]);
	case 274: return darwin_sysctlbyname((const char *)a[0], a[1], (void *)a[2], (size_t *)a[3], (const void *)a[4]);
	case 41: return raw(SYS_dup, a[0], 0, 0, 0, 0, 0);
	case 90: return raw(SYS_dup2, a[0], a[1], 0, 0, 0, 0);
	case 344: return darwin_getdirentries64((int)a[0], (char *)a[1], a[2], (int64_t *)a[3]);
	case 345: return darwin_statfs64(rooted((const char *)a[0], buf, sizeof(buf)), -1, (void *)a[1]);
	case 346: return darwin_statfs64(NULL, (int)a[0], (void *)a[1]);
	case 336: case 220: case 427: case 550:
		// sysctl, sysctlbyname, proc_info, getattrlist, fsgetpath, map_with_linking_np: not here yet
		return -ENOTSUP;
	default:
		fprintf(stderr, "pdlinux: Darwin system call %ld not emulated yet\n", number);
		return -ENOSYS;
	}
}

// Mach traps return a kern_return_t, or a port name, in rax with no carry convention
#define KERN_SUCCESS 0
#define KERN_INVALID_ARGUMENT 4
#define KERN_FAILURE 5
#define KERN_NO_SPACE 3

static uint32_t next_port_name = 0x1003;

static long mach_call(long number, long *a)
{
	switch (number) {
	case 28: return 0x103; // task_self_trap
	case 27: return thread_port; // thread_self_trap
	case 29: return 0x303; // host_self_trap
	case 26: case 50: case 91: // mach_reply_port, thread_get_special_reply_port, mk_timer_create
		next_port_name += 0x100;
		return next_port_name;
	case 10: { // vm_allocate(task, &addr, size, flags): VM_FLAGS_ANYWHERE is bit 0
		uint64_t *addr = (uint64_t *)a[1];
		void *p = mmap((a[3] & 1) ? NULL : (void *)*addr, a[2], PROT_READ | PROT_WRITE,
		               MAP_PRIVATE | MAP_ANONYMOUS | ((a[3] & 1) ? 0 : MAP_FIXED_NOREPLACE), -1, 0);
		if (p == MAP_FAILED)
			return KERN_NO_SPACE;
		*addr = (uint64_t)p;
		return KERN_SUCCESS;
	}
	case 15: { // vm_map(task, &addr, size, mask, flags, protection): anonymous memory aligned to mask + 1
		uint64_t *addr = (uint64_t *)a[1], size = a[2], mask = a[3];
		int anywhere = a[4] & 1;
		uint8_t *p;

		if (!anywhere) {
			p = mmap((void *)*addr, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
			if (p == MAP_FAILED)
				return KERN_NO_SPACE;
		} else {
			// libdispatch (tag 74) indexes its continuation heap by CPU number, which it reads from the low 12 bits
			// of the IDT limit with sidt as xnu arranges; on Linux that is 0xfff, so the heap gets address space
			// up to magazine 4095, reserved and only backed where touched
			uint64_t reserve = size;
			if ((a[4] >> 24) == 74 && mask == 0x7fffff)
				reserve = size > 4096ull << 23 ? size : 4096ull << 23;
			p = mmap(NULL, reserve + mask, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
			if (p == MAP_FAILED)
				return KERN_NO_SPACE;
			uint8_t *aligned = (uint8_t *)(((uint64_t)p + mask) & ~mask);
			if (aligned > p)
				munmap(p, aligned - p);
			if (mask > (uint64_t)(aligned - p))
				munmap(aligned + reserve, mask - (aligned - p));
			p = aligned;
		}
		if ((a[5] & 7) != 3)
			mprotect(p, size, a[5] & 7);
		*addr = (uint64_t)p;
		return KERN_SUCCESS;
	}
	case 12: return munmap((void *)a[1], a[2]) == 0 ? KERN_SUCCESS : KERN_INVALID_ARGUMENT; // vm_deallocate
	case 14: return mprotect((void *)a[1], a[2], a[4] & 7) == 0 ? KERN_SUCCESS : KERN_INVALID_ARGUMENT; // vm_protect
	case 18: case 19: case 25: return KERN_SUCCESS; // port deallocate, mod_refs, destruct: names are not tracked yet
	case 89: { // mach_timebase_info: nanoseconds already
		uint32_t *info = (uint32_t *)a[0];
		info[0] = 1, info[1] = 1;
		return KERN_SUCCESS;
	}
	case 59: sched_yield(); return 0; // swtch_pri
	case 33: return semaphore_signal_name((uint32_t)a[0], 0); // semaphore_signal
	case 34: return semaphore_signal_name((uint32_t)a[0], 1); // semaphore_signal_all
	case 36: return semaphore_wait_name((uint32_t)a[0], -1); // semaphore_wait
	case 37: // semaphore_wait_signal(wait, signal)
		semaphore_signal_name((uint32_t)a[1], 0);
		return semaphore_wait_name((uint32_t)a[0], -1);
	case 38: // semaphore_timedwait(semaphore, seconds, nanoseconds)
		return semaphore_wait_name((uint32_t)a[0], (int64_t)(uint32_t)a[1] * 1000000000 + (uint32_t)a[2]);
	case 47: { // mach_msg2(data, options, bits and send size, remote and local, voucher and id, ...)
		uint32_t remote = (uint32_t)a[3];
		if (remote == 0x103 || remote == 0x203 || remote == 0x303 || remote == 0x403)
			return mach_kernel_message((void *)a[0], a[2], a[3], a[4], trace);
		if (trace)
			fprintf(stderr, "pdlinux:   message to port %x: no such destination yet\n", remote);
		return 0x10000003; // MACH_SEND_INVALID_DEST
	}
	default:
		fprintf(stderr, "pdlinux: Mach trap %ld not emulated yet\n", number);
		return KERN_FAILURE;
	}
}

static void on_sigsys(int sig, siginfo_t *si, void *ctx)
{
	ucontext_t *uc = ctx;
	greg_t *r = uc->uc_mcontext.gregs;
	long a[6] = { r[REG_RDI], r[REG_RSI], r[REG_RDX], r[REG_R10], r[REG_R8], r[REG_R9] };
	long nr = si->si_syscall;
	long cls = (unsigned long)nr >> DARWIN_CLASS_SHIFT, number = nr & 0xffffff;
	long ret;

	(void)sig;
	dispatch_selector = SYSCALL_DISPATCH_FILTER_ALLOW;
	if (trace)
		fprintf(stderr, "pdlinux: [%d] %s %ld (%lx, %lx, %lx, %lx, %lx, %lx) from %llx\n", (int)gettid(), cls == DARWIN_CLASS_MACH ? "trap" : "call",
		        number, a[0], a[1], a[2], a[3], a[4], a[5], (unsigned long long)r[REG_RIP]);
	if (cls == DARWIN_CLASS_UNIX) {
		// rdx is the second result: 0 unless the call sets it (pipe's write end, fork's child flag)
		r[REG_RDX] = 0;
		ret = unix_call(number, a, uc);
		if (trace)
			fprintf(stderr, "pdlinux: [%d]   -> %ld\n", (int)gettid(), ret);
	} else if (cls == DARWIN_CLASS_MACHDEP) {
		// 3 is thread_fast_set_cthread_self64: Darwin keeps a thread's TSD at %gs, Linux lets a thread set its own %gs base
		if (number == 3)
			ret = raw(SYS_arch_prctl, ARCH_SET_GS_CODE, a[0], 0, 0, 0, 0);
		else {
			fprintf(stderr, "pdlinux: machine-dependent call %ld not emulated yet\n", number);
			ret = -ENOSYS;
		}
		if (trace)
			fprintf(stderr, "pdlinux: [%d]   -> %ld\n", (int)gettid(), ret);
	} else if (cls == DARWIN_CLASS_MACH) {
		r[REG_RAX] = mach_call(number, a);
		if (trace && number == 15)
			fprintf(stderr, "pdlinux:   -> %llx, address %llx\n", (unsigned long long)r[REG_RAX], (unsigned long long)*(uint64_t *)a[1]);
		if (trace && number == 47) {
			const int32_t *m = (const int32_t *)a[0];
			fprintf(stderr, "pdlinux:   -> %llx, reply bits %x size %d remote %x local %x id %d: %d %d %d %d %d\n",
			        (unsigned long long)r[REG_RAX], m[0], m[1], m[2], m[3], m[5], m[8], m[9], m[10], m[11], m[12]);
		}
		dispatch_selector = SYSCALL_DISPATCH_FILTER_BLOCK;
		return;
	} else {
		// a Linux-numbered call from the program: it means what it says, the hello test makes those
		ret = raw(nr, a[0], a[1], a[2], a[3], a[4], a[5]);
		r[REG_RAX] = ret;
		dispatch_selector = SYSCALL_DISPATCH_FILTER_BLOCK;
		return;
	}
	set_result(uc, ret);
	dispatch_selector = SYSCALL_DISPATCH_FILTER_BLOCK;
}

// the handler returns through this, in the region dispatch always allows, so rt_sigreturn itself is not trapped
extern void pdlinux_restorer(void);
__asm__(".text\n"
        ".globl pdlinux_allowed_start, pdlinux_allowed_end, pdlinux_restorer\n"
        "pdlinux_allowed_start:\n"
        "pdlinux_restorer:\n"
        "  mov $15, %eax\n"
        "  syscall\n"
        "  hlt\n"
        "pdlinux_allowed_end:\n");

// the kernel's own sigaction layout: glibc's would put its own restorer outside the allowed region
struct kernel_sigaction {
	void (*handler)(int, siginfo_t *, void *);
	unsigned long flags;
	void (*restorer)(void);
	uint64_t mask;
};
#define SA_RESTORER_FLAG 0x04000000

// an address as the file it was mapped from and the offset in it, read from /proc/self/maps
static void describe(const char *what, unsigned long addr)
{
	char line[512];
	FILE *maps = fopen("/proc/self/maps", "r");

	if (maps == NULL)
		return;
	while (fgets(line, sizeof(line), maps)) {
		unsigned long lo, hi, off;
		char path[400] = "";
		if (sscanf(line, "%lx-%lx %*s %lx %*s %*s %399s", &lo, &hi, &off, path) >= 3 && addr >= lo && addr < hi) {
			const char *name = strrchr(path, '/');
			fprintf(stderr, "pdlinux:   %s %lx = %s+0x%lx\n", what, addr, name ? name + 1 : (path[0] ? path : "?"), addr - lo + off);
			break;
		}
	}
	fclose(maps);
}

// a crash in the program: where, the frame-pointer chain above it, then out with the signal's status
static void on_fault(int sig, siginfo_t *si, void *ctx)
{
	ucontext_t *uc = ctx;
	greg_t *r = uc->uc_mcontext.gregs;
	uint64_t *fp = (uint64_t *)r[REG_RBP];

	dispatch_selector = SYSCALL_DISPATCH_FILTER_ALLOW;
	fprintf(stderr, "pdlinux: signal %d, address %p\n", sig, si->si_addr);
	describe("rip", (unsigned long)r[REG_RIP]);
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
	trace = getenv("PDLINUX_TRACE") != NULL;
	// an exec from inside the trap handler hands this process a mask with SIGSYS blocked
	sigset_t sys;
	sigemptyset(&sys);
	sigaddset(&sys, SIGSYS);
	sigaddset(&sys, SIGSEGV);
	sigaddset(&sys, SIGILL);
	sigaddset(&sys, SIGBUS);
	sigprocmask(SIG_UNBLOCK, &sys, NULL);
	static char altstack[64 * 1024];
	stack_t ss = { .ss_sp = altstack, .ss_size = sizeof(altstack) };
	struct kernel_sigaction ksa = {
		.handler = on_sigsys,
		// NODEFER: a program's signal handler, run from inside the emulation, traps its own system calls here too
		.flags = SA_SIGINFO | SA_ONSTACK | SA_RESTORER_FLAG | SA_NODEFER,
		.restorer = pdlinux_restorer,
		.mask = 0,
	};

	if (sigaltstack(&ss, NULL) != 0)
		perror("pdlinux: sigaltstack");
	struct kernel_sigaction fault = ksa;
	fault.handler = on_fault;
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
}

// the last thing before entering the program: from here on its syscall instructions trap
void darwin_syscalls_block(void)
{
	dispatch_selector = SYSCALL_DISPATCH_FILTER_BLOCK;
}
