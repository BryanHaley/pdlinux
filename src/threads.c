// threads.c - Darwin's bsdthread calls on host threads: each one gets its own trap stack and dispatch selector
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#define _GNU_SOURCE
#include <errno.h>
#include <setjmp.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include "arch.h"
#include "kevent.h"
#include "threads.h"
#include "vmmap.h"

#ifndef PR_SET_SYSCALL_USER_DISPATCH
#define PR_SET_SYSCALL_USER_DISPATCH 59
#define PR_SYS_DISPATCH_ON 1
#endif
#define SELECTOR_BLOCK 1
// libpthread passes its own stack and pthread_t with this flag, as it always does now
#define PTHREAD_START_CUSTOM 0x01000000
#define REDZONE 128

extern __thread volatile char dispatch_selector;
extern char pdlinux_allowed_start[], pdlinux_allowed_end[];

// the thread port a thread sees from thread_self_trap: the main thread keeps 0x203, the rest carry their tid
__thread uint32_t thread_port = 0x203;

static uint64_t thread_start;
// from bsdthread_register's registration data: where in a pthread its TSD and its mach_thread_self copy live
static uint32_t tsd_offset, thread_self_offset;
#define PTHREAD_START_TSD_BASE_SET 0x10000000
#define ARCH_SET_GS 0x1001

// data is struct _pthread_registration_data: version, dispatch queue offset, main qos, then the 32-bit offsets
void darwin_bsdthread_register(uint64_t start, const void *data, uint64_t size)
{
	const uint8_t *d = data;

	thread_start = start;
	if (d && size >= 36) {
		tsd_offset = *(const uint32_t *)(d + 24);
		thread_self_offset = *(const uint32_t *)(d + 32);
	}
	// the packed layout puts the copied-out mutex policy at 44: mutexes on ulock, which become futexes here,
	// instead of the psynch calls and their kernel-kept sequence words
	if (d && size >= 48)
		*(uint32_t *)((uint8_t *)data + 44) = 0x100;
	// the port's offset counts from the TSD, by default TSD slot 3, _PTHREAD_TSD_SLOT_MACH_THREAD_SELF
	if (tsd_offset)
		thread_self_offset = tsd_offset + (thread_self_offset ? thread_self_offset : 3 * 8);
}

// ports are handed out at create time, as the kernel does, and a thread records its tid against its port once it runs
#define MAX_PORTS 65536
static _Atomic uint32_t next_port = 1, port_tid[MAX_PORTS];

// names shaped like Mach's: an index above the fixed task, thread, host and clock ports, then generation bits 03,
// which the unfair-lock encoding relies on (it flips the low bit to mark waiters)
static uint32_t new_port(void)
{
	return ((0x10 + atomic_fetch_add(&next_port, 1) % (MAX_PORTS - 0x10)) << 8) | 3;
}

uint32_t darwin_thread_port_tid(uint32_t port)
{
	if (port == 0x203)
		return (uint32_t)getpid();
	for (int i = 0; i < 1000 && !atomic_load(&port_tid[(port >> 8) % MAX_PORTS]); i++)
		usleep(100);
	return atomic_load(&port_tid[(port >> 8) % MAX_PORTS]);
}

// where a Darwin thread goes when it ends: back to the host thread's own frame, off the signal stack the call ran on, so the
// stacks can be given up and the host thread can return through libc, which frees its stack and thread data
static __thread sigjmp_buf leave_env;
static __thread int leave_ready;
static __thread uint64_t leave_stack, leave_size;
#ifndef PD_ARM64
static __thread void *trap_stack;
static __thread int trap_stack_static;
#endif

static void thread_leave(void)
{
	leave_ready = 0;
#ifdef PD_ARM64
	PD_THREAD_EXIT();
#else
	stack_t off = { .ss_flags = SS_DISABLE };

	sigaltstack(&off, NULL);
	if (trap_stack && !trap_stack_static)
		munmap(trap_stack, TRAP_STACK);
	trap_stack = NULL;
#endif
	if (leave_size)
		syscall(SYS_munmap, leave_stack, leave_size);
}

// the per-thread state syscall user dispatch needs: a stack for the trap handler and this thread's own selector
// whether sp is on this thread's trap stack, where the host delivers signals
int darwin_on_trap_stack(uint64_t sp)
{
	return trap_stack && sp >= (uint64_t)trap_stack && sp < (uint64_t)trap_stack + TRAP_STACK;
}

#ifndef PD_ARM64
// the main thread's signal stack is a static one of the same size
void darwin_set_trap_stack(void *base)
{
	trap_stack = base;
	trap_stack_static = 1;
}

void *darwin_trap_stack(void)
{
	return trap_stack;
}
#endif

int darwin_thread_trap_setup(void)
{
#ifdef PD_ARM64
	arch_init_thread();
	return 0;
#else
	stack_t ss = { .ss_size = TRAP_STACK };

	ss.ss_sp = mmap(NULL, TRAP_STACK, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (ss.ss_sp == MAP_FAILED)
		return -1;
	if (sigaltstack(&ss, NULL) != 0) {
		munmap(ss.ss_sp, TRAP_STACK);
		return -1;
	}
	trap_stack = ss.ss_sp;
	return prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_ON, (unsigned long)pdlinux_allowed_start,
	             (unsigned long)(pdlinux_allowed_end - pdlinux_allowed_start), &dispatch_selector);
#endif
}

// the registers a new Darwin thread starts with, loaded by the stub below in this order
struct entry {
	uint64_t rdi, rsi, rdx, rcx, r8, r9, rsp, rip;
#ifdef PD_ARM64
	uint64_t tp;
#endif
};
void pdlinux_enter_thread(const struct entry *e) __attribute__((noreturn));

void threads_set_entry_regs(ucontext_t *uc, const uint64_t *regs)
{
#ifdef PD_ARM64
	for (int i = 0; i < 6; i++)
		uc->uc_mcontext.regs[i] = regs[i];
	uc->uc_mcontext.sp = regs[6];
	uc->uc_mcontext.pc = regs[7];
	uc->uc_mcontext.regs[29] = 0;
#else
	greg_t *g = uc->uc_mcontext.gregs;
	g[REG_RDI] = regs[0], g[REG_RSI] = regs[1], g[REG_RDX] = regs[2], g[REG_RCX] = regs[3];
	g[REG_R8] = regs[4], g[REG_R9] = regs[5], g[REG_RSP] = regs[6], g[REG_RIP] = regs[7];
	g[REG_RBP] = 0;
#endif
}

#ifdef PD_ARM64
// x0 to x5, sp and pc from the entry record, TPIDR_EL0 to the thread's TSD base; x18 keeps the host's thread pointer
__asm__(".text\n"
        ".globl pdlinux_enter_thread\n"
        "pdlinux_enter_thread:\n"
        "  mov x9, x0\n"
        "  ldr x10, [x9, #0x38]\n"
        "  ldr x11, [x9, #0x40]\n"
        "  ldr x12, [x9, #0x30]\n"
        "  ldp x0, x1, [x9, #0x00]\n"
        "  ldp x2, x3, [x9, #0x10]\n"
        "  ldp x4, x5, [x9, #0x20]\n"
        "  mov sp, x12\n"
        "  mov x29, xzr\n"
        "  mov x30, xzr\n"
        "  msr tpidr_el0, x11\n"
        "  br x10\n");
#else
__asm__(".text\n"
        ".globl pdlinux_enter_thread\n"
        "pdlinux_enter_thread:\n"
        "  mov %rdi, %rax\n"
        "  mov 0x30(%rax), %rsp\n"
        "  mov 0x38(%rax), %r11\n"
        "  mov 0x08(%rax), %rsi\n"
        "  mov 0x10(%rax), %rdx\n"
        "  mov 0x18(%rax), %rcx\n"
        "  mov 0x20(%rax), %r8\n"
        "  mov 0x28(%rax), %r9\n"
        "  mov 0x00(%rax), %rdi\n"
        "  xor %ebp, %ebp\n"
        "  jmp *%r11\n");
#endif

struct start {
	uint64_t pthread, func, arg, stack, flags;
	uint32_t port;
};

static void set_thread_tsd(uint64_t base)
{
#ifdef PD_ARM64
	arch_set_tsd_base(base);
#else
	syscall(SYS_arch_prctl, ARCH_SET_GS, base);
#endif
}

// a host thread that becomes the Darwin one: registers as the kernel would set them, then libpthread's thread_start
static void *trampoline(void *p)
{
	struct start s = *(struct start *)p;
	uint32_t port = s.port;

	free(p);
	thread_port = port;
	atomic_store(&port_tid[(port >> 8) % MAX_PORTS], (uint32_t)gettid());
	if (darwin_thread_trap_setup() != 0)
		syscall(SYS_exit, 127);
	// as the kernel does: %gs at the thread's TSD, its port written into the pthread, and the flag saying so
	if (tsd_offset) {
		set_thread_tsd(s.pthread + tsd_offset);
		s.flags |= PTHREAD_START_TSD_BASE_SET;
	}
	struct entry e = { s.pthread, port, s.func, s.arg, s.stack, s.flags, s.stack - REDZONE, thread_start };
#ifdef PD_ARM64
	e.tp = pd_darwin_tp;
#endif
	if (sigsetjmp(leave_env, 1)) {
		thread_leave();
		return NULL;
	}
	leave_ready = 1;
	dispatch_selector = SELECTOR_BLOCK;
	pdlinux_enter_thread(&e);
	__builtin_unreachable();
}

// bsdthread_create(func, arg, stack, pthread, flags): returns the pthread_t
long darwin_bsdthread_create(uint64_t func, uint64_t arg, uint64_t stack, uint64_t pthread, uint64_t flags)
{
	pthread_attr_t attr;
	pthread_t host;
	struct start *s;

	if (!thread_start)
		return -EINVAL;
	if (!(flags & PTHREAD_START_CUSTOM))
		return -ENOTSUP; // the kernel-allocated stack form, libpthread no longer uses it
	s = malloc(sizeof(*s));
	if (!s)
		return -ENOMEM;
	*s = (struct start){ pthread, func, arg, stack, flags, new_port() };
	// the port is in the pthread before create returns, the parent may look at it straight away
	if (thread_self_offset)
		*(uint32_t *)(pthread + thread_self_offset) = s->port;
	pthread_attr_init(&attr);
	pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
	pthread_attr_setstacksize(&attr, 64 * 1024);
	// the host thread starts with every signal blocked, the Darwin side sets its own mask
	sigset_t all, old;
	sigfillset(&all);
	sigdelset(&all, SIGSYS);
	sigdelset(&all, SIGSEGV);
	sigdelset(&all, SIGILL);
	sigdelset(&all, SIGBUS);
	sigdelset(&all, SIGFPE);
	sigdelset(&all, SIGTRAP);
	pthread_sigmask(SIG_SETMASK, &all, &old);
	int r = pthread_create(&host, &attr, trampoline, s);
	pthread_sigmask(SIG_SETMASK, &old, NULL);
	pthread_attr_destroy(&attr);
	if (r != 0) {
		free(s);
		return -r;
	}
	return (long)pthread;
}

// bsdthread_terminate(stack, size, port, join semaphore): frees the stack the thread ran on, then ends it
long darwin_bsdthread_terminate(uint64_t stack, uint64_t size, uint32_t port, uint32_t sem,
                                int (*signal_semaphore)(uint32_t))
{
	(void)port;
	if (sem && signal_semaphore)
		signal_semaphore(sem);
	// the call runs in a signal handler on the thread's signal stack, and the Darwin stack is the one it interrupted: both
	// are given up from the host frame, after the jump
	leave_stack = stack, leave_size = size;
	if (leave_ready)
		siglongjmp(leave_env, 1);
	if (size)
		syscall(SYS_munmap, stack, size);
	syscall(SYS_exit, 0);
	__builtin_unreachable();
}

// the kernel workqueue libdispatch's global queues run on: requests start or wake workers, a returning worker
// parks until the next request and then re-enters start_wqthread with REUSE, or exits after a quiet spell
#define WQ_STACK (512 * 1024)
#define WQ_KEVENT_LIST_LEN 16
#define WQ_FLAG_THREAD_PRIO_QOS 0x00004000
#define WQ_FLAG_THREAD_OVERCOMMIT 0x00010000
#define WQ_FLAG_THREAD_REUSE 0x00020000
#define WQ_FLAG_THREAD_NEWSPI 0x00040000
#define WQ_FLAG_THREAD_TSD_BASE_SET 0x00200000
#define WQ_PENDING 256

static uint64_t wq_start, pthread_size = 0x2000;
static pthread_mutex_t wq_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t wq_cond = PTHREAD_COND_INITIALIZER;
#define WQ_FLAG_THREAD_KEVENT 0x00080000
#define WQ_FLAG_THREAD_WORKLOOP 0x00400000
#define WQ_MAX_EVENTS 16

// a request for one worker: plain, or a kevent worker with the events it delivers
struct request {
	uint32_t flags;
	int n;
	uint64_t wl; // a workloop worker's workloop
	struct kevent_qos_s ev[WQ_MAX_EVENTS];
};
static struct request pending[WQ_PENDING];
static int npending, nparked;

// this worker's pthread and stack, kept for a reuse
static __thread uint64_t wq_self, wq_stacklow, wq_wl;
static __thread uint32_t wq_cur_flags;

uint64_t darwin_workq_current_workloop(void)
{
	return wq_wl;
}

void darwin_workq_register(uint64_t wqthread, uint64_t pthsize)
{
	wq_start = wqthread;
	if (pthsize)
		pthread_size = (pthsize + 4095) & ~4095ull;
}

// pthread_priority_t to the start flags: the QoS class is the lowest bit set in 0x3fff00, overcommit is the top bit
static uint32_t wq_flags(uint64_t pp)
{
	uint32_t bits = (uint32_t)(pp >> 8) & 0x3fff, qos = bits ? (uint32_t)__builtin_ffs((int)bits) : 4;
	uint32_t f = WQ_FLAG_THREAD_NEWSPI | WQ_FLAG_THREAD_TSD_BASE_SET | WQ_FLAG_THREAD_PRIO_QOS | qos;

	if (pp & 0x80000000u)
		f |= WQ_FLAG_THREAD_OVERCOMMIT;
	return f;
}

// libdispatch's event manager is one thread: while a worker runs as it, no second one may be started for it
#define WQ_FLAG_MANAGER 0x00100000
static _Atomic int manager_busy;
static __thread int is_manager;

int darwin_workq_manager_busy(void)
{
	return atomic_load(&manager_busy);
}

// the registers a worker enters start_wqthread with; kevent workers find their events just below the pthread
static void wq_entry(struct entry *e, const struct request *r)
{
	uint64_t top = wq_self, list = 0;

	is_manager = (r->flags & WQ_FLAG_MANAGER) != 0;
	wq_wl = r->wl;
	wq_cur_flags = r->flags & ~WQ_FLAG_THREAD_REUSE;
	if (r->n > 0 || r->wl) {
		// room for a whole list, as the kernel leaves it: libdispatch writes the events it hands back there
		list = (wq_self - WQ_KEVENT_LIST_LEN * sizeof(struct kevent_qos_s)) & ~15ull;
		memcpy((void *)list, r->ev, (size_t)r->n * sizeof(struct kevent_qos_s));
		top = list;
		// a workloop worker finds the workloop id just below its event list
		if (r->wl) {
			*(uint64_t *)(list - 8) = r->wl;
			top = list - 16;
		}
	}
	*e = (struct entry){ wq_self, thread_port, wq_stacklow, list, r->flags, (uint64_t)r->n, (top - REDZONE) & ~15ull,
	                     wq_start };
}

static void *wq_worker(void *p)
{
	struct request r = *(struct request *)p;
	uint32_t port = new_port();
	struct entry e;

	free(p);
	atomic_store(&port_tid[(port >> 8) % MAX_PORTS], (uint32_t)gettid());
	long q = pd_mmap(NULL, WQ_STACK + pthread_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0, 0);
	if (q < 0 && q > -4096)
		return NULL;
	uint8_t *mem = (uint8_t *)q;
	thread_port = port;
	if (darwin_thread_trap_setup() != 0)
		syscall(SYS_exit, 127);
	wq_stacklow = (uint64_t)mem;
	wq_self = (uint64_t)mem + WQ_STACK;
	if (tsd_offset)
		set_thread_tsd(wq_self + tsd_offset);
	wq_entry(&e, &r);
#ifdef PD_ARM64
	e.tp = pd_darwin_tp;
#endif
	if (sigsetjmp(leave_env, 1)) {
		thread_leave();
		return NULL;
	}
	leave_ready = 1;
	dispatch_selector = SELECTOR_BLOCK;
	pdlinux_enter_thread(&e);
	return NULL;
}

static int wq_spawn(const struct request *r)
{
	pthread_attr_t attr;
	pthread_t host;
	sigset_t all, old;
	struct request *copy = malloc(sizeof(*copy));

	if (!copy)
		return ENOMEM;
	*copy = *r;
	pthread_attr_init(&attr);
	pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
	pthread_attr_setstacksize(&attr, 64 * 1024);
	sigfillset(&all);
	sigdelset(&all, SIGSYS);
	sigdelset(&all, SIGSEGV);
	sigdelset(&all, SIGILL);
	sigdelset(&all, SIGBUS);
	sigdelset(&all, SIGFPE);
	sigdelset(&all, SIGTRAP);
	pthread_sigmask(SIG_SETMASK, &all, &old);
	int ret = pthread_create(&host, &attr, wq_worker, copy);
	pthread_sigmask(SIG_SETMASK, &old, NULL);
	pthread_attr_destroy(&attr);
	if (ret)
		free(copy);
	return ret;
}

// a parked worker takes the request, or a new one starts for it
static int wq_submit(const struct request *r)
{
	pthread_mutex_lock(&wq_lock);
	if (nparked > npending && npending < WQ_PENDING) {
		pending[npending++] = *r;
		pthread_cond_broadcast(&wq_cond);
		pthread_mutex_unlock(&wq_lock);
		return 0;
	}
	pthread_mutex_unlock(&wq_lock);
	return wq_spawn(r);
}

// WQOPS_QUEUE_REQTHREADS(count, priority): parked workers take requests first, new ones start for the rest
long darwin_workq_request(int count, uint64_t pp)
{
	struct request r = { wq_flags(pp), 0, 0, { { 0 } } };

	if (!wq_start || count < 0)
		return count < 0 ? -EINVAL : 0;
	while (count-- > 0)
		if (wq_submit(&r) != 0)
			return -EAGAIN;
	return 0;
}

// the kevent engine's delivery: one kevent worker per batch, at the first event's priority
void darwin_workq_kevent(const struct kevent_qos_s *events, int n)
{
	struct request r;

	if (!wq_start || n <= 0)
		return;
	// an event whose priority carries the event-manager flag wakes libdispatch's manager, which keeps the timers
	if ((uint32_t)events[0].qos & 0x02000000u)
	{
		atomic_store(&manager_busy, 1);
		r.flags = WQ_FLAG_THREAD_NEWSPI | WQ_FLAG_THREAD_TSD_BASE_SET | WQ_FLAG_THREAD_KEVENT | WQ_FLAG_MANAGER;
	}
	else
		r.flags = wq_flags((uint64_t)(uint32_t)events[0].qos) | WQ_FLAG_THREAD_KEVENT;
	r.wl = 0;
	r.n = n > WQ_MAX_EVENTS ? WQ_MAX_EVENTS : n;
	memcpy(r.ev, events, (size_t)r.n * sizeof(*events));
	wq_submit(&r);
}

// a workloop's worker, with the events that are ready on it, possibly none
void darwin_workq_workloop(uint64_t id, const struct kevent_qos_s *events, int n, uint32_t qos)
{
	struct request r;

	if (!wq_start)
		return;
	r.flags = wq_flags((uint64_t)qos) | WQ_FLAG_THREAD_KEVENT | WQ_FLAG_THREAD_WORKLOOP;
	r.wl = id;
	r.n = n > WQ_MAX_EVENTS ? WQ_MAX_EVENTS : n;
	if (r.n)
		memcpy(r.ev, events, (size_t)r.n * sizeof(*events));
	wq_submit(&r);
}

// WQOPS_THREAD_RETURN: park until a new request; the registers are then set to re-enter start_wqthread and 1 is
// returned. A parked worker stays: libpthread keeps every worker's pthread on its thread list, so its memory must too
int darwin_workq_park(uint64_t *regs)
{
	struct request r;

	if (is_manager) {
		is_manager = 0;
		atomic_store(&manager_busy, 0);
		darwin_kevent_wake();
	}
	pthread_mutex_lock(&wq_lock);
	nparked++;
	while (!npending)
		pthread_cond_wait(&wq_cond, &wq_lock);
	r = pending[--npending];
	nparked--;
	pthread_mutex_unlock(&wq_lock);
	r.flags |= WQ_FLAG_THREAD_REUSE;
	struct entry e;
	wq_entry(&e, &r);
	memcpy(regs, &e, 8 * sizeof(uint64_t));
	return 1;
}

// a kevent worker whose handed-back changes failed: it stays bound and starts again with the errors as its events,
// as the kernel returns them instead of parking it
void darwin_workq_reenter(uint64_t *regs, const struct kevent_qos_s *events, int n)
{
	struct request r;
	struct entry e;

	r.flags = wq_cur_flags | WQ_FLAG_THREAD_REUSE;
	r.wl = wq_wl;
	r.n = n > WQ_MAX_EVENTS ? WQ_MAX_EVENTS : n;
	memcpy(r.ev, events, (size_t)r.n * sizeof(*events));
	wq_entry(&e, &r);
	memcpy(regs, &e, 8 * sizeof(uint64_t));
}

// a forked child: no workqueue threads came along, parked or pending
void darwin_workq_after_fork(void)
{
	pthread_mutex_init(&wq_lock, NULL);
	pthread_cond_init(&wq_cond, NULL);
	npending = nparked = 0;
}
