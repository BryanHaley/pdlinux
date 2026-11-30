// foreign.c - task ports for other processes, their threads and the processor set, answered from /proc
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#include "darwin_syscalls.h"
#include "foreign.h"
#include "machc.h"
#include "threads.h"

struct msg_header {
	uint32_t bits, size, remote, local, voucher;
	int32_t id;
};

struct ndr_record {
	uint8_t mig_vers, if_vers, reserved1, mig_encoding, int_rep, char_rep, float_rep, reserved2;
};

static const struct ndr_record ndr = { 0, 0, 0, 0, 1, 0, 0, 0 };

#define SEND_ONCE 18
#define PORT_SEND 17
#define BITS_COMPLEX 0x80000000u
#define KERN_SUCCESS 0
#define KERN_INVALID_ADDRESS 1
#define KERN_PROTECTION_FAILURE 2
#define KERN_NO_SPACE 3
#define KERN_INVALID_ARGUMENT 4
#define KERN_FAILURE 5
#define KERN_RESOURCE_SHORTAGE 6
#define KERN_INVALID_NAME 15
#define MIG_BAD_ID (-303)

#ifdef PD_ARM64
#define CPU_TYPE 0x0100000c
#else
#define CPU_TYPE 0x01000007
#endif

// the objects behind the names: a task of a process, one of its threads, the processor set's control port
enum kind { FREE, TASK, THREAD };

struct object {
	enum kind kind;
	int lpid, tid, refs;
};

#define MAX_OBJECTS 8192
static struct object objects[MAX_OBJECTS];
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;

// names out of the way of the broker's (index 0x1000 up, generation 0f) and the thread ports (generation 03)
#define NAME_BASE 0xf00000u
#define NAME_GEN 0x07u

static uint32_t name_of(int i)
{
	return ((NAME_BASE + (uint32_t)i) << 8) | NAME_GEN;
}

static struct object *object_of(uint32_t name)
{
	uint32_t i = (name >> 8) - NAME_BASE;

	if ((name & 0xff) != NAME_GEN || (name >> 8) < NAME_BASE || i >= MAX_OBJECTS || objects[i].kind == FREE)
		return NULL;
	return &objects[i];
}

static int own_thread_port(uint32_t name);

int foreign_is_name(uint32_t name)
{
	return name == FOREIGN_PSET_NAME || name == FOREIGN_PSET_PRIV || object_of(name) != NULL;
}

// a send right for the object: one name per object, as in a Mach space, with a count of user references
static uint32_t object_right(enum kind kind, int lpid, int tid)
{
	int free_slot = -1;
	uint32_t name = 0;

	pthread_mutex_lock(&lock);
	for (int i = 0; i < MAX_OBJECTS; i++) {
		if (objects[i].kind == kind && objects[i].lpid == lpid && objects[i].tid == tid) {
			objects[i].refs++;
			name = name_of(i);
			break;
		}
		if (objects[i].kind == FREE && free_slot < 0)
			free_slot = i;
	}
	if (!name && free_slot >= 0) {
		objects[free_slot] = (struct object){ kind, lpid, tid, 1 };
		name = name_of(free_slot);
	}
	pthread_mutex_unlock(&lock);
	return name;
}

long foreign_mod_refs(uint32_t name, int32_t delta)
{
	if (name == FOREIGN_PSET_NAME || name == FOREIGN_PSET_PRIV)
		return KERN_SUCCESS;
	pthread_mutex_lock(&lock);
	struct object *o = object_of(name);
	long kr = KERN_SUCCESS;
	if (!o)
		kr = KERN_INVALID_NAME;
	else if (o->refs + delta < 0)
		kr = 17; // KERN_INVALID_RIGHT
	else if ((o->refs += delta) == 0)
		o->kind = FREE;
	pthread_mutex_unlock(&lock);
	return kr;
}

// whether this process may hold the task of a Linux process: its own user's, or any when it runs as root
static int may_inspect(int lpid)
{
	char path[64];
	struct stat st;

	snprintf(path, sizeof(path), "/proc/%d", lpid);
	if (stat(path, &st) != 0)
		return 0;
	return getuid() == 0 || st.st_uid == getuid();
}

long foreign_task_for_pid(long dpid, uint32_t *out)
{
	long lpid = dpid == 0 ? -1 : machc_pid_to_linux(dpid);

	if (lpid <= 0)
		return KERN_FAILURE;
	if (!may_inspect((int)lpid))
		return KERN_FAILURE;
	uint32_t name = lpid == getpid() ? 0x103 : object_right(TASK, (int)lpid, 0);
	if (!name)
		return KERN_RESOURCE_SHORTAGE;
	*out = name;
	return KERN_SUCCESS;
}

long foreign_pid_for_task(uint32_t name, int *dpid)
{
	struct object *o = object_of(name);

	if (!o || o->kind != TASK)
		return KERN_FAILURE;
	*dpid = (int)machc_pid_to_darwin(o->lpid);
	return KERN_SUCCESS;
}

// /proc/<pid>/stat and /proc/<pid>/task/<tid>/stat: the fields the Mach structures are made of
struct pstat {
	char state;
	unsigned long minflt, majflt, utime, stime, vsize;
	long nice, threads, rss;
	unsigned long long start;
};

static int read_pstat(int lpid, int tid, struct pstat *p)
{
	char path[96], line[1024];
	int fd, n;

	if (tid)
		snprintf(path, sizeof(path), "/proc/%d/task/%d/stat", lpid, tid);
	else
		snprintf(path, sizeof(path), "/proc/%d/stat", lpid);
	if ((fd = open(path, O_RDONLY | O_CLOEXEC)) < 0)
		return -1;
	n = (int)read(fd, line, sizeof(line) - 1);
	close(fd);
	if (n <= 0)
		return -1;
	line[n] = 0;
	char *close_paren = strrchr(line, ')');
	if (!close_paren)
		return -1;
	memset(p, 0, sizeof(*p));
	long ppid, pgrp, session, tty, tpgid, prio, itreal;
	unsigned long flags, cminflt, cmajflt;
	long cutime, cstime;
	if (sscanf(close_paren + 2, "%c %ld %ld %ld %ld %ld %lu %lu %lu %lu %lu %lu %lu %ld %ld %ld %ld %ld %ld %llu %lu %ld",
	           &p->state, &ppid, &pgrp, &session, &tty, &tpgid, &flags, &p->minflt, &cminflt, &p->majflt, &cmajflt,
	           &p->utime, &p->stime, &cutime, &cstime, &prio, &p->nice, &p->threads, &itreal, &p->start, &p->vsize,
	           &p->rss) < 22)
		return -1;
	return 0;
}

// voluntary and involuntary context switches from status
static unsigned long context_switches(int lpid, int tid)
{
	char path[96], line[256];
	unsigned long total = 0, v;
	FILE *f;

	if (tid)
		snprintf(path, sizeof(path), "/proc/%d/task/%d/status", lpid, tid);
	else
		snprintf(path, sizeof(path), "/proc/%d/status", lpid);
	if (!(f = fopen(path, "re")))
		return 0;
	while (fgets(line, sizeof(line), f))
		if (sscanf(line, "voluntary_ctxt_switches: %lu", &v) == 1 || sscanf(line, "nonvoluntary_ctxt_switches: %lu", &v) == 1)
			total += v;
	fclose(f);
	return total;
}

static long ticks_per_second(void)
{
	static long hz;

	if (!hz)
		hz = sysconf(_SC_CLK_TCK) > 0 ? sysconf(_SC_CLK_TCK) : 100;
	return hz;
}

// time_value_t from clock ticks
static void time_value(uint32_t *out, unsigned long ticks)
{
	long hz = ticks_per_second();

	out[0] = (uint32_t)(ticks / (unsigned long)hz);
	out[1] = (uint32_t)((ticks % (unsigned long)hz) * (1000000 / hz));
}

static uint64_t ticks_ns(unsigned long ticks)
{
	return (uint64_t)ticks * (1000000000ull / (uint64_t)ticks_per_second());
}

// TH_STATE_RUNNING 1, STOPPED 2, WAITING 3, UNINTERRUPTIBLE 4, HALTED 5
static int32_t run_state(char s)
{
	switch (s) {
	case 'R': return 1;
	case 'T': case 't': return 2;
	case 'D': return 4;
	case 'Z': case 'X': return 5;
	default: return 3;
	}
}

// the threads of a process, as host tids
static int list_tids(int lpid, int *tids, int max)
{
	char path[64];
	DIR *d;
	struct dirent *e;
	int n = 0;

	snprintf(path, sizeof(path), "/proc/%d/task", lpid);
	if (!(d = opendir(path)))
		return -1;
	while ((e = readdir(d)) && n < max)
		if (e->d_name[0] >= '0' && e->d_name[0] <= '9')
			tids[n++] = atoi(e->d_name);
	closedir(d);
	return n;
}

// replies, in the layout MIG gives them: packed to 4 bytes
static uint32_t reply_simple(void *buf, const struct msg_header *req, int32_t ret)
{
	struct __attribute__((packed)) {
		struct msg_header head;
		struct ndr_record ndr;
		int32_t ret;
	} *r = buf;
	uint32_t local = req->local;
	int32_t id = req->id;

	memset(r, 0, sizeof(*r));
	r->head.bits = SEND_ONCE << 8;
	r->head.size = sizeof(*r);
	r->head.local = local;
	r->head.id = id + 100;
	r->ndr = ndr;
	r->ret = ret;
	return 0;
}

// a reply of a return code, a count and that many words: task_info, thread_info
static uint32_t reply_info(void *buf, const struct msg_header *req, const void *info, uint32_t words)
{
	struct __attribute__((packed)) {
		struct msg_header head;
		struct ndr_record ndr;
		int32_t ret;
		uint32_t count;
		uint32_t info[64];
	} *r = buf;
	uint32_t local = req->local;
	int32_t id = req->id;

	memset(r, 0, sizeof(struct msg_header) + sizeof(struct ndr_record) + 8);
	r->head.bits = SEND_ONCE << 8;
	r->head.size = (uint32_t)(sizeof(struct msg_header) + sizeof(struct ndr_record) + 8 + 4 * words);
	r->head.local = local;
	r->head.id = id + 100;
	r->ndr = ndr;
	r->ret = KERN_SUCCESS;
	r->count = words;
	memcpy(r->info, info, 4 * (size_t)words);
	return 0;
}

// a reply of one out-of-line array of send rights and its count: task_threads, processor_set_tasks, host_processor_sets
static uint32_t reply_ports(void *buf, const struct msg_header *req, const uint32_t *names, uint32_t n)
{
	uint32_t *mem = mmap(NULL, n * 4 + 4, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (mem == MAP_FAILED)
		return reply_simple(buf, req, KERN_RESOURCE_SHORTAGE);
	memcpy(mem, names, n * 4);
	struct __attribute__((packed)) {
		struct msg_header head;
		uint32_t descriptors;
		uint64_t address;
		uint8_t deallocate, copy, disposition, type;
		uint32_t count;
		struct ndr_record ndr;
		uint32_t cnt;
	} *r = buf;
	uint32_t local = req->local;
	int32_t id = req->id;

	memset(r, 0, sizeof(*r));
	r->head.bits = BITS_COMPLEX | (SEND_ONCE << 8);
	r->head.size = sizeof(*r);
	r->head.local = local;
	r->head.id = id + 100;
	r->descriptors = 1;
	r->address = (uint64_t)mem;
	r->deallocate = 1, r->copy = 0, r->disposition = PORT_SEND, r->type = 2; // MACH_MSG_OOL_PORTS_DESCRIPTOR
	r->count = n;
	r->ndr = ndr;
	r->cnt = n;
	return 0;
}

static uint32_t reply_port(void *buf, const struct msg_header *req, uint32_t name)
{
	struct __attribute__((packed)) {
		struct msg_header head;
		uint32_t descriptors;
		uint32_t name, pad1;
		uint16_t pad2;
		uint8_t disposition, type;
	} *r = buf;
	uint32_t local = req->local;
	int32_t id = req->id;

	memset(r, 0, sizeof(*r));
	r->head.bits = BITS_COMPLEX | (SEND_ONCE << 8);
	r->head.size = sizeof(*r);
	r->head.local = local;
	r->head.id = id + 100;
	r->descriptors = 1;
	r->name = name;
	r->disposition = PORT_SEND;
	return 0;
}

// task_info flavors
static uint32_t task_info(void *buf, const struct msg_header *req, int lpid, int32_t flavor, uint32_t count)
{
	struct pstat p;
	uint32_t w[64];
	uint32_t n;
	long page = sysconf(_SC_PAGESIZE);

	if (read_pstat(lpid, 0, &p) != 0)
		return reply_simple(buf, req, 16); // KERN_INVALID_TASK: the process is gone
	memset(w, 0, sizeof(w));
	uint64_t vsize = p.vsize, rss = (uint64_t)p.rss * (uint64_t)page;
	switch (flavor) {
	case 5: // TASK_BASIC_INFO_64: suspend count, virtual and resident size, user and system time, policy
		w[0] = p.state == 'T' ? 1 : 0;
		memcpy(&w[1], &vsize, 8);
		memcpy(&w[3], &rss, 8);
		time_value(&w[5], p.utime);
		time_value(&w[7], p.stime);
		w[9] = 1; // POLICY_TIMESHARE
		n = 10;
		break;
	case 20: // MACH_TASK_BASIC_INFO: the sizes, the peak resident size, the times, policy, suspend count
		memcpy(&w[0], &vsize, 8);
		memcpy(&w[2], &rss, 8);
		memcpy(&w[4], &rss, 8);
		time_value(&w[6], p.utime);
		time_value(&w[8], p.stime);
		w[10] = 1;
		w[11] = p.state == 'T' ? 1 : 0;
		n = 12;
		break;
	case 3: // TASK_THREAD_TIMES_INFO: the live threads' user and system time
		time_value(&w[0], p.utime);
		time_value(&w[2], p.stime);
		n = 4;
		break;
	case 2: // TASK_EVENTS_INFO: faults, pageins, cow faults, messages sent and received, Mach and Unix calls, switches
		w[0] = (uint32_t)(p.minflt + p.majflt);
		w[1] = (uint32_t)p.majflt;
		w[7] = (uint32_t)context_switches(lpid, 0);
		n = 8;
		break;
	case 7: // TASK_KERNELMEMORY_INFO: no kernel allocations are counted per task
		n = 8;
		break;
	case 10: // TASK_SCHED_TIMESHARE_INFO: max, base and current priority, depressed, depress priority
		w[0] = 63, w[1] = 31, w[2] = (uint32_t)(31 - p.nice / 2);
		n = 5;
		break;
	case 21: { // TASK_POWER_INFO: user and system time in nanoseconds, then the wakeup counters
		uint64_t u = ticks_ns(p.utime), s = ticks_ns(p.stime);
		memcpy(&w[0], &u, 8);
		memcpy(&w[2], &s, 8);
		n = 12;
		break;
	}
	case 22: case 23: { // TASK_VM_INFO, TASK_VM_INFO_PURGEABLE: virtual size, regions, page size, resident sizes, footprint
		uint32_t pagesize = (uint32_t)page;
		memcpy(&w[0], &vsize, 8);
		w[3] = pagesize;
		memcpy(&w[4], &rss, 8);
		memcpy(&w[6], &rss, 8);
		memcpy(&w[12], &rss, 8); // internal
		memcpy(&w[36], &rss, 8); // phys_footprint
		n = 38;
		break;
	}
	default:
		return reply_simple(buf, req, KERN_INVALID_ARGUMENT);
	}
	if (count < n) {
		if (flavor == 22 || flavor == 23)
			n = count; // the shorter revisions of the vm info
		else
			return reply_simple(buf, req, 8); // KERN_NO_SPACE... as MIG_ARRAY_TOO_LARGE would be
	}
	return reply_info(buf, req, w, n);
}

static uint32_t thread_info(void *buf, const struct msg_header *req, const struct object *o, int32_t flavor, uint32_t count)
{
	struct pstat p;
	uint32_t w[16];
	uint32_t n;

	if (read_pstat(o->lpid, o->tid, &p) != 0)
		return reply_simple(buf, req, KERN_INVALID_ARGUMENT);
	memset(w, 0, sizeof(w));
	switch (flavor) {
	case 3: { // THREAD_BASIC_INFO: user and system time, cpu usage, policy, run state, flags, suspend count, sleep time
		time_value(&w[0], p.utime);
		time_value(&w[2], p.stime);
		// usage over the thread's life, in parts of TH_USAGE_SCALE (1000)
		struct timespec up;
		clock_gettime(CLOCK_BOOTTIME, &up);
		unsigned long long now = (unsigned long long)up.tv_sec * (unsigned long long)ticks_per_second(), age = now > p.start ? now - p.start : 1;
		unsigned long long usage = (p.utime + p.stime) * 1000ull / (age ? age : 1);
		w[4] = (uint32_t)(usage > 1000 ? 1000 : usage);
		w[5] = 1; // POLICY_TIMESHARE
		w[6] = (uint32_t)run_state(p.state);
		w[7] = 0;
		w[8] = p.state == 'T' ? 1 : 0;
		n = 10;
		break;
	}
	case 10: // THREAD_SCHED_TIMESHARE_INFO
		w[0] = 63, w[1] = 31, w[2] = (uint32_t)(31 - p.nice / 2);
		n = 5;
		break;
	case 4: { // THREAD_IDENTIFIER_INFO: thread id, the pthread pointer, the dispatch queue address
		uint64_t tid = (uint64_t)o->tid;
		memcpy(&w[0], &tid, 8);
		n = 6;
		break;
	}
	default:
		return reply_simple(buf, req, KERN_INVALID_ARGUMENT);
	}
	if (count < n)
		return reply_simple(buf, req, 8);
	return reply_info(buf, req, w, n);
}

// one line of /proc/<pid>/maps, with the resident and private pages smaps gives it
struct region {
	uint64_t start, end, offset;
	int prot, shared, anon;
	uint64_t rss, private_bytes, swap;
};

// the first region that ends above addr
static int find_region(int lpid, uint64_t addr, struct region *out)
{
	char path[64], line[512];
	FILE *f;
	int found = 0;

	snprintf(path, sizeof(path), "/proc/%d/smaps", lpid);
	if (!(f = fopen(path, "re")))
		return -1;
	while (fgets(line, sizeof(line), f)) {
		unsigned long long s, e, off, kb;
		char perms[8];
		int ino_pos = 0;
		if (sscanf(line, "%llx-%llx %7s %llx %*s %*s%n", &s, &e, perms, &off, &ino_pos) == 4) {
			if (found)
				break;
			if (e <= addr)
				continue;
			found = 1;
			memset(out, 0, sizeof(*out));
			out->start = s, out->end = e, out->offset = off;
			out->prot = (perms[0] == 'r' ? 1 : 0) | (perms[1] == 'w' ? 2 : 0) | (perms[2] == 'x' ? 4 : 0);
			out->shared = perms[3] == 's';
			const char *rest = line + ino_pos;
			while (*rest == ' ' || *rest == '\t')
				rest++;
			out->anon = *rest == '\n' || *rest == 0 || *rest == '[';
			continue;
		}
		if (!found)
			continue;
		if (sscanf(line, "Rss: %llu", &kb) == 1)
			out->rss = kb * 1024;
		else if (sscanf(line, "Private_Clean: %llu", &kb) == 1 || sscanf(line, "Private_Dirty: %llu", &kb) == 1)
			out->private_bytes += kb * 1024;
		else if (sscanf(line, "Swap: %llu", &kb) == 1)
			out->swap = kb * 1024;
	}
	fclose(f);
	return found ? 0 : -1;
}

// SM_COW 1, SM_PRIVATE 2, SM_EMPTY 3, SM_SHARED 4
static uint32_t share_mode(const struct region *r)
{
	if (r->shared)
		return 4;
	if (!r->rss)
		return 3;
	return r->anon ? 2 : 1;
}

// mach_vm_region(task, address, flavor, count): the region at or above address
static uint32_t vm_region(void *buf, const struct msg_header *req, int lpid, uint64_t addr, int32_t flavor, uint32_t count)
{
	struct region r;
	uint32_t w[16];
	uint32_t n;
	long page = sysconf(_SC_PAGESIZE);

	if (find_region(lpid, addr, &r) != 0)
		return reply_simple(buf, req, KERN_INVALID_ADDRESS);
	memset(w, 0, sizeof(w));
	switch (flavor) {
	case 9: // VM_REGION_BASIC_INFO_64: protection, max, inheritance, shared, reserved, offset, behavior, wired count
		w[0] = (uint32_t)r.prot, w[1] = 7, w[2] = r.shared ? 0 : 1; // VM_INHERIT_SHARE 0, COPY 1
		w[3] = (uint32_t)r.shared;
		memcpy(&w[5], &r.offset, 8);
		n = 9;
		break;
	case 12: { // VM_REGION_TOP_INFO: object id, references, private and shared resident pages, share mode
		uint32_t mode = share_mode(&r);
		w[0] = (uint32_t)(r.start >> 12);
		w[1] = 1;
		w[2] = (uint32_t)(r.private_bytes / (uint64_t)page);
		w[3] = (uint32_t)((r.rss - (r.rss < r.private_bytes ? r.rss : r.private_bytes)) / (uint64_t)page);
		w[4] = mode;
		n = 5;
		break;
	}
	case 10: // VM_REGION_EXTENDED_INFO: protection, tag, resident, shared-now-private, swapped, dirtied, refs, shadow, ...
		w[0] = (uint32_t)r.prot;
		w[2] = (uint32_t)(r.rss / (uint64_t)page);
		w[4] = (uint32_t)(r.swap / (uint64_t)page);
		w[6] = 1;
		w[7] = share_mode(&r) << 16; // shadow_depth 0, external_pager 0, share_mode in the third byte
		n = 10;
		break;
	default:
		return reply_simple(buf, req, KERN_INVALID_ARGUMENT);
	}
	if (count < n)
		return reply_simple(buf, req, KERN_INVALID_ARGUMENT);
	struct __attribute__((packed)) {
		struct msg_header head;
		uint32_t descriptors;
		uint32_t name, pad1;
		uint16_t pad2;
		uint8_t disposition, type;
		struct ndr_record ndr;
		uint64_t address, size;
		uint32_t count;
		uint32_t info[10]; // VM_REGION_INFO_MAX: the reply is no larger than MIG made the buffer
	} *rep = buf;
	uint32_t local = req->local;
	int32_t id = req->id;

	memset(rep, 0, sizeof(*rep));
	rep->head.bits = BITS_COMPLEX | (SEND_ONCE << 8);
	rep->head.size = (uint32_t)(offsetof(typeof(*rep), info) + 4 * n);
	rep->head.local = local;
	rep->head.id = id + 100;
	rep->descriptors = 1;
	rep->name = 0; // no object name port
	rep->disposition = PORT_SEND;
	rep->ndr = ndr;
	rep->address = r.start;
	rep->size = r.end - r.start;
	rep->count = n;
	memcpy(rep->info, w, 4 * n);
	return 0;
}

// mach_vm_region_recurse(task, address, depth, count): the same regions, there are no submaps under them
static uint32_t vm_region_recurse(void *buf, const struct msg_header *req, int lpid, uint64_t addr, uint32_t count)
{
	struct region r;
	uint32_t w[19];
	long page = sysconf(_SC_PAGESIZE);

	if (find_region(lpid, addr, &r) != 0)
		return reply_simple(buf, req, KERN_INVALID_ADDRESS);
	memset(w, 0, sizeof(w));
	// VM_REGION_SUBMAP_INFO_64: protection, max, inheritance, offset, tag, resident, shared-now-private, swapped,
	// dirtied, refs, shadow depth with pager and share mode, submap, behavior, object id, wired, reusable, full id
	w[0] = (uint32_t)r.prot, w[1] = 7, w[2] = r.shared ? 0 : 1;
	memcpy(&w[3], &r.offset, 8);
	w[6] = (uint32_t)(r.rss / (uint64_t)page);
	w[8] = (uint32_t)(r.swap / (uint64_t)page);
	w[10] = 1;
	w[11] = share_mode(&r) << 24;
	w[14] = (uint32_t)(r.start >> 12);
	uint32_t n = 19;
	if (count < n) {
		if (count < 16)
			return reply_simple(buf, req, KERN_INVALID_ARGUMENT);
		n = count; // the short form without the reusable count and the full object id
	}
	struct __attribute__((packed)) {
		struct msg_header head;
		struct ndr_record ndr;
		int32_t ret;
		uint64_t address, size;
		uint32_t depth, count;
		uint32_t info[19];
	} *rep = buf;
	uint32_t local = req->local;
	int32_t id = req->id;

	memset(rep, 0, sizeof(*rep));
	rep->head.bits = SEND_ONCE << 8;
	rep->head.size = (uint32_t)(offsetof(typeof(*rep), info) + 4 * n);
	rep->head.local = local;
	rep->head.id = id + 100;
	rep->ndr = ndr;
	rep->address = r.start;
	rep->size = r.end - r.start;
	rep->depth = 0;
	rep->count = n;
	memcpy(rep->info, w, 4 * n);
	return 0;
}

// memory of another process: process_vm_readv, else /proc/<pid>/mem; both need the host's ptrace permission
static long read_memory(int lpid, uint64_t addr, void *out, size_t size)
{
	struct iovec local = { out, size }, remote = { (void *)addr, size };
	ssize_t n = process_vm_readv(lpid, &local, 1, &remote, 1, 0);

	if (n == (ssize_t)size)
		return KERN_SUCCESS;
	char path[64];
	snprintf(path, sizeof(path), "/proc/%d/mem", lpid);
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return errno == EACCES || errno == EPERM ? KERN_PROTECTION_FAILURE : KERN_INVALID_ADDRESS;
	n = pread(fd, out, size, (off_t)addr);
	close(fd);
	return n == (ssize_t)size ? KERN_SUCCESS : KERN_INVALID_ADDRESS;
}

static long write_memory(int lpid, uint64_t addr, const void *in, size_t size)
{
	struct iovec local = { (void *)in, size }, remote = { (void *)addr, size };
	ssize_t n = process_vm_writev(lpid, &local, 1, &remote, 1, 0);

	if (n == (ssize_t)size)
		return KERN_SUCCESS;
	char path[64];
	snprintf(path, sizeof(path), "/proc/%d/mem", lpid);
	int fd = open(path, O_WRONLY | O_CLOEXEC);
	if (fd < 0)
		return errno == EACCES || errno == EPERM ? KERN_PROTECTION_FAILURE : KERN_INVALID_ADDRESS;
	n = pwrite(fd, in, size, (off_t)addr);
	close(fd);
	return n == (ssize_t)size ? KERN_SUCCESS : KERN_INVALID_ADDRESS;
}

// every program of this emulation the caller may inspect, as Linux pids
static int list_programs(int *out, int max)
{
	uint32_t pairs[2048];
	int n = machc_list_pids(pairs, 1024), k = 0;

	for (int i = 0; i < n && k < max; i++) {
		int lpid = (int)pairs[2 * i + 1];
		if (lpid > 0 && may_inspect(lpid))
			out[k++] = lpid;
	}
	return n < 0 ? -1 : k;
}

static uint32_t task_threads(void *buf, const struct msg_header *req, int lpid)
{
	int tids[1024];
	uint32_t names[1024];
	int n = list_tids(lpid, tids, 1024);

	if (n < 0)
		return reply_simple(buf, req, 16);
	for (int i = 0; i < n; i++)
		names[i] = object_right(THREAD, lpid, tids[i]);
	return reply_ports(buf, req, names, (uint32_t)n);
}

uint32_t foreign_message(void *buf, uint32_t remote, uint32_t local, int32_t id)
{
	struct msg_header req = { 0, 0, remote, local, 0, id };
	const uint8_t *body = (const uint8_t *)buf + sizeof(struct msg_header) + sizeof(struct ndr_record);
	struct object *o = object_of(remote);
	int lpid = remote == 0x103 ? (int)getpid() : o ? o->lpid : 0;
	int32_t i0, i1;
	uint32_t u0, u1;
	uint64_t a0, a1, a2;

	memcpy(&i0, body, 4);
	memcpy(&i1, body + 4, 4);
	switch (id) {
	case 419: { // host_processor_sets(host): the one processor set's name port
		uint32_t pset = FOREIGN_PSET_NAME;
		return reply_ports(buf, &req, &pset, 1);
	}
	case 420: // host_processor_set_priv(host, set name): its control port
		return reply_port(buf, &req, FOREIGN_PSET_PRIV);
	case 4005: case 4010: { // processor_set_tasks(set), processor_set_tasks_with_flavor(set, flavor)
		int pids[1024];
		uint32_t names[1024];
		int n = list_programs(pids, 1024), k = 0;
		if (n < 0)
			return reply_simple(buf, &req, KERN_FAILURE);
		for (int i = 0; i < n; i++)
			if ((names[k] = pids[i] == getpid() ? 0x103 : object_right(TASK, pids[i], 0)))
				k++;
		return reply_ports(buf, &req, names, (uint32_t)k);
	}
	case 4006: { // processor_set_threads(set): every thread of those tasks
		int pids[1024], tids[1024];
		uint32_t *names = malloc(65536 * 4);
		int n = list_programs(pids, 1024), k = 0;
		if (n < 0 || !names) {
			free(names);
			return reply_simple(buf, &req, KERN_FAILURE);
		}
		for (int i = 0; i < n; i++) {
			int t = list_tids(pids[i], tids, 1024);
			for (int j = 0; j < t && k < 65536; j++)
				if ((names[k] = object_right(THREAD, pids[i], tids[j])))
					k++;
		}
		uint32_t r = reply_ports(buf, &req, names, (uint32_t)k);
		free(names);
		return r;
	}
	case 3405: // task_info(task, flavor, count)
		memcpy(&u0, body + 4, 4);
		return task_info(buf, &req, lpid, i0, u0);
	case 3402: // task_threads(task)
		return task_threads(buf, &req, lpid);
	case 3612: // thread_info(thread, flavor, count)
		if (own_thread_port(remote)) {
			struct object self = { THREAD, (int)getpid(), (int)darwin_thread_port_tid(remote), 1 };
			memcpy(&u0, body + 4, 4);
			return thread_info(buf, &req, &self, i0, u0);
		}
		if (!o || o->kind != THREAD)
			return reply_simple(buf, &req, KERN_INVALID_ARGUMENT);
		memcpy(&u0, body + 4, 4);
		return thread_info(buf, &req, o, i0, u0);
	case 4816: // mach_vm_region(task, address, flavor, count)
		memcpy(&a0, body, 8);
		memcpy(&i1, body + 8, 4);
		memcpy(&u1, body + 12, 4);
		return vm_region(buf, &req, lpid, a0, i1, u1);
	case 4815: // mach_vm_region_recurse(task, address, depth, count)
		memcpy(&a0, body, 8);
		memcpy(&u1, body + 12, 4);
		return vm_region_recurse(buf, &req, lpid, a0, u1);
	case 4804: { // mach_vm_read(task, address, size): the bytes out of line
		memcpy(&a0, body, 8);
		memcpy(&a1, body + 8, 8);
		if (a1 > (1ull << 30))
			return reply_simple(buf, &req, KERN_INVALID_ARGUMENT);
		void *mem = mmap(NULL, a1 ? a1 : 1, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		if (mem == MAP_FAILED)
			return reply_simple(buf, &req, KERN_RESOURCE_SHORTAGE);
		long kr = read_memory(lpid, a0, mem, a1);
		if (kr != KERN_SUCCESS) {
			munmap(mem, a1 ? a1 : 1);
			return reply_simple(buf, &req, (int32_t)kr);
		}
		struct __attribute__((packed)) {
			struct msg_header head;
			uint32_t descriptors;
			uint64_t address;
			uint8_t deallocate, copy, pad, type;
			uint32_t size;
			struct ndr_record ndr;
			uint32_t count;
		} *r = buf;
		memset(r, 0, sizeof(*r));
		r->head.bits = BITS_COMPLEX | (SEND_ONCE << 8);
		r->head.size = sizeof(*r);
		r->head.local = local;
		r->head.id = id + 100;
		r->descriptors = 1;
		r->address = (uint64_t)mem;
		r->deallocate = 1, r->copy = 1, r->type = 1; // MACH_MSG_VIRTUAL_COPY, MACH_MSG_OOL_DESCRIPTOR
		r->size = (uint32_t)a1;
		r->ndr = ndr;
		r->count = (uint32_t)a1;
		return 0;
	}
	case 4808: { // mach_vm_read_overwrite(task, address, size, data): into the caller's buffer, the size back
		memcpy(&a0, body, 8);
		memcpy(&a1, body + 8, 8);
		memcpy(&a2, body + 16, 8);
		long kr = read_memory(lpid, a0, (void *)a2, a1);
		if (kr != KERN_SUCCESS)
			return reply_simple(buf, &req, (int32_t)kr);
		struct __attribute__((packed)) {
			struct msg_header head;
			struct ndr_record ndr;
			int32_t ret;
			uint64_t size;
		} *r = buf;
		memset(r, 0, sizeof(*r));
		r->head.bits = SEND_ONCE << 8;
		r->head.size = sizeof(*r);
		r->head.local = local;
		r->head.id = id + 100;
		r->ndr = ndr;
		r->size = a1;
		return 0;
	}
	case 4806: { // mach_vm_write(task, address, data, count): the data arrives out of line
		const uint8_t *b = (const uint8_t *)buf + sizeof(struct msg_header) + 4;
		uint64_t data;
		uint32_t size;
		memcpy(&data, b, 8);
		memcpy(&size, b + 12, 4);
		memcpy(&a0, b + 16 + sizeof(struct ndr_record), 8);
		return reply_simple(buf, &req, (int32_t)write_memory(lpid, a0, (const void *)data, size));
	}
	case 3421: // task_policy_get: no task policy state is kept
		return reply_simple(buf, &req, KERN_INVALID_ARGUMENT);
	case 3235: // mach_port_space_basic_info: the names live in the broker, not counted per task here
	case 4009: // processor_set_info
	default:
		return reply_simple(buf, &req, MIG_BAD_ID);
	}
}

// the process's own thread ports: 0x203 for the main thread, generation 03 above the fixed ports for the rest
static int own_thread_port(uint32_t name)
{
	return name == 0x203 || ((name & 0xff) == 3 && (name >> 8) >= 0x10 && (name >> 8) < NAME_BASE);
}

int foreign_handles(uint32_t remote, int32_t id)
{
	if (remote == FOREIGN_PSET_NAME || remote == FOREIGN_PSET_PRIV)
		return 1;
	if (remote == 0x303)
		return id == 419 || id == 420;
	if (remote == 0x103) // the own task: what mach_kernel.c does not answer itself
		return id == 3405 || id == 4816 || id == 4815 || id == 4804 || id == 4808 || id == 4806 || id == 3421 || id == 3235;
	if (own_thread_port(remote))
		return id == 3612;
	return object_of(remote) != NULL;
}

// sysctl sysctl.proc_cputype: the cpu type of a process, by pid
long foreign_proc_cputype(long dpid, void *oldp, size_t *oldlenp)
{
	long lpid = machc_pid_to_linux(dpid);
	int32_t type = CPU_TYPE;

	if (lpid <= 0)
		return -ESRCH;
	if (oldp) {
		if (*oldlenp < 4)
			return -ENOMEM;
		memcpy(oldp, &type, 4);
	}
	*oldlenp = 4;
	return 0;
}
