// sysinfo.c - sysctl, directory reads and file system statistics, translated to Darwin's layouts
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause

#define _GNU_SOURCE
#include <errno.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netpacket/packet.h>
#include <sys/socket.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <dirent.h>
#include <fcntl.h>
#include <time.h>
#include <stdlib.h>

#include "commpage.h"
#include "drm.h"
#include "machc.h"
#include "arch.h"
#include "sysinfo.h"

long uid_out(long uid);
long gid_out(long gid);

#define CTL_KERN 1
#define CTL_HW 6
#define KERN_OSTYPE 1
#define KERN_OSRELEASE 2
#define KERN_OSREV 3
#define KERN_VERSION 4
#define KERN_HOSTNAME 10
#define KERN_OSVERSION 65
#define HW_MACHINE 1
#define HW_MODEL 2
#define HW_NCPU 3
#define HW_PAGESIZE 7
#define HW_MEMSIZE 24
#define HW_AVAILCPU 25

enum kind { STR, I32, I64 };

struct value {
	enum kind kind;
	const char *s;
	int64_t i;
};

static char hostname[256];

// the values both forms of sysctl answer, by name; unknown names are ENOENT as on macOS
static int lookup(const char *name, struct value *v)
{
	long cpus = pdlinux_cpus();
	int64_t mem = (int64_t)sysconf(_SC_PHYS_PAGES) * sysconf(_SC_PAGESIZE);

	if (!strcmp(name, "kern.ostype"))
		*v = (struct value){ STR, "Darwin", 0 };
	else if (!strcmp(name, "kern.osrelease"))
		*v = (struct value){ STR, "25.5.0", 0 };
	else if (!strcmp(name, "kern.osrevision"))
		*v = (struct value){ I32, NULL, 199506 };
	else if (!strcmp(name, "kern.version"))
		*v = (struct value){ STR, "Darwin Kernel Version 25.5.0: pdlinux on Linux", 0 };
	else if (!strcmp(name, "kern.osversion"))
		*v = (struct value){ STR, "25F74", 0 };
	else if (!strcmp(name, "kern.hostname")) {
		gethostname(hostname, sizeof(hostname) - 1);
		*v = (struct value){ STR, hostname, 0 };
	} else if (!strcmp(name, "hw.machine"))
		#ifdef PD_ARM64
		*v = (struct value){ STR, "arm64", 0 };
#else
		*v = (struct value){ STR, "x86_64", 0 };
#endif
	else if (!strcmp(name, "hw.model"))
		*v = (struct value){ STR, "pdlinux", 0 };
	else if (!strcmp(name, "hw.ncpu") || !strcmp(name, "hw.availcpu") || !strcmp(name, "hw.logicalcpu") ||
	         !strcmp(name, "hw.physicalcpu") || !strcmp(name, "hw.activecpu") || !strcmp(name, "hw.logicalcpu_max") ||
	         !strcmp(name, "hw.physicalcpu_max"))
		*v = (struct value){ I32, NULL, cpus };
	else if (!strcmp(name, "hw.pagesize"))
		*v = (struct value){ I32, NULL, PD_PAGE_SIZE };
	else if (!strcmp(name, "hw.memsize"))
		*v = (struct value){ I64, NULL, mem };
	else if (!strncmp(name, "kern.pd_dri.", 12)) {
		int i = 0;
		const char *str = NULL;
		int r = pdlinux_drm_sysctl(name, &i, &str);

		if (r != 0)
			return r;
		*v = str ? (struct value){ STR, str, 0 } : (struct value){ I32, NULL, i };
	} else
		return -ENOENT;
	return 0;
}

static long copy_out(const struct value *v, void *oldp, size_t *oldlenp)
{
	char tmp[8];
	const void *src = tmp;
	size_t len;

	if (v->kind == STR) {
		src = v->s;
		len = strlen(v->s) + 1;
	} else if (v->kind == I32) {
		int32_t i = (int32_t)v->i;
		memcpy(tmp, &i, 4);
		len = 4;
	} else {
		memcpy(tmp, &v->i, 8);
		len = 8;
	}
	if (oldlenp == NULL)
		return 0;
	if (oldp == NULL) {
		*oldlenp = len;
		return 0;
	}
	if (*oldlenp < len)
		return -ENOMEM;
	memcpy(oldp, src, len);
	*oldlenp = len;
	return 0;
}

// kern.boottime: a struct timeval of when the host booted
static long boottime_out(void *oldp, size_t *oldlenp)
{
	struct timespec up, now;
	int64_t tv[2];

	clock_gettime(CLOCK_BOOTTIME, &up);
	clock_gettime(CLOCK_REALTIME, &now);
	tv[0] = now.tv_sec - up.tv_sec - (now.tv_nsec < up.tv_nsec);
	tv[1] = ((now.tv_nsec - up.tv_nsec + 1000000000L) % 1000000000L) / 1000;
	if (oldlenp == NULL)
		return 0;
	if (oldp == NULL) {
		*oldlenp = sizeof(tv);
		return 0;
	}
	if (*oldlenp < sizeof(tv))
		return -ENOMEM;
	memcpy(oldp, tv, sizeof(tv));
	*oldlenp = sizeof(tv);
	return 0;
}

long darwin_sysctlbyname(const char *name, size_t namelen, void *oldp, size_t *oldlenp, const void *newp)
{
	char buf[128];
	struct value v;

	if (namelen == 0 || namelen >= sizeof(buf))
		return -EINVAL;
	memcpy(buf, name, namelen);
	buf[namelen] = 0;
	if (newp != NULL)
		return -EPERM;
	if (!strcmp(buf, "kern.boottime"))
		return boottime_out(oldp, oldlenp);
	if (lookup(buf, &v) != 0) {
		if (getenv("PDLINUX_TRACE_SYSCTL"))
			fprintf(stderr, "pdlinux: sysctl %s not known\n", buf);
		return -ENOENT;
	}
	return copy_out(&v, oldp, oldlenp);
}


// sysctl net.route.0.0.iflist: the interfaces and their addresses as routing messages, which getifaddrs reads.
// Darwin's if_msghdr is 16 bytes and an if_data of 96, ifa_msghdr 20, sockaddrs padded to 4 after a length byte
static size_t put_sa(uint8_t *out, const void *sa, size_t len)
{
	size_t n = (len + 3) & ~(size_t)3;

	memset(out, 0, n ? n : 4);
	memcpy(out, sa, len);
	out[0] = (uint8_t)len;
	return n ? n : 4;
}

static uint32_t iff_in(unsigned f)
{
	uint32_t o = f & (IFF_UP | IFF_BROADCAST | IFF_LOOPBACK | IFF_POINTOPOINT | IFF_RUNNING);

	if (f & IFF_MULTICAST)
		o |= 0x8000;
	if (!(f & (IFF_BROADCAST | IFF_POINTOPOINT)) && !(f & IFF_LOOPBACK))
		o |= 0x800;
	return o;
}

static long net_iflist(void *oldp, size_t *oldlenp)
{
	struct ifaddrs *all, *a;
	size_t cap = 65536, used = 0;
	uint8_t *m = malloc(cap);

	if (!m || getifaddrs(&all) != 0) {
		free(m);
		return -ENOMEM;
	}
	for (a = all; a; a = a->ifa_next) {
		// one link entry per interface, taken from the packet-family one
		if (!a->ifa_addr || a->ifa_addr->sa_family != AF_PACKET)
			continue;
		struct sockaddr_ll *ll = (struct sockaddr_ll *)a->ifa_addr;
		size_t nlen = strlen(a->ifa_name), alen = ll->sll_halen;
		uint8_t dl[8 + 32];
		memset(dl, 0, sizeof(dl));
		dl[1] = 18;
		*(uint16_t *)(dl + 2) = (uint16_t)ll->sll_ifindex;
		dl[4] = ll->sll_hatype == 772 ? 24 : 6; // IFT_LOOP or IFT_ETHER
		dl[5] = (uint8_t)nlen;
		dl[6] = (uint8_t)alen;
		memcpy(dl + 8, a->ifa_name, nlen);
		memcpy(dl + 8 + nlen, ll->sll_addr, alen);
		if (used + 4096 > cap) {
			cap *= 2;
			m = realloc(m, cap);
			if (!m)
				return -ENOMEM;
		}
		uint8_t *h = m + used;
		memset(h, 0, 112);
		*(uint8_t *)(h + 2) = 5, *(uint8_t *)(h + 3) = 0xe;
		*(int32_t *)(h + 4) = 1 << 4; // RTA_IFP
		*(int32_t *)(h + 8) = (int32_t)iff_in(a->ifa_flags);
		*(uint16_t *)(h + 12) = (uint16_t)ll->sll_ifindex;
		h[16] = ll->sll_hatype == 772 ? 24 : 6; // ifi_type
		h[19] = (uint8_t)alen, h[20] = ll->sll_hatype == 772 ? 0 : 14; // ifi_addrlen, ifi_hdrlen
		*(uint32_t *)(h + 16 + 8) = 1500; // ifi_mtu
		*(uint32_t *)(h + 16 + 16) = 1000000000; // ifi_baudrate
		size_t n = 112 + put_sa(h + 112, dl, 8 + nlen + alen);
		*(uint16_t *)h = (uint16_t)n;
		used += n;
		for (struct ifaddrs *b = all; b; b = b->ifa_next) {
			if (strcmp(b->ifa_name, a->ifa_name) || !b->ifa_addr)
				continue;
			int fam = b->ifa_addr->sa_family;
			size_t sl = fam == AF_INET ? 16 : fam == AF_INET6 ? 28 : 0;
			if (!sl || !b->ifa_netmask)
				continue;
			if (used + 4096 > cap) {
				cap *= 2;
				m = realloc(m, cap);
				if (!m)
					return -ENOMEM;
			}
			h = m + used;
			memset(h, 0, 20);
			*(uint8_t *)(h + 2) = 5, *(uint8_t *)(h + 3) = 0xc;
			*(int32_t *)(h + 4) = (1 << 2) | (1 << 5) | (b->ifa_broadaddr && fam == AF_INET ? 1 << 6 : 0);
			*(uint16_t *)(h + 12) = (uint16_t)ll->sll_ifindex;
			n = 20;
			uint8_t sa[28];
			// netmask, address, broadcast in index order, family bytes set as Darwin's
			memset(sa, 0, sizeof(sa));
			memcpy(sa, b->ifa_netmask, sl);
			*(uint16_t *)sa = 0;
			sa[1] = (uint8_t)(fam == AF_INET ? 2 : 30);
			if (fam == AF_INET)
				memmove(sa + 4, (uint8_t *)b->ifa_netmask + 4, 4), memset(sa + 2, 0, 2);
			else
				memmove(sa + 8, (uint8_t *)b->ifa_netmask + 8, 16);
			n += put_sa(h + n, sa, sl);
			memset(sa, 0, sizeof(sa));
			memcpy(sa, b->ifa_addr, sl);
			sa[1] = (uint8_t)(fam == AF_INET ? 2 : 30);
			if (fam == AF_INET)
				memmove(sa + 4, (uint8_t *)b->ifa_addr + 4, 4), memset(sa + 2, 0, 2);
			else {
				memmove(sa + 8, (uint8_t *)b->ifa_addr + 8, 16);
				memmove(sa + 24, (uint8_t *)b->ifa_addr + 24, 4);
				*(uint32_t *)(sa + 4) = 0;
			}
			n += put_sa(h + n, sa, sl);
			if (b->ifa_broadaddr && fam == AF_INET) {
				memset(sa, 0, sizeof(sa));
				sa[1] = 2;
				memcpy(sa + 4, (uint8_t *)b->ifa_broadaddr + 4, 4);
				n += put_sa(h + n, sa, 16);
			}
			*(uint16_t *)h = (uint16_t)n;
			used += n;
		}
	}
	freeifaddrs(all);
	long r = 0;
	if (!oldp)
		*oldlenp = used;
	else if (*oldlenp < used)
		r = -ENOMEM;
	else {
		memcpy(oldp, m, used);
		*oldlenp = used;
	}
	free(m);
	return r;
}

static int iflist_reader(void)
{
	char cl[512];
	int f = open("/proc/self/cmdline", O_RDONLY);
	ssize_t n = f >= 0 ? read(f, cl, sizeof(cl) - 1) : 0;

	if (f >= 0)
		close(f);
	for (ssize_t i = 0; i + 5 < n; i++)
		if (!memcmp(cl + i, "mdnsd", 5))
			return 1;
	return 0;
}

long darwin_sysctl(const int *mib, unsigned count, void *oldp, size_t *oldlenp, const void *newp)
{
	static const struct { int a, b; const char *name; } table[] = {
		{ CTL_KERN, KERN_OSTYPE, "kern.ostype" }, { CTL_KERN, KERN_OSRELEASE, "kern.osrelease" },
		{ CTL_KERN, KERN_OSREV, "kern.osrevision" }, { CTL_KERN, KERN_VERSION, "kern.version" },
		{ CTL_KERN, KERN_HOSTNAME, "kern.hostname" }, { CTL_KERN, KERN_OSVERSION, "kern.osversion" },
		{ CTL_HW, HW_MACHINE, "hw.machine" }, { CTL_HW, HW_MODEL, "hw.model" }, { CTL_HW, HW_NCPU, "hw.ncpu" },
		{ CTL_HW, HW_PAGESIZE, "hw.pagesize" }, { CTL_HW, HW_MEMSIZE, "hw.memsize" },
		{ CTL_HW, HW_AVAILCPU, "hw.availcpu" },
	};
	struct value v;

	// only mDNSResponder reads the list so far: configd takes the same list for something it does not survive
	if (count == 6 && mib[0] == 4 && mib[1] == 17 && mib[4] == 3 && !iflist_reader())
		return -ENOENT;
	if (count == 6 && mib[0] == 4 && mib[1] == 17 && mib[4] == 3 && newp == NULL && oldlenp)
		return net_iflist(oldp, oldlenp);
	if (count == 2 && mib[0] == CTL_KERN && mib[1] == 21 && newp == NULL)
		return boottime_out(oldp, oldlenp);
	if (count != 2 || newp != NULL)
		return count == 2 ? -EPERM : -ENOENT;
	for (size_t i = 0; i < sizeof(table) / sizeof(table[0]); i++)
		if (table[i].a == mib[0] && table[i].b == mib[1] && lookup(table[i].name, &v) == 0)
			return copy_out(&v, oldp, oldlenp);
	return -ENOENT;
}

struct linux_dirent64 {
	uint64_t d_ino;
	int64_t d_off;
	uint16_t d_reclen;
	uint8_t d_type;
	char d_name[];
};

// Darwin's dirent with 64-bit inodes: ino, seekoff, reclen, namlen, type, then the name, records 8-aligned
int pdlinux_root_fd(int fd);
int pdlinux_leak_type(int fd, const char *name);

long darwin_getdirentries64(int fd, char *buf, size_t size, int64_t *basep)
{
	char tmp[16384];
	size_t want = size / 2 < sizeof(tmp) ? size / 2 : sizeof(tmp), out = 0;
	long pos = syscall(SYS_lseek, fd, 0, SEEK_CUR), n;

	if (basep)
		*basep = pos < 0 ? 0 : pos;
	int root = pdlinux_root_fd(fd);
	n = syscall(SYS_getdents64, fd, tmp, want);
	if (n < 0)
		return -errno;
	// the root's first read also names /Volumes, which is the state directory's
	if (root && pos == 0 && size > 64) {
		char *r = buf;
		memset(r, 0, 32);
		uint64_t ino = 0x7fffffff; // an entry with inode 0 is a deleted one
		memcpy(r, &ino, 8);
		uint16_t rl = 32, nl = 7;
		memcpy(r + 16, &rl, 2);
		memcpy(r + 18, &nl, 2);
		r[20] = 4;
		memcpy(r + 21, "Volumes", 7);
		out = 32;
	}
	for (long off = 0; off < n;) {
		struct linux_dirent64 *d = (struct linux_dirent64 *)(tmp + off);
		size_t namlen = strlen(d->d_name), reclen = (21 + namlen + 1 + 7) & ~(size_t)7;
		if (out + reclen > size) {
			// no room: the next read starts at this entry
			syscall(SYS_lseek, fd, off == 0 ? pos : ((struct linux_dirent64 *)(tmp + off))->d_off, SEEK_SET);
			break;
		}
		char *r = buf + out;
		memset(r, 0, reclen);
		memcpy(r, &d->d_ino, 8);
		memcpy(r + 8, &d->d_off, 8);
		uint16_t rl = (uint16_t)reclen, nl = (uint16_t)namlen;
		memcpy(r + 16, &rl, 2);
		memcpy(r + 18, &nl, 2);
		r[20] = (char)d->d_type;
		if (root && d->d_type == 10) { // a link to a host path is shown as what it leads to
			int t = pdlinux_leak_type(fd, d->d_name);
			if (t >= 0)
				r[20] = (char)t;
		}
		memcpy(r + 21, d->d_name, namlen);
		out += reclen;
		off += d->d_reclen;
	}
	return (long)out;
}

// Darwin's 64-bit statfs is 2168 bytes, filled from the Linux one; the type name is the closest Darwin one
static void fill_statfs(const struct statfs *s, char *out)
{
	uint32_t bsize = (uint32_t)s->f_bsize, zero = 0;
	int32_t iosize = (int32_t)s->f_bsize;
	uint64_t v[5] = { s->f_blocks, s->f_bfree, s->f_bavail, s->f_files, s->f_ffree };
	uint32_t owner = 0, type = 0, flags = 0;
	const char *name = s->f_type == 0xef53 ? "ext4" : s->f_type == 0x01021994 ? "tmpfs" : s->f_type == 0x9123683e ? "btrfs" : "linux";

	memset(out, 0, 2168);
	memcpy(out, &bsize, 4);
	memcpy(out + 4, &iosize, 4);
	memcpy(out + 8, v, 40);
	memcpy(out + 48, &s->f_fsid, 8);
	memcpy(out + 56, &owner, 4);
	memcpy(out + 60, &type, 4);
	memcpy(out + 64, &flags, 4);
	memcpy(out + 68, &zero, 4);
	strncpy(out + 72, name, 15);
	strcpy(out + 88, "/");
	strcpy(out + 1112, "pdlinux");
}

long darwin_statfs64(const char *path, int fd, void *out)
{
	struct statfs s;
	int r = path ? statfs(path, &s) : fstatfs(fd, &s);

	if (r != 0)
		return -errno;
	fill_statfs(&s, out);
	return 0;
}

// proc_info(PROC_INFO_CALL_PIDINFO, pid, PROC_PIDT_SHORTBSDINFO): struct proc_bsdshortinfo from /proc. pid, ppid,
// pgid, status, comm[16], flags, then uid, gid, ruid, rgid, svuid, svgid and a reserved word, 64 bytes
long darwin_proc_shortinfo(long pid, long (*pid_out)(long), void *buf, size_t size)
{
	char path[64], line[512];
	uint32_t info[16] = { 0 };
	FILE *f;

	if (size < 64)
		return -EINVAL;
	snprintf(path, sizeof(path), "/proc/%ld/stat", pid);
	if (!(f = fopen(path, "r")))
		return -ESRCH;
	if (!fgets(line, sizeof(line), f)) {
		fclose(f);
		return -ESRCH;
	}
	fclose(f);
	char *open = strchr(line, '('), *close = strrchr(line, ')');
	if (!open || !close)
		return -ESRCH;
	char state = 0;
	long ppid = 0, pgid = 0;
	sscanf(close + 2, "%c %ld %ld", &state, &ppid, &pgid);
	info[0] = (uint32_t)pid_out(pid);
	info[1] = (uint32_t)pid_out(ppid);
	info[2] = (uint32_t)pgid;
	// SIDL 1, SRUN 2, SSLEEP 3, SSTOP 4, SZOMB 5
	info[3] = state == 'R' ? 2 : state == 'T' ? 4 : state == 'Z' ? 5 : 3;
	size_t n = (size_t)(close - open - 1);
	if (n > 15)
		n = 15;
	memcpy(&info[4], open + 1, n);
	snprintf(path, sizeof(path), "/proc/%ld/status", pid);
	if ((f = fopen(path, "r"))) {
		while (fgets(line, sizeof(line), f)) {
			unsigned r, e, sv;
			if (sscanf(line, "Uid: %u %u %u", &r, &e, &sv) == 3)
				info[9] = (uint32_t)uid_out(e), info[11] = (uint32_t)uid_out(r), info[13] = (uint32_t)uid_out(sv);
			if (sscanf(line, "Gid: %u %u %u", &r, &e, &sv) == 3)
				info[10] = (uint32_t)gid_out(e), info[12] = (uint32_t)gid_out(r), info[14] = (uint32_t)gid_out(sv);
		}
		fclose(f);
	}
	memcpy(buf, info, 64);
	return 64;
}

// proc_info: the process list, and what Darwin's libproc reads about one process, from /proc. Only processes the
// broker knows are listed, so a pid here is a Darwin pid of this emulation
struct proc_stat {
	char comm[16], state;
	long ppid, pgrp, tty, tpgid, nice, threads;
	unsigned long long start, utime, stime, vsize, rss, minflt, majflt;
};

static int read_stat(long pid, struct proc_stat *p)
{
	char path[64], line[1024];
	FILE *f;

	memset(p, 0, sizeof(*p));
	snprintf(path, sizeof(path), "/proc/%ld/stat", pid);
	if (!(f = fopen(path, "r")))
		return -ESRCH;
	if (!fgets(line, sizeof(line), f)) {
		fclose(f);
		return -ESRCH;
	}
	fclose(f);
	char *open = strchr(line, '('), *close = strrchr(line, ')');
	if (!open || !close)
		return -ESRCH;
	size_t n = (size_t)(close - open - 1);
	memcpy(p->comm, open + 1, n > 15 ? 15 : n);
	long session, flags, cminflt, cutime, cstime, prio, itreal;
	unsigned long long u1;
	if (sscanf(close + 2, "%c %ld %ld %ld %ld %ld %ld %llu %ld %llu %llu %llu %llu %ld %ld %ld %ld %ld %ld %llu %llu %lld", &p->state,
	           &p->ppid, &p->pgrp, &session, &p->tty, &p->tpgid, &flags, &p->minflt, &cminflt, &p->majflt, &u1, &p->utime,
	           &p->stime, &cutime, &cstime, &prio, &p->nice, &p->threads, &itreal, &p->start, &p->vsize,
	           (long long *)&p->rss) < 21)
		return -ESRCH;
	p->rss *= 4096;
	return 0;
}

// the program a process runs as the Darwin side names it: the first argument of the loader that is no option, with
// the root taken off
static int program_path(long pid, char *out, size_t size)
{
	char path[64], cmd[4096];
	int fd, n;

	snprintf(path, sizeof(path), "/proc/%ld/cmdline", pid);
	if ((fd = open(path, O_RDONLY)) < 0)
		return -ESRCH;
	n = (int)read(fd, cmd, sizeof(cmd) - 1);
	close(fd);
	if (n <= 0)
		return -ESRCH;
	cmd[n] = 0;
	// the loader's options: --pid1, and after an exec --task N --argv0 NAME, then the program
	char *arg = cmd + strlen(cmd) + 1;
	while (arg < cmd + n && !strncmp(arg, "--", 2)) {
		int valued = !strcmp(arg, "--task") || !strcmp(arg, "--argv0");
		arg += strlen(arg) + 1;
		if (valued && arg < cmd + n)
			arg += strlen(arg) + 1;
	}
	if (arg >= cmd + n)
		return -ESRCH;
	const char *root = getenv("PDLINUX_ROOT");
	size_t rl = root ? strlen(root) : 0;
	if (rl && !strncmp(arg, root, rl) && (arg[rl] == '/' || arg[rl] == 0))
		arg += rl;
	snprintf(out, size, "%s", *arg ? arg : "/");
	return 0;
}

// whether a host process is a program of this emulation and not its broker or a wrapper around it
static int is_program(long pid)
{
	char path[64], cmd[4096];
	int fd, n;

	snprintf(path, sizeof(path), "/proc/%ld/cmdline", pid);
	if ((fd = open(path, O_RDONLY)) < 0)
		return 0;
	n = (int)read(fd, cmd, sizeof(cmd) - 1);
	close(fd);
	if (n <= 0)
		return 0;
	cmd[n] = 0;
	const char *base = strrchr(cmd, '/');
	if (strcmp(base ? base + 1 : cmd, "pdlinux") != 0)
		return 0;
	for (char *arg = cmd + strlen(cmd) + 1; arg < cmd + n; arg += strlen(arg) + 1)
		if (!strcmp(arg, "--machd"))
			return 0;
	return 1;
}

static void fill_bsdinfo(long pid, long (*pid_out)(long), const struct proc_stat *p, uint8_t *b)
{
	uint32_t *w = (uint32_t *)b;
	char path[1024], status[512];
	FILE *f;

	memset(b, 0, 136);
	// SIDL 1, SRUN 2, SSLEEP 3, SSTOP 4, SZOMB 5
	w[1] = p->state == 'R' ? 2 : p->state == 'T' ? 4 : p->state == 'Z' ? 5 : 3;
	w[3] = (uint32_t)pid_out(pid);
	w[4] = (uint32_t)pid_out(p->ppid);
	snprintf(path, sizeof(path), "/proc/%ld/status", pid);
	if ((f = fopen(path, "r"))) {
		while (fgets(status, sizeof(status), f)) {
			unsigned r, e, sv;
			if (sscanf(status, "Uid: %u %u %u", &r, &e, &sv) == 3)
				w[5] = (uint32_t)uid_out(e), w[7] = (uint32_t)uid_out(r), w[9] = (uint32_t)uid_out(sv);
			if (sscanf(status, "Gid: %u %u %u", &r, &e, &sv) == 3)
				w[6] = (uint32_t)gid_out(e), w[8] = (uint32_t)gid_out(r), w[10] = (uint32_t)gid_out(sv);
		}
		fclose(f);
	}
	const char *name = p->comm;
	if (program_path(pid, path, sizeof(path)) == 0) {
		const char *slash = strrchr(path, '/');
		name = slash ? slash + 1 : path;
	}
	strncpy((char *)b + 48, name, 15);       // pbi_comm
	strncpy((char *)b + 64, name, 31);       // pbi_name
	w[24] = 0;                               // pbi_nfiles
	w[25] = (uint32_t)p->pgrp;
	w[27] = (uint32_t)p->tty;
	w[28] = (uint32_t)p->tpgid;
	w[29] = (uint32_t)(int32_t)p->nice;
	uint64_t start_s = 0;
	struct timespec up;
	if (clock_gettime(CLOCK_BOOTTIME, &up) == 0) {
		struct timespec now;
		clock_gettime(CLOCK_REALTIME, &now);
		start_s = (uint64_t)now.tv_sec - (uint64_t)up.tv_sec + p->start / 100;
	}
	memcpy(b + 120, &start_s, 8);            // pbi_start_tvsec
}

static void fill_taskinfo(long pid, const struct proc_stat *p, uint8_t *b)
{
	uint64_t *q = (uint64_t *)b;
	int32_t *w = (int32_t *)(b + 48);
	(void)pid;

	memset(b, 0, 96);
	q[0] = p->vsize;
	q[1] = p->rss;
	q[2] = p->utime * 10000000ull;           // clock ticks are 10 ms
	q[3] = p->stime * 10000000ull;
	q[4] = q[2];
	q[5] = q[3];
	w[0] = 1;                                // TASK_POLICY default
	w[1] = (int32_t)(p->minflt + p->majflt);
	w[9] = (int32_t)p->threads;
	w[10] = p->state == 'R' ? 1 : 0;
	w[11] = 31;
}

long darwin_proc_info(long call, long pid, long flavor, long arg, void *buf, size_t size, long (*pid_in)(long),
                      long (*pid_out)(long))
{
	struct proc_stat p;

	(void)arg;
	if (call == 1) { // PROC_INFO_CALL_LISTPIDS: every live process
		uint32_t pairs[512];
		int n = machc_list_pids(pairs, 256);
		if (n < 0)
			return -EIO;
		if (!buf) {
			long count = 0;
			for (int i = 0; i < n; i++)
				count += is_program((long)pairs[2 * i + 1]) ? 4 : 0;
			return count;
		}
		long out = 0;
		for (int i = 0; i < n && (size_t)(out + 4) <= size; i++)
			if (is_program((long)pairs[2 * i + 1])) {
				memcpy((uint8_t *)buf + out, &pairs[2 * i], 4);
				out += 4;
			}
		return out;
	}
	if (call != 2)
		return -ENOTSUP;
	long lp = pid_in(pid);
	if (flavor == 13)
		return darwin_proc_shortinfo(lp, pid_out, buf, size);
	if (read_stat(lp, &p) != 0)
		return -ESRCH;
	switch (flavor) {
	case 2: // PROC_PIDTASKALLINFO
		if (size < 232)
			return -ENOMEM;
		fill_bsdinfo(lp, pid_out, &p, buf);
		fill_taskinfo(lp, &p, (uint8_t *)buf + 136);
		return 232;
	case 3: // PROC_PIDTBSDINFO
		if (size < 136)
			return -ENOMEM;
		fill_bsdinfo(lp, pid_out, &p, buf);
		return 136;
	case 4: // PROC_PIDTASKINFO
		if (size < 96)
			return -ENOMEM;
		fill_taskinfo(lp, &p, buf);
		return 96;
	case 6: { // PROC_PIDLISTTHREADS: the thread ids, as the host numbers them
		char path[64];
		DIR *d;
		long out = 0;
		snprintf(path, sizeof(path), "/proc/%ld/task", lp);
		if (!(d = opendir(path)))
			return -ESRCH;
		struct dirent *e;
		while ((e = readdir(d)))
			if (e->d_name[0] >= '0' && e->d_name[0] <= '9') {
				uint64_t tid = strtoull(e->d_name, NULL, 10);
				if (buf && (size_t)(out + 8) <= size)
					memcpy((uint8_t *)buf + out, &tid, 8);
				out += 8;
			}
		closedir(d);
		return buf && (size_t)out > size ? (long)size : out;
	}
	case 5: { // PROC_PIDTHREADINFO: the process's times for any of its threads
		struct proc_stat t = p;
		if (size < 104)
			return -ENOMEM;
		memset(buf, 0, 104);
		uint64_t *q = buf;
		q[0] = t.utime * 10000000ull;
		q[1] = t.stime * 10000000ull;
		int32_t *w = (int32_t *)((uint8_t *)buf + 16);
		w[1] = 1;
		w[2] = t.state == 'R' ? 1 : 3;           // TH_STATE_RUNNING, TH_STATE_WAITING
		w[6] = 31;
		w[7] = 31;
		w[8] = 63;
		return 104;
	}
	case 11: { // PROC_PIDPATHINFO
		char path[1024];
		if (program_path(lp, path, sizeof(path)) != 0)
			return -ESRCH;
		size_t n = strlen(path);
		if (n + 1 > size)
			return -ENOMEM;
		memcpy(buf, path, n + 1);
		return (long)n;
	}
	default:
		return -ENOTSUP;
	}
}
