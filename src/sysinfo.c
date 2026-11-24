// sysinfo.c - sysctl, directory reads and file system statistics, translated to Darwin's layouts
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause

#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "commpage.h"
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
		*v = (struct value){ STR, "x86_64", 0 };
	else if (!strcmp(name, "hw.model"))
		*v = (struct value){ STR, "pdlinux", 0 };
	else if (!strcmp(name, "hw.ncpu") || !strcmp(name, "hw.availcpu") || !strcmp(name, "hw.logicalcpu") ||
	         !strcmp(name, "hw.physicalcpu") || !strcmp(name, "hw.activecpu") || !strcmp(name, "hw.logicalcpu_max") ||
	         !strcmp(name, "hw.physicalcpu_max"))
		*v = (struct value){ I32, NULL, cpus };
	else if (!strcmp(name, "hw.pagesize"))
		*v = (struct value){ I32, NULL, 4096 };
	else if (!strcmp(name, "hw.memsize"))
		*v = (struct value){ I64, NULL, mem };
	else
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
	if (lookup(buf, &v) != 0)
		return -ENOENT;
	return copy_out(&v, oldp, oldlenp);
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
long darwin_getdirentries64(int fd, char *buf, size_t size, int64_t *basep)
{
	char tmp[16384];
	size_t want = size / 2 < sizeof(tmp) ? size / 2 : sizeof(tmp), out = 0;
	long pos = syscall(SYS_lseek, fd, 0, SEEK_CUR), n;

	if (basep)
		*basep = pos < 0 ? 0 : pos;
	n = syscall(SYS_getdents64, fd, tmp, want);
	if (n < 0)
		return -errno;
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
