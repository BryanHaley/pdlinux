// sysinfo.c - sysctl, directory reads and file system statistics, translated to Darwin's layouts
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#define _GNU_SOURCE
#include <errno.h>
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netpacket/packet.h>
#include <sys/socket.h>
#include <stddef.h>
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
#include "foreign.h"
#include "darwin_syscalls.h"

long uid_out(long uid);
long gid_out(long gid);

#define CTL_KERN 1
#define CTL_HW 6
#define PROC_CPUTYPE_OID 0x7000 // an OID_AUTO number, as the kernel would hand out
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
// the host CPU's top clock in Hz, from cpufreq or else /proc/cpuinfo, 0 when neither says
static int64_t cpu_hz(void)
{
	long long khz = 0;
	double mhz = 0;
	char line[256];
	FILE *f = fopen("/sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq", "r");

	if (f) {
		if (fscanf(f, "%lld", &khz) != 1)
			khz = 0;
		fclose(f);
	}
	if (khz > 0)
		return (int64_t)khz * 1000;
	f = fopen("/proc/cpuinfo", "r");
	while (f && fgets(line, sizeof(line), f))
		if (sscanf(line, "cpu MHz : %lf", &mhz) == 1)
			break;
	if (f)
		fclose(f);
	return (int64_t)(mhz * 1000000);
}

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
	else if (!strcmp(name, "kern.argmax"))
		*v = (struct value){ I32, NULL, 1024 * 1024 };
	else if (!strcmp(name, "kern.osproductversion"))
		*v = (struct value){ STR, "26.5", 0 };
	else if (!strcmp(name, "kern.osproductversionextra"))
		*v = (struct value){ STR, "", 0 };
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
	else if (!strcmp(name, "hw.nperflevels") || !strcmp(name, "hw.packages") || !strcmp(name, "hw.optional.floatingpoint"))
		*v = (struct value){ I32, NULL, 1 };
	else if (!strcmp(name, "hw.perflevel0.physicalcpu") || !strcmp(name, "hw.perflevel0.logicalcpu") ||
	         !strcmp(name, "hw.perflevel0.physicalcpu_max") || !strcmp(name, "hw.perflevel0.logicalcpu_max"))
		*v = (struct value){ I32, NULL, cpus };
	else if (!strcmp(name, "hw.byteorder"))
		*v = (struct value){ I32, NULL, 1234 };
	else if (!strcmp(name, "kern.maxproc") || !strcmp(name, "kern.maxprocperuid"))
		*v = (struct value){ I32, NULL, 8000 };
	else if (!strcmp(name, "kern.maxfiles") || !strcmp(name, "kern.maxfilesperproc"))
		*v = (struct value){ I32, NULL, 245760 };
#ifdef PD_ARM64
	else if (!strcmp(name, "hw.optional.arm64") || !strcmp(name, "hw.optional.neon") || !strcmp(name, "hw.optional.AdvSIMD") ||
	         !strcmp(name, "hw.optional.armv8_crc32") || !strcmp(name, "hw.optional.arm.FEAT_FP16"))
		*v = (struct value){ I32, NULL, 1 };
	else if (!strcmp(name, "hw.cputype"))
		*v = (struct value){ I32, NULL, 0x0100000c };
	else if (!strcmp(name, "hw.cpusubtype"))
		*v = (struct value){ I32, NULL, 2 };
	else if (!strcmp(name, "hw.cachelinesize"))
		*v = (struct value){ I64, NULL, 128 };
	else if (!strcmp(name, "hw.l1icachesize"))
		*v = (struct value){ I64, NULL, 131072 };
	else if (!strcmp(name, "hw.l1dcachesize"))
		*v = (struct value){ I64, NULL, 65536 };
	else if (!strcmp(name, "hw.l2cachesize"))
		*v = (struct value){ I64, NULL, 4194304 };
#else
	else if (!strcmp(name, "hw.optional.x86_64") || !strcmp(name, "hw.optional.sse4_2"))
		*v = (struct value){ I32, NULL, 1 };
	else if (!strcmp(name, "hw.cputype"))
		*v = (struct value){ I32, NULL, 0x01000007 };
	else if (!strcmp(name, "hw.cpusubtype"))
		*v = (struct value){ I32, NULL, 8 };
	else if (!strcmp(name, "hw.cachelinesize"))
		*v = (struct value){ I64, NULL, 64 };
	else if (!strcmp(name, "hw.l1icachesize") || !strcmp(name, "hw.l1dcachesize"))
		*v = (struct value){ I64, NULL, 32768 };
	else if (!strcmp(name, "hw.l2cachesize"))
		*v = (struct value){ I64, NULL, 262144 };
#endif
	else if (!strcmp(name, "kern.secure_kernel") || !strcmp(name, "sysctl.proc_translated") ||
	         !strcmp(name, "security.mac.lockdown_mode_state") || !strcmp(name, "kern.tcsm_available") ||
	         !strcmp(name, "kern.hv_vmm_present"))
		*v = (struct value){ I32, NULL, 0 };
	else if (!strcmp(name, "kern.memorystatus_vm_pressure_level"))
		*v = (struct value){ I32, NULL, 1 }; // normal
	else if (!strcmp(name, "machdep.cpu.brand_string")) {
		static char brand[128];
		char line[256];
		FILE *f = fopen("/proc/cpuinfo", "r");

		snprintf(brand, sizeof(brand), "pdlinux");
		while (f && fgets(line, sizeof(line), f))
			if (!strncmp(line, "model name", 10) && strchr(line, ':')) {
				snprintf(brand, sizeof(brand), "%s", strchr(line, ':') + 2);
				brand[strcspn(brand, "\n")] = 0;
				break;
			}
		if (f)
			fclose(f);
		*v = (struct value){ STR, brand, 0 };
	} else if (!strcmp(name, "hw.pagesize"))
		*v = (struct value){ I32, NULL, PD_PAGE_SIZE };
	else if (!strcmp(name, "hw.memsize"))
		*v = (struct value){ I64, NULL, mem };
	else if (!strcmp(name, "hw.cpufrequency") || !strcmp(name, "hw.cpufrequency_max") || !strcmp(name, "hw.cpufrequency_min")) {
		int64_t hz = cpu_hz();
		if (hz <= 0)
			return -ENOENT;
		*v = (struct value){ I64, NULL, hz };
	} else if (!strcmp(name, "hw.tbfrequency"))
		*v = (struct value){ I64, NULL, 1000000000 };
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

// vm.loadavg: struct loadavg, three fixed-point averages scaled by fscale (1 << 11), then fscale as a long
static long loadavg_out(void *oldp, size_t *oldlenp)
{
	struct { uint32_t ldavg[3], pad; int64_t fscale; } la = { { 0, 0, 0 }, 0, 2048 };
	double l[3] = { 0, 0, 0 };
	FILE *f = fopen("/proc/loadavg", "re");

	if (f) {
		if (fscanf(f, "%lf %lf %lf", &l[0], &l[1], &l[2]) != 3)
			l[0] = l[1] = l[2] = 0;
		fclose(f);
	}
	for (int i = 0; i < 3; i++)
		la.ldavg[i] = (uint32_t)(l[i] * 2048);
	if (oldp) {
		if (*oldlenp < sizeof(la))
			return -ENOMEM;
		memcpy(oldp, &la, sizeof(la));
	}
	*oldlenp = sizeof(la);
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
	if (!strcmp(buf, "vm.loadavg"))
		return loadavg_out(oldp, oldlenp);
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

static long kern_proc(const int *mib, unsigned count, void *oldp, size_t *oldlenp);
static long kern_procargs2(int dpid, void *oldp, size_t *oldlenp);

// numbers for the names with none of their own, {0, AUTO_OID + i}, handed out in the order they are asked for
#define AUTO_OID 0x7100
static char auto_names[64][64];
static int auto_count;

static int auto_oid(const char *name)
{
	struct value v;

	for (int i = 0; i < auto_count; i++)
		if (!strcmp(auto_names[i], name))
			return AUTO_OID + i;
	if (lookup(name, &v) != 0 || auto_count == 64 || strlen(name) >= sizeof(auto_names[0]))
		return -1;
	snprintf(auto_names[auto_count], sizeof(auto_names[0]), "%s", name);
	return AUTO_OID + auto_count++;
}

// the answer to {0, 4}: a read-only flag and type, then the format string
static long oid_format(const struct value *v, void *oldp, size_t *oldlenp)
{
	char buf[8];
	uint32_t kind = 0x80000000u | (v->kind == STR ? 3 : v->kind == I32 ? 2 : 4);

	memcpy(buf, &kind, 4);
	memcpy(buf + 4, v->kind == STR ? "A" : v->kind == I32 ? "I" : "Q", 2);
	if (oldp == NULL) {
		*oldlenp = 6;
		return 0;
	}
	if (*oldlenp < 6)
		return -ENOMEM;
	memcpy(oldp, buf, 6);
	*oldlenp = 6;
	return 0;
}

long darwin_sysctl(const int *mib, unsigned count, void *oldp, size_t *oldlenp, const void *newp, size_t newlen)
{
	static const struct { int a, b; const char *name; } table[] = {
		{ CTL_KERN, KERN_OSTYPE, "kern.ostype" }, { CTL_KERN, KERN_OSRELEASE, "kern.osrelease" },
		{ CTL_KERN, KERN_OSREV, "kern.osrevision" }, { CTL_KERN, KERN_VERSION, "kern.version" },
		{ CTL_KERN, KERN_HOSTNAME, "kern.hostname" }, { CTL_KERN, KERN_OSVERSION, "kern.osversion" }, { CTL_KERN, 8, "kern.argmax" },
		{ CTL_HW, HW_MACHINE, "hw.machine" }, { CTL_HW, HW_MODEL, "hw.model" }, { CTL_HW, HW_NCPU, "hw.ncpu" },
		{ CTL_HW, HW_PAGESIZE, "hw.pagesize" }, { CTL_HW, HW_MEMSIZE, "hw.memsize" },
		{ CTL_HW, HW_AVAILCPU, "hw.availcpu" }, { CTL_HW, 15, "hw.cpufrequency" }, { CTL_HW, 23, "hw.tbfrequency" },
	};
	struct value v;

	// only mDNSResponder reads the list so far: configd takes the same list for something it does not survive
	if (count == 6 && mib[0] == 4 && mib[1] == 17 && mib[4] == 3 && !iflist_reader())
		return -ENOENT;
	if (count == 6 && mib[0] == 4 && mib[1] == 17 && mib[4] == 3 && newp == NULL && oldlenp)
		return net_iflist(oldp, oldlenp);
	// sysctl's own name lookup, {0, 3}: a name with a fixed number gets it, any other known name one handed out here
	if (count == 2 && mib[0] == 0 && mib[1] == 3 && newp && oldlenp) {
		char name[128];
		int oid[2] = { 0, PROC_CPUTYPE_OID };

		snprintf(name, sizeof(name), "%.*s", (int)(newlen < sizeof(name) ? newlen : sizeof(name) - 1), (const char *)newp);
		if (strcmp(name, "sysctl.proc_cputype") != 0) {
			size_t i;
			for (i = 0; i < sizeof(table) / sizeof(table[0]) && strcmp(table[i].name, name); i++)
				;
			if (i < sizeof(table) / sizeof(table[0]))
				oid[0] = table[i].a, oid[1] = table[i].b;
			else if ((oid[1] = auto_oid(name)) < 0)
				return -ENOENT;
		}
		if (*oldlenp < 2 * sizeof(int))
			return -ENOMEM;
		memcpy(oldp, oid, sizeof(oid));
		*oldlenp = 2 * sizeof(int);
		return 0;
	}
	// {0, 1, oid...} is the name of an oid and {0, 4, oid...} its type and format
	if (count == 4 && mib[0] == 0 && (mib[1] == 1 || mib[1] == 4) && newp == NULL && oldlenp) {
		const char *name = NULL;
		for (size_t i = 0; i < sizeof(table) / sizeof(table[0]); i++)
			if (table[i].a == mib[2] && table[i].b == mib[3])
				name = table[i].name;
		if (mib[2] == 0 && mib[3] >= AUTO_OID && mib[3] < AUTO_OID + auto_count)
			name = auto_names[mib[3] - AUTO_OID];
		if (!name || lookup(name, &v) != 0)
			return -ENOENT;
		if (mib[1] == 1)
			return copy_out(&(struct value){ STR, name, 0 }, oldp, oldlenp);
		return oid_format(&v, oldp, oldlenp);
	}
	if (count == 2 && mib[0] == 0 && mib[1] >= AUTO_OID && mib[1] < AUTO_OID + auto_count && newp == NULL) {
		if (lookup(auto_names[mib[1] - AUTO_OID], &v) != 0)
			return -ENOENT;
		return copy_out(&v, oldp, oldlenp);
	}
	if (count == 3 && mib[0] == 0 && mib[1] == PROC_CPUTYPE_OID && newp == NULL && oldlenp)
		return foreign_proc_cputype(mib[2], oldp, oldlenp);
	if (count == 2 && mib[0] == 2 && mib[1] == 2 && newp == NULL && oldlenp) // vm.loadavg
		return loadavg_out(oldp, oldlenp);
	if (count == 2 && mib[0] == CTL_KERN && mib[1] == 21 && newp == NULL)
		return boottime_out(oldp, oldlenp);
	if (count >= 3 && mib[0] == CTL_KERN && mib[1] == 14 && newp == NULL && oldlenp) // KERN_PROC
		return kern_proc(mib, count, oldp, oldlenp);
	if (count == 3 && mib[0] == CTL_KERN && mib[1] == 49 && newp == NULL && oldlenp) // KERN_PROCARGS2
		return kern_procargs2(mib[2], oldp, oldlenp);
	if (count != 2 || newp != NULL)
		return count == 2 ? -EPERM : -ENOENT;
	for (size_t i = 0; i < sizeof(table) / sizeof(table[0]); i++)
		if (table[i].a == mib[0] && table[i].b == mib[1] && lookup(table[i].name, &v) == 0) {
			// the numbered hw.cpufrequency is the old int one, held to what an int carries
			if (mib[0] == CTL_HW && mib[1] == 15)
				v = (struct value){ I32, NULL, v.i > INT32_MAX ? INT32_MAX : v.i };
			return copy_out(&v, oldp, oldlenp);
		}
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
int pdlinux_dev_fd(int fd);

// after its own entries the guest's /dev names a ttysNNN for each Linux pts, as ttyname looks a terminal up there
static char dev_ttys_done[1024];

static size_t dev_ttys(int fd, char *buf, size_t size)
{
	size_t out = 0;
	DIR *d;
	struct dirent *e;

	if (fd < 0 || fd >= (int)sizeof(dev_ttys_done) || dev_ttys_done[fd] || !(d = opendir("/dev/pts")))
		return 0;
	while ((e = readdir(d))) {
		char name[32];
		if (e->d_name[0] < '0' || e->d_name[0] > '9')
			continue;
		size_t namlen = (size_t)snprintf(name, sizeof(name), "ttys%03d", atoi(e->d_name)), reclen = (21 + namlen + 1 + 7) & ~(size_t)7;
		if (out + reclen > size)
			break;
		char *r = buf + out;
		uint64_t ino = e->d_ino;
		uint16_t rl = (uint16_t)reclen, nl = (uint16_t)namlen;
		memset(r, 0, reclen);
		memcpy(r, &ino, 8);
		memcpy(r + 16, &rl, 2);
		memcpy(r + 18, &nl, 2);
		r[20] = 2; // DT_CHR
		memcpy(r + 21, name, namlen);
		out += reclen;
	}
	closedir(d);
	dev_ttys_done[fd] = 1;
	return out;
}

long darwin_getdirentries64(int fd, char *buf, size_t size, int64_t *basep)
{
	char tmp[16384];
	size_t want = size / 2 < sizeof(tmp) ? size / 2 : sizeof(tmp), out = 0;
	long pos = syscall(SYS_lseek, fd, 0, SEEK_CUR), n;

	if (basep)
		*basep = pos < 0 ? 0 : pos;
	int root = pdlinux_root_fd(fd);
	if (pos == 0 && fd >= 0 && fd < (int)sizeof(dev_ttys_done))
		dev_ttys_done[fd] = 0;
	n = syscall(SYS_getdents64, fd, tmp, want);
	if (n < 0)
		return -errno;
	if (n == 0 && pdlinux_dev_fd(fd))
		return (long)dev_ttys(fd, buf, size);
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
	else if (arg[0] == '/') {
		// a program outside the root is on the Linux volume
		pdlinux_guest_path(arg, out, size);
		return 0;
	}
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

// sysctl kern.proc: struct kinfo_proc, 648 bytes on 64-bit Darwin, an extern_proc then an eproc
struct darwin_kinfo_proc {
	uint64_t p_starttime_sec, p_starttime_usec, p_vmspace, p_sigacts;
	int32_t p_flag;
	char p_stat, pad0[3];
	int32_t p_pid, p_oppid, p_dupfd, pad1;
	uint64_t user_stack, exit_thread;
	int32_t p_debugger, sigwait;
	uint32_t p_estcpu;
	int32_t p_cpticks;
	uint32_t p_pctcpu, pad2;
	uint64_t p_wchan, p_wmesg;
	uint32_t p_swtime, p_slptime;
	uint64_t p_realtimer[4], p_rtime[2], p_uticks, p_sticks, p_iticks;
	int32_t p_traceflag, pad3;
	uint64_t p_tracep;
	int32_t p_siglist, pad4;
	uint64_t p_textvp;
	int32_t p_holdcnt;
	uint32_t p_sigmask, p_sigignore, p_sigcatch;
	uint8_t p_priority, p_usrpri;
	char p_nice, p_comm[17], pad5[4];
	uint64_t p_pgrp, p_addr;
	uint16_t p_xstat, p_acflag;
	uint32_t pad6;
	uint64_t p_ru;
	// eproc
	uint64_t e_paddr, e_sess;
	char pc_lock[72];
	uint64_t pc_ucred;
	uint32_t p_ruid, p_svuid, p_rgid, p_svgid;
	int32_t p_refcnt, pad7;
	int32_t cr_ref;
	uint32_t cr_uid;
	int16_t cr_ngroups, pad8;
	uint32_t cr_groups[16];
	uint32_t pad9;
	uint8_t e_vm[64];
	int32_t e_ppid, e_pgid;
	int16_t e_jobc, pad10;
	int32_t e_tdev, e_tpgid, pad11;
	uint64_t e_tsess;
	char e_wmesg[8];
	int32_t e_xsize;
	int16_t e_xrssize, e_xccount, e_xswrss, pad12;
	int32_t e_flag;
	char e_login[12];
	int32_t e_spare[4];
	uint32_t pad13;
};
_Static_assert(sizeof(struct darwin_kinfo_proc) == 648, "kinfo_proc is 648 bytes");
_Static_assert(offsetof(struct darwin_kinfo_proc, p_comm) == 243, "p_comm at 243");
_Static_assert(offsetof(struct darwin_kinfo_proc, e_paddr) == 296, "eproc at 296");
_Static_assert(offsetof(struct darwin_kinfo_proc, e_ppid) == 560, "e_ppid at 560");

static uint64_t start_seconds(const struct proc_stat *p)
{
	struct timespec up, now;

	if (clock_gettime(CLOCK_BOOTTIME, &up) != 0 || clock_gettime(CLOCK_REALTIME, &now) != 0)
		return 0;
	return (uint64_t)now.tv_sec - (uint64_t)up.tv_sec + p->start / 100;
}

static int fill_kinfo(long lp, struct darwin_kinfo_proc *k)
{
	struct proc_stat p;
	char path[1024], line[512];
	FILE *f;

	if (read_stat(lp, &p) != 0)
		return -1;
	memset(k, 0, sizeof(*k));
	k->p_starttime_sec = start_seconds(&p);
	k->p_starttime_usec = (p.start % 100) * 10000;
	// SIDL 1, SRUN 2, SSLEEP 3, SSTOP 4, SZOMB 5
	k->p_stat = p.state == 'R' ? 2 : p.state == 'T' ? 4 : p.state == 'Z' ? 5 : 3;
	k->p_flag = 0x4; // P_LP64
	k->p_pid = (int32_t)machc_pid_to_darwin(lp);
	k->p_nice = (char)p.nice;
	k->p_priority = k->p_usrpri = 31;
	k->p_uticks = p.utime;
	k->p_sticks = p.stime;
	const char *name = p.comm;
	if (program_path(lp, path, sizeof(path)) == 0) {
		const char *slash = strrchr(path, '/');
		name = slash ? slash + 1 : path;
	}
	strncpy(k->p_comm, name, 16);
	snprintf(path, sizeof(path), "/proc/%ld/status", lp);
	if ((f = fopen(path, "r"))) {
		while (fgets(line, sizeof(line), f)) {
			unsigned r, e, sv;
			if (sscanf(line, "Uid: %u %u %u", &r, &e, &sv) == 3)
				k->cr_uid = (uint32_t)uid_out(e), k->p_ruid = (uint32_t)uid_out(r), k->p_svuid = (uint32_t)uid_out(sv);
			if (sscanf(line, "Gid: %u %u %u", &r, &e, &sv) == 3) {
				k->p_rgid = (uint32_t)gid_out(r), k->p_svgid = (uint32_t)gid_out(sv);
				k->cr_groups[0] = (uint32_t)gid_out(e);
				k->cr_ngroups = 1;
			}
		}
		fclose(f);
	}
	k->cr_ref = 1;
	k->p_refcnt = 1;
	long pp = machc_pid_to_darwin(p.ppid);
	k->e_ppid = (int32_t)(pp > 0 ? pp : 1);
	long pg = machc_pid_to_darwin(p.pgrp);
	k->e_pgid = (int32_t)(pg > 0 ? pg : p.pgrp);
	long tp = p.tpgid > 0 ? machc_pid_to_darwin(p.tpgid) : -1;
	k->e_tpgid = (int32_t)(tp > 0 ? tp : p.tpgid);
	// no controlling terminal is NODEV, a Linux pts is shown as the Darwin ttys of the same number
	k->e_tdev = -1;
	if (p.tty > 0) {
		unsigned maj = ((unsigned)p.tty >> 8) & 0xfff, min = ((unsigned)p.tty & 0xff) | (((unsigned)p.tty >> 12) & 0xfff00);
		k->e_tdev = (int32_t)((maj << 24) | (min & 0xffffff));
		k->e_flag |= 0x01; // EPROC_CTTY
	}
	// e_vm: the resident set in pages is vm_rssize, the third word
	int32_t rss_pages = (int32_t)(p.rss / 4096);
	memcpy(k->e_vm + 16, &rss_pages, 4);
	return 0;
}

// kern.proc.{all,pid,pgrp,session,tty,uid,ruid}: the programs of this emulation that match
static long kern_proc(const int *mib, unsigned count, void *oldp, size_t *oldlenp)
{
	uint32_t pairs[1024];
	int what = count >= 3 ? mib[2] : 0, arg = count >= 4 ? mib[3] : 0;
	size_t used = 0;
	int n;

	if (what != 0 && count < 4)
		return -EINVAL;
	n = machc_list_pids(pairs, 512);
	if (n < 0)
		return -EIO;
	for (int i = 0; i < n; i++) {
		long lp = (long)pairs[2 * i + 1];
		struct darwin_kinfo_proc k;
		if (!is_program(lp) || fill_kinfo(lp, &k) != 0)
			continue;
		int keep = what == 0 || (what == 1 && k.p_pid == arg) || (what == 2 && k.e_pgid == arg) ||
		           (what == 4 && k.e_tdev == arg) || (what == 5 && (int)k.cr_uid == arg) ||
		           (what == 6 && (int)k.p_ruid == arg) || what == 3;
		if (!keep)
			continue;
		if (oldp) {
			if (used + sizeof(k) > *oldlenp)
				return -ENOMEM;
			memcpy((uint8_t *)oldp + used, &k, sizeof(k));
		}
		used += sizeof(k);
	}
	// the size asked for first has room for a few more, as the kernel's estimate does
	*oldlenp = oldp ? used : used + 8 * sizeof(struct darwin_kinfo_proc);
	return 0;
}

// kern.procargs2: argc, the executable's path, padding, then the arguments and the environment, NUL-separated
static long kern_procargs2(int dpid, void *oldp, size_t *oldlenp)
{
	char path[64], cmd[65536], exe[1024], *out;
	long lp = machc_pid_to_linux(dpid);
	int fd, n, argc = 0;
	size_t cap = 65536, used;

	if (lp <= 0 || !is_program(lp) || program_path(lp, exe, sizeof(exe)) != 0)
		return -EINVAL;
	if (!oldp) {
		*oldlenp = cap;
		return 0;
	}
	snprintf(path, sizeof(path), "/proc/%ld/cmdline", lp);
	if ((fd = open(path, O_RDONLY)) < 0)
		return -EINVAL;
	n = (int)read(fd, cmd, sizeof(cmd) - 1);
	close(fd);
	if (n <= 0)
		return -EINVAL;
	cmd[n] = 0;
	if (!(out = malloc(cap)))
		return -ENOMEM;
	used = 4;
	size_t el = strlen(exe) + 1;
	memcpy(out + used, exe, el);
	used += el;
	while (used % 8)
		out[used++] = 0;
	// the loader's options as program_path skips them, --argv0 names the program's argv[0]
	const char *argv0 = NULL;
	char *arg = cmd + strlen(cmd) + 1;
	while (arg < cmd + n && !strncmp(arg, "--", 2)) {
		int valued = !strcmp(arg, "--task") || !strcmp(arg, "--argv0");
		int is0 = !strcmp(arg, "--argv0");
		arg += strlen(arg) + 1;
		if (valued && arg < cmd + n) {
			if (is0)
				argv0 = arg;
			arg += strlen(arg) + 1;
		}
	}
	for (int first = 1; arg < cmd + n; arg += strlen(arg) + 1, first = 0) {
		const char *s = first ? (argv0 ? argv0 : exe) : arg;
		size_t l = strlen(s) + 1;
		if (used + l > cap)
			break;
		memcpy(out + used, s, l);
		used += l;
		argc++;
	}
	snprintf(path, sizeof(path), "/proc/%ld/environ", lp);
	if ((fd = open(path, O_RDONLY)) >= 0) {
		n = (int)read(fd, cmd, sizeof(cmd) - 1);
		close(fd);
		for (int i = 0; n > 0 && i < n && used < cap - 1;) {
			size_t l = strnlen(cmd + i, (size_t)(n - i));
			if (used + l + 1 > cap)
				break;
			memcpy(out + used, cmd + i, l);
			out[used + l] = 0;
			used += l + 1;
			i += (int)l + 1;
		}
	}
	memcpy(out, &argc, 4);
	long r = 0;
	if (used > *oldlenp)
		used = *oldlenp;
	memcpy(oldp, out, used);
	*oldlenp = used;
	free(out);
	return r;
}

// a socket's inode in /proc/PID/net/{tcp,tcp6,udp,udp6}: addresses and ports as the kernel prints them
struct inet_sock {
	int v6, tcp, state;
	uint8_t laddr[16], faddr[16];
	unsigned lport, fport;
};

static void hex_addr(const char *h, uint8_t *out, int v6)
{
	// the kernel prints each 32-bit word in host order
	for (int w = 0; w < (v6 ? 4 : 1); w++) {
		char word[9];
		memcpy(word, h + 8 * w, 8);
		word[8] = 0;
		uint32_t x = (uint32_t)strtoul(word, NULL, 16);
		memcpy(out + 4 * w, &x, 4);
	}
}

static int find_inet_sock(long pid, unsigned long ino, struct inet_sock *s)
{
	static const char *tables[] = {"tcp", "tcp6", "udp", "udp6"};

	for (int t = 0; t < 4; t++) {
		char path[64], line[512], la[40], fa[40];
		unsigned lp, fp, st;
		unsigned long in;
		snprintf(path, sizeof(path), "/proc/%ld/net/%s", pid, tables[t]);
		FILE *f = fopen(path, "r");
		if (!f)
			continue;
		while (fgets(line, sizeof(line), f))
			if (sscanf(line, " %*d: %39[0-9A-F]:%x %39[0-9A-F]:%x %x %*s %*s %*s %*s %*s %lu", la, &lp, fa, &fp, &st,
			           &in) == 6 &&
			    in == ino) {
				memset(s, 0, sizeof(*s));
				s->v6 = t & 1;
				s->tcp = t < 2;
				s->state = (int)st;
				s->lport = lp;
				s->fport = fp;
				hex_addr(la, s->laddr, s->v6);
				hex_addr(fa, s->faddr, s->v6);
				fclose(f);
				return 0;
			}
		fclose(f);
	}
	return -1;
}

// PROX_FDTYPE_* for what /proc/PID/fd/N points at
static uint32_t fd_kind(long pid, int fd, unsigned long *ino)
{
	char path[64], link[256];
	snprintf(path, sizeof(path), "/proc/%ld/fd/%d", pid, fd);
	ssize_t n = readlink(path, link, sizeof(link) - 1);
	if (n < 0)
		return ~0u;
	link[n] = 0;
	if (sscanf(link, "socket:[%lu]", ino) == 1)
		return 2;
	if (!strncmp(link, "pipe:", 5))
		return 6;
	if (!strncmp(link, "anon_inode:", 11))
		return 5;
	return 1;
}

// PROC_PIDFDSOCKETINFO: struct socket_fdinfo, filled for TCP and UDP over IPv4 and IPv6. Steam finds which process
// owns a loopback connection this way.
static long fd_socketinfo(long lp, int fd, void *buf, size_t size)
{
	static const int tcp_states[] = {0, 4, 2, 3, 6, 9, 10, 0, 5, 8, 1, 7}; // Linux TCP_* to TSI_S_*
	unsigned long ino;
	struct inet_sock s;
	uint8_t *b = buf;

	if (size < 792)
		return -ENOMEM;
	if (fd_kind(lp, fd, &ino) != 2)
		return -EBADF;
	memset(b, 0, 792);
	uint8_t *si = b + 24;                    // proc_fileinfo, then socket_info
	*(int32_t *)(b + 16) = 2;                // fi_type PROX_FDTYPE_SOCKET
	*(uint64_t *)(si + 8) = ino;             // soi_stat.vst_ino
	*(uint64_t *)(si + 136) = ino;           // soi_so
	if (find_inet_sock(lp, ino, &s) != 0) {
		*(int32_t *)(si + 160) = 1;      // AF_UNIX, no further detail
		return 792;
	}
	*(int32_t *)(si + 152) = s.tcp ? 1 : 2;  // SOCK_STREAM, SOCK_DGRAM
	*(int32_t *)(si + 156) = s.tcp ? 6 : 17; // IPPROTO_TCP, IPPROTO_UDP
	*(int32_t *)(si + 160) = s.v6 ? 30 : 2;  // AF_INET6, AF_INET
	*(int32_t *)(si + 232) = s.tcp ? 2 : 1;  // SOCKINFO_TCP, SOCKINFO_IN
	uint8_t *in = si + 240;                  // in_sockinfo, ports in network order
	*(int32_t *)(in + 0) = htons((uint16_t)s.fport);
	*(int32_t *)(in + 4) = htons((uint16_t)s.lport);
	in[24] = s.v6 ? 2 : 1;                   // INI_IPV6, INI_IPV4
	if (s.v6) {
		memcpy(in + 32, s.faddr, 16);
		memcpy(in + 48, s.laddr, 16);
	} else {
		memcpy(in + 44, s.faddr, 4);
		memcpy(in + 60, s.laddr, 4);
	}
	if (s.tcp)
		*(int32_t *)(in + 80) = s.state < 12 ? tcp_states[s.state] : 0;
	return 792;
}

long darwin_proc_info(long call, long pid, long flavor, long arg, void *buf, size_t size, long (*pid_in)(long),
                      long (*pid_out)(long))
{
	struct proc_stat p;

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
	if (call == 3) { // PROC_INFO_CALL_PIDFDINFO
		if (flavor != 3)
			return -ENOTSUP;
		return fd_socketinfo(pid_in(pid), (int)arg, buf, size);
	}
	if (call != 2)
		return -ENOTSUP;
	long lp = pid_in(pid);
	if (flavor == 1) { // PROC_PIDLISTFDS: struct proc_fdinfo, fd and PROX_FDTYPE_*
		char path[64];
		DIR *d;
		long out = 0;
		snprintf(path, sizeof(path), "/proc/%ld/fd", lp);
		if (!(d = opendir(path)))
			return -ESRCH;
		struct dirent *e;
		while ((e = readdir(d))) {
			unsigned long ino;
			int fd = atoi(e->d_name);
			uint32_t kind;
			if (e->d_name[0] < '0' || e->d_name[0] > '9' || (kind = fd_kind(lp, fd, &ino)) == ~0u)
				continue;
			if (buf && (size_t)(out + 8) <= size) {
				int32_t rec[2] = {fd, (int32_t)kind};
				memcpy((uint8_t *)buf + out, rec, 8);
			}
			out += 8;
		}
		closedir(d);
		return buf && (size_t)out > size ? (long)(size & ~7ul) : out;
	}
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
