// drm.c - the host's DRM render nodes for Darwin programs: ioctl numbers in Linux's encoding and the kern.pd_dri
// sysctls PureDarwin's libdrm reads to find each node's PCI device
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "drm.h"

#define D_IOC_VOID 0x20000000u
#define D_IOC_OUT 0x40000000u
#define D_IOC_IN 0x80000000u
#define D_IOCPARM_MASK 0x1fffu

// ioctl groups the host's drm stack uses: the drm core and drivers, sync_file, dma-buf
static int drm_group(uint32_t req)
{
	unsigned g = (req >> 8) & 0xff;

	return g == 'd' || g == '>' || g == 'b';
}

// BSD's _IOC puts "in" at bit 31 and "out" at bit 30 with a 13-bit size, Linux's _IOC has write at 30 and read at 31
static unsigned long linux_request(uint32_t req)
{
	uint32_t r = (req & 0xffff) | (((req >> 16) & D_IOCPARM_MASK) << 16);

	if (req & D_IOC_IN)
		r |= 1u << 30;
	if (req & D_IOC_OUT)
		r |= 2u << 30;
	return r;
}

long pdlinux_drm_ioctl(int fd, unsigned long req, void *arg)
{
	static int trace = -1;
	uint32_t r = (uint32_t)req;
	long ret;

	if (!drm_group(r) || (r & ~(D_IOC_IN | D_IOC_OUT | D_IOC_VOID | (D_IOCPARM_MASK << 16) | 0xffff)))
		return -ENOTTY;
	// PRIME_HANDLE_TO_FD takes open flags, Darwin's O_CLOEXEC is not Linux's
	if ((r & 0xffff) == (('d' << 8) | 0x2d) && arg != NULL) {
		uint32_t *flags = (uint32_t *)arg + 1;

		if (*flags & 0x1000000u)
			*flags = (*flags & ~0x1000000u) | 0x80000u;
	}
	if (trace < 0)
		trace = getenv("PDLINUX_DRM_TRACE") ? atoi(getenv("PDLINUX_DRM_TRACE")) : 0;
	if (trace > 1)
		fprintf(stderr, "pdlinux: drm ioctl %c 0x%02x enter\n", (r >> 8) & 0xff, r & 0xff);
	ret = syscall(SYS_ioctl, fd, linux_request(r), arg);
	ret = ret == -1 ? -errno : ret;
	if (trace < 0)
		trace = getenv("PDLINUX_DRM_TRACE") ? atoi(getenv("PDLINUX_DRM_TRACE")) : 0;
	if (trace)
		fprintf(stderr, "pdlinux: drm ioctl %c 0x%02x size %u -> %ld\n", (r >> 8) & 0xff, r & 0xff, (r >> 16) & D_IOCPARM_MASK, ret);
	return ret;
}

static unsigned long sysfs_hex(const char *node, const char *file, int *ok)
{
	char path[320], text[64];
	FILE *f;
	unsigned long v = 0;

	snprintf(path, sizeof(path), "/sys/class/drm/%s/device/%s", node, file);
	f = fopen(path, "r");
	if (f == NULL) {
		*ok = 0;
		return 0;
	}
	if (fgets(text, sizeof(text), f) == NULL)
		*ok = 0;
	else
		v = strtoul(text, NULL, 16);
	fclose(f);
	return v;
}

// one "minor busid vendor device subvendor subdevice revision" line per host pci drm node
static void device_lines(char *out, size_t size)
{
	DIR *d = opendir("/dev/dri");
	struct dirent *e;
	size_t n = 0;

	out[0] = 0;
	if (d == NULL)
		return;
	while ((e = readdir(d)) != NULL) {
		char path[320], link[256], text[32];
		unsigned maj, min;
		int ok = 1;
		FILE *f;
		ssize_t len;
		unsigned long vendor, device, sv, sd, rev;
		const char *bus;

		if (strncmp(e->d_name, "card", 4) && strncmp(e->d_name, "renderD", 7))
			continue;
		snprintf(path, sizeof(path), "/sys/class/drm/%s/dev", e->d_name);
		f = fopen(path, "r");
		if (f == NULL)
			continue;
		if (fgets(text, sizeof(text), f) == NULL || sscanf(text, "%u:%u", &maj, &min) != 2) {
			fclose(f);
			continue;
		}
		fclose(f);
		snprintf(path, sizeof(path), "/sys/class/drm/%s/device", e->d_name);
		len = readlink(path, link, sizeof(link) - 1);
		if (len <= 0)
			continue;
		link[len] = 0;
		bus = strrchr(link, '/');
		bus = bus ? bus + 1 : link;
		// a platform device has no pci id files
		vendor = sysfs_hex(e->d_name, "vendor", &ok);
		device = sysfs_hex(e->d_name, "device", &ok);
		sv = sysfs_hex(e->d_name, "subsystem_vendor", &ok);
		sd = sysfs_hex(e->d_name, "subsystem_device", &ok);
		rev = sysfs_hex(e->d_name, "revision", &ok);
		if (!ok)
			continue;
		n += snprintf(out + n, size - n, "%u pci:%s %lx %lx %lx %lx %lx\n", min, bus, vendor, device, sv, sd, rev);
		if (n >= size) {
			out[size - 1] = 0;
			break;
		}
	}
	closedir(d);
}

// the character major of the host's render nodes, from the first one found
static int drm_major(void)
{
	DIR *d = opendir("/dev/dri");
	struct dirent *e;
	int major = 226;

	if (d == NULL)
		return major;
	while ((e = readdir(d)) != NULL) {
		char path[320], text[32];
		unsigned maj, min;
		FILE *f;

		if (strncmp(e->d_name, "renderD", 7))
			continue;
		snprintf(path, sizeof(path), "/sys/class/drm/%s/dev", e->d_name);
		f = fopen(path, "r");
		if (f == NULL)
			continue;
		if (fgets(text, sizeof(text), f) != NULL && sscanf(text, "%u:%u", &maj, &min) == 2)
			major = (int)maj;
		fclose(f);
		break;
	}
	closedir(d);
	return major;
}

int pdlinux_drm_sysctl(const char *name, int *ival, const char **sval)
{
	static char lines[4096];

	if (!strcmp(name, "kern.pd_dri.major")) {
		*ival = drm_major();
		*sval = NULL;
		return 0;
	}
	if (!strcmp(name, "kern.pd_dri.devices")) {
		device_lines(lines, sizeof(lines));
		*sval = lines;
		return 0;
	}
	return -ENOENT;
}

// mesa asks whether two drm fds are one open file description: 0 for the same, 1 or 2 for different, an error otherwise
long pdlinux_same_file(int fd1, int fd2)
{
	pid_t pid = getpid();
	long ret = syscall(SYS_kcmp, pid, pid, 0 /* KCMP_FILE */, fd1, fd2);

	return ret == -1 ? -errno : ret;
}
