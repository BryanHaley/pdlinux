// sysinfo.h - sysctl, directory reads and file system statistics in Darwin's layouts
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#ifndef PDLINUX_SYSINFO_H
#define PDLINUX_SYSINFO_H

#include <stddef.h>
#include <stdint.h>

long darwin_sysctl(const int *mib, unsigned count, void *oldp, size_t *oldlenp, const void *newp, size_t newlen);
long darwin_sysctlbyname(const char *name, size_t namelen, void *oldp, size_t *oldlenp, const void *newp);
long darwin_getdirentries64(int fd, char *buf, size_t size, int64_t *basep);
long darwin_statfs64(const char *path, int fd, void *out);

long darwin_proc_shortinfo(long pid, long (*pid_out)(long), void *buf, size_t size);
long darwin_proc_info(long call, long pid, long flavor, long arg, void *buf, size_t size, long (*pid_in)(long),
                      long (*pid_out)(long));

#endif
