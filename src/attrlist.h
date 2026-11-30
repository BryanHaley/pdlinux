// attrlist.h - getattrlist and fgetattrlist: file attributes packed in the order of the caller's bitmap
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#ifndef PDLINUX_ATTRLIST_H
#define PDLINUX_ATTRLIST_H

#include <stddef.h>
#include <stdint.h>

// the file is named by fd when fd >= 0, else by path (already on the host); options is Darwin's FSOPT_* set
long darwin_getattrlist(int fd, const char *path, const void *attrlist, void *buf, size_t size, unsigned long options);

// the same with the object's name given, for a path the host spells differently than the guest does
long darwin_getattrlist_named(int fd, const char *path, const char *name, const void *attrlist, void *buf, size_t size,
                              unsigned long options);

// getattrlistbulk: up to as many entries of the directory fd as fit in buf, their count, 0 at the end
long darwin_getattrlistbulk(int fd, const void *attrlist, void *buf, size_t size, uint64_t options);

// setattrlist and its fd and dirfd forms: the times, owner and mode, named by fd when fd >= 0, else by dirfd and path
long darwin_setattrlist(int fd, int dirfd, const char *path, const void *attrlist, const void *buf, size_t size,
                        unsigned long options);

#endif
