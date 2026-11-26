// attrlist.h - getattrlist and fgetattrlist: file attributes packed in the order of the caller's bitmap
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause

#ifndef PDLINUX_ATTRLIST_H
#define PDLINUX_ATTRLIST_H

#include <stddef.h>

// the file is named by fd when fd >= 0, else by path (already on the host); options is Darwin's FSOPT_* set
long darwin_getattrlist(int fd, const char *path, const void *attrlist, void *buf, size_t size, unsigned long options);

// the same with the object's name given, for a path the host spells differently than the guest does
long darwin_getattrlist_named(int fd, const char *path, const char *name, const void *attrlist, void *buf, size_t size,
                              unsigned long options);

// setattrlist and its fd and dirfd forms: the times, owner and mode, named by fd when fd >= 0, else by dirfd and path
long darwin_setattrlist(int fd, int dirfd, const char *path, const void *attrlist, const void *buf, size_t size,
                        unsigned long options);

#endif
