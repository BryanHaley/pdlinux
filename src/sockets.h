// sockets.h - BSD sockets in Darwin's forms
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#ifndef PDLINUX_SOCKETS_H
#define PDLINUX_SOCKETS_H

#include <stddef.h>
#include <stdint.h>

// map turns a Darwin path into the one used on the host, as the file calls do
typedef const char *(*path_map)(const char *, char *, size_t);

long darwin_socket(int domain, int type, int proto);
long darwin_socketpair(int domain, int type, int proto, int *sv);
long darwin_bind_connect(int connect, int fd, const void *addr, uint32_t len, path_map map);
long darwin_accept(int fd, void *addr, uint32_t *len);
long darwin_name(int peer, int fd, void *addr, uint32_t *len);
long darwin_sockopt(int set, int fd, int level, int name, void *val, uint32_t *len_or_size);
long darwin_sendmsg(int fd, const void *msg, int flags, path_map map);
long darwin_recvmsg(int fd, void *msg, int flags);
long darwin_sendto(int fd, const void *buf, size_t len, int flags, const void *addr, uint32_t alen, path_map map);
long darwin_recvfrom(int fd, void *buf, size_t len, int flags, void *addr, uint32_t *alen);

#endif
