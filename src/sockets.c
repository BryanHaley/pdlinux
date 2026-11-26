// sockets.c - BSD sockets in Darwin's forms: sockaddrs with a length byte, Darwin's families, option numbers,
// message flags and the msghdr and cmsghdr layouts, descriptor passing included
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause

#define _GNU_SOURCE
#include <errno.h>
#include <netinet/in.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>

#include "sockets.h"

long uid_out(long uid);
long gid_out(long gid);

#define D_AF_UNIX 1
#define D_AF_INET 2
#define D_AF_INET6 30
#define D_PF_SYSTEM 32
#define D_SYSPROTO_EVENT 1
#define D_SOL_SOCKET 0xffff

static long sys(long n, long a, long b, long c, long d, long e, long f)
{
	long r = syscall(n, a, b, c, d, e, f);

	return r == -1 ? -errno : r;
}

static int family_in(int f)
{
	switch (f) {
	case 0: return AF_UNSPEC;
	case D_AF_UNIX: return AF_UNIX;
	case D_AF_INET: return AF_INET;
	case D_AF_INET6: return AF_INET6;
	}
	return -1;
}

static int family_out(int f)
{
	switch (f) {
	case AF_UNIX: return D_AF_UNIX;
	case AF_INET: return D_AF_INET;
	case AF_INET6: return D_AF_INET6;
	}
	return f;
}

// Darwin's sockaddr (len, family, data) to Linux's (family, data); Unix socket paths go through the path mapping
static int addr_in(const uint8_t *d, uint32_t dlen, struct sockaddr_storage *l, socklen_t *llen,
                   const char *(*map)(const char *, char *, size_t))
{
	if (!d || dlen < 2)
		return -EINVAL;
	int fam = family_in(d[1]);
	if (fam < 0)
		return -EAFNOSUPPORT;
	memset(l, 0, sizeof(*l));
	l->ss_family = (sa_family_t)fam;
	if (fam == AF_UNIX) {
		char path[sizeof(((struct sockaddr_un *)0)->sun_path) + 1] = { 0 }, buf[2048];
		uint32_t n = dlen > 2 ? dlen - 2 : 0;
		if (n > sizeof(path) - 1)
			n = sizeof(path) - 1;
		memcpy(path, d + 2, n);
		const char *p = path[0] == '/' ? map(path, buf, sizeof(buf)) : path;
		struct sockaddr_un *u = (struct sockaddr_un *)l;
		strncpy(u->sun_path, p, sizeof(u->sun_path) - 1);
		*llen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + strlen(u->sun_path) + 1);
		return 0;
	}
	uint32_t n = dlen - 2;
	if (n > sizeof(*l) - 2)
		n = sizeof(*l) - 2;
	memcpy((uint8_t *)l + 2, d + 2, n);
	*llen = fam == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6);
	return 0;
}

static void addr_out(const struct sockaddr_storage *l, socklen_t llen, uint8_t *d, uint32_t *dlen)
{
	uint8_t tmp[sizeof(struct sockaddr_storage)];
	uint32_t n = llen;

	if (!d || !dlen)
		return;
	memset(tmp, 0, sizeof(tmp));
	tmp[1] = (uint8_t)family_out(l->ss_family);
	if (n >= 2)
		memcpy(tmp + 2, (const uint8_t *)l + 2, n - 2);
	tmp[0] = (uint8_t)(n > 255 ? 255 : n);
	if (l->ss_family == AF_UNIX && n > 2)
		tmp[0] = (uint8_t)(n > 106 ? 106 : n);
	uint32_t copy = *dlen < n ? *dlen : n;
	memcpy(d, tmp, copy);
	*dlen = n;
}

long darwin_socket(int domain, int type, int proto)
{
	// the kernel event socket (network interface and address changes): Linux has no such events to report,
	// an unconnected datagram socket stands in that never becomes readable
	if (domain == D_PF_SYSTEM && proto == D_SYSPROTO_EVENT)
		return sys(SYS_socket, AF_UNIX, SOCK_DGRAM | (type & SOCK_CLOEXEC), 0, 0, 0, 0);
	int fam = family_in(domain);

	if (fam < 0 || fam == AF_UNSPEC)
		return -EAFNOSUPPORT;
	return sys(SYS_socket, fam, type, proto, 0, 0, 0);
}

long darwin_socketpair(int domain, int type, int proto, int *sv)
{
	int fam = family_in(domain);

	if (fam < 0)
		return -EAFNOSUPPORT;
	return sys(SYS_socketpair, fam, type, proto, (long)sv, 0, 0);
}

long darwin_bind_connect(int connect, int fd, const void *addr, uint32_t len,
                         const char *(*map)(const char *, char *, size_t))
{
	struct sockaddr_storage l;
	socklen_t ll;
	int r = addr_in(addr, len, &l, &ll, map);

	if (r)
		return r;
	return sys(connect ? SYS_connect : SYS_bind, fd, (long)&l, ll, 0, 0, 0);
}

long darwin_accept(int fd, void *addr, uint32_t *len)
{
	struct sockaddr_storage l;
	socklen_t ll = sizeof(l);
	long r = sys(SYS_accept4, fd, (long)&l, (long)&ll, 0, 0, 0);

	if (r >= 0 && addr)
		addr_out(&l, ll, addr, len);
	return r;
}

long darwin_name(int peer, int fd, void *addr, uint32_t *len)
{
	struct sockaddr_storage l;
	socklen_t ll = sizeof(l);
	long r = sys(peer ? SYS_getpeername : SYS_getsockname, fd, (long)&l, (long)&ll, 0, 0, 0);

	if (r == 0)
		addr_out(&l, ll, addr, len);
	return r;
}

// MSG_ flags: OOB, PEEK, DONTROUTE and EOR agree; TRUNC, CTRUNC, WAITALL and DONTWAIT move
static int flags_in(int f)
{
	int o = f & 0x0f;

	if (f & 0x40)
		o |= MSG_WAITALL;
	if (f & 0x80)
		o |= MSG_DONTWAIT;
	return o | MSG_NOSIGNAL;
}

static int flags_out(int f)
{
	int o = f & 0x0f;

	if (f & MSG_TRUNC)
		o |= 0x10;
	if (f & MSG_CTRUNC)
		o |= 0x20;
	return o;
}

// SOL_SOCKET options: Darwin number, Linux number
static const int sockopts[][2] = {
	{ 0x0004, SO_REUSEADDR }, { 0x0008, SO_KEEPALIVE }, { 0x0020, SO_BROADCAST }, { 0x0080, SO_LINGER },
	{ 0x1080, SO_LINGER }, { 0x0200, SO_REUSEPORT }, { 0x1001, SO_SNDBUF }, { 0x1002, SO_RCVBUF },
	{ 0x1003, SO_SNDLOWAT }, { 0x1004, SO_RCVLOWAT }, { 0x1005, SO_SNDTIMEO }, { 0x1006, SO_RCVTIMEO },
	{ 0x1007, SO_ERROR }, { 0x1008, SO_TYPE }, { 0x0002, SO_ACCEPTCONN }, { 0x0010, SO_DONTROUTE },
	{ 0x0100, SO_OOBINLINE },
};

long darwin_sockopt(int set, int fd, int level, int name, void *val, uint32_t *len_or_size)
{
	if (level == 0 && name == 1 && !set) {
		// LOCAL_PEERCRED: struct xucred, version 0, uid, group count, groups
		struct ucred c;
		socklen_t cl = sizeof(c);
		long r = sys(SYS_getsockopt, fd, SOL_SOCKET, SO_PEERCRED, (long)&c, (long)&cl, 0);
		if (r)
			return r;
		uint32_t x[19] = { 0, (uint32_t)uid_out(c.uid), 1, (uint32_t)gid_out(c.gid) };
		uint32_t n = *len_or_size < sizeof(x) ? *len_or_size : sizeof(x);
		memcpy(val, x, n);
		*len_or_size = n;
		return 0;
	}
	if (level != D_SOL_SOCKET) {
		uint32_t size = set ? (uint32_t)(uintptr_t)len_or_size : *len_or_size;
		if (set)
			return sys(SYS_setsockopt, fd, level, name, (long)val, size, 0);
		socklen_t l = size;
		long r = sys(SYS_getsockopt, fd, level, name, (long)val, (long)&l, 0);
		*len_or_size = l;
		return r;
	}
	if (name == 0x1022) // SO_NOSIGPIPE: every send here already passes MSG_NOSIGNAL
		return 0;
	int lname = -1;
	for (size_t i = 0; i < sizeof(sockopts) / sizeof(sockopts[0]); i++)
		if (sockopts[i][0] == name)
			lname = sockopts[i][1];
	if (lname < 0)
		return -ENOPROTOOPT;
	if (lname == SO_SNDTIMEO || lname == SO_RCVTIMEO) {
		// Darwin's timeval is a long and an int
		struct timeval tv = { 0, 0 };
		if (set) {
			tv.tv_sec = *(int64_t *)val;
			tv.tv_usec = *(int32_t *)((uint8_t *)val + 8);
			return sys(SYS_setsockopt, fd, SOL_SOCKET, lname, (long)&tv, sizeof(tv), 0);
		}
		socklen_t l = sizeof(tv);
		long r = sys(SYS_getsockopt, fd, SOL_SOCKET, lname, (long)&tv, (long)&l, 0);
		*(int64_t *)val = tv.tv_sec;
		*(int32_t *)((uint8_t *)val + 8) = (int32_t)tv.tv_usec;
		*len_or_size = 16;
		return r;
	}
	if (set)
		return sys(SYS_setsockopt, fd, SOL_SOCKET, lname, (long)val, (long)(uintptr_t)len_or_size, 0);
	socklen_t l = *len_or_size;
	long r = sys(SYS_getsockopt, fd, SOL_SOCKET, lname, (long)val, (long)&l, 0);
	*len_or_size = l;
	return r;
}

// Darwin's msghdr: name, namelen, iov, iovlen (int), control, controllen, flags
struct darwin_msghdr {
	void *name;
	uint32_t namelen, pad0;
	struct iovec *iov;
	int32_t iovlen, pad1;
	void *control;
	uint32_t controllen;
	int32_t flags;
};

// control messages: Darwin's cmsghdr is a 32-bit length, level and type, 4-byte aligned; only descriptors move
#define D_ALIGN(n) (((n) + 3u) & ~3u)

static size_t cmsg_in(const struct darwin_msghdr *d, uint8_t *out, size_t room)
{
	const uint8_t *p = d->control, *end = p + d->controllen;
	size_t used = 0;

	while (p && p + 12 <= end) {
		uint32_t len = *(const uint32_t *)p;
		int32_t level = *(const int32_t *)(p + 4), type = *(const int32_t *)(p + 8);
		if (len < 12 || p + len > end)
			break;
		if (level == D_SOL_SOCKET && type == 1) { // SCM_RIGHTS
			size_t data = len - 12;
			size_t need = CMSG_SPACE(data);
			if (used + need > room)
				break;
			struct cmsghdr *c = (struct cmsghdr *)(out + used);
			c->cmsg_len = CMSG_LEN(data);
			c->cmsg_level = SOL_SOCKET;
			c->cmsg_type = SCM_RIGHTS;
			memcpy(CMSG_DATA(c), p + 12, data);
			used += need;
		}
		p += D_ALIGN(len);
	}
	return used;
}

static uint32_t cmsg_out(const struct msghdr *l, uint8_t *out, uint32_t room)
{
	uint32_t used = 0;

	for (struct cmsghdr *c = CMSG_FIRSTHDR(l); c; c = CMSG_NXTHDR((struct msghdr *)l, c)) {
		if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS)
			continue;
		uint32_t data = (uint32_t)(c->cmsg_len - CMSG_LEN(0));
		uint32_t len = 12 + data;
		if (used + D_ALIGN(len) > room)
			break;
		*(uint32_t *)(out + used) = len;
		*(int32_t *)(out + used + 4) = D_SOL_SOCKET;
		*(int32_t *)(out + used + 8) = 1;
		memcpy(out + used + 12, CMSG_DATA(c), data);
		used += D_ALIGN(len);
	}
	return used;
}

long darwin_sendmsg(int fd, const void *msg, int flags, const char *(*map)(const char *, char *, size_t))
{
	const struct darwin_msghdr *d = msg;
	struct msghdr l = { 0 };
	struct sockaddr_storage a;
	socklen_t al;
	uint8_t control[512];

	if (d->name && d->namelen) {
		int r = addr_in(d->name, d->namelen, &a, &al, map);
		if (r)
			return r;
		l.msg_name = &a;
		l.msg_namelen = al;
	}
	l.msg_iov = d->iov;
	l.msg_iovlen = (size_t)d->iovlen;
	if (d->control && d->controllen) {
		l.msg_control = control;
		l.msg_controllen = cmsg_in(d, control, sizeof(control));
		if (!l.msg_controllen)
			l.msg_control = NULL;
	}
	return sys(SYS_sendmsg, fd, (long)&l, flags_in(flags), 0, 0, 0);
}

long darwin_recvmsg(int fd, void *msg, int flags)
{
	struct darwin_msghdr *d = msg;
	struct msghdr l = { 0 };
	struct sockaddr_storage a;
	uint8_t control[512];

	if (d->name) {
		l.msg_name = &a;
		l.msg_namelen = sizeof(a);
	}
	l.msg_iov = d->iov;
	l.msg_iovlen = (size_t)d->iovlen;
	if (d->control && d->controllen) {
		l.msg_control = control;
		l.msg_controllen = sizeof(control);
	}
	long r = sys(SYS_recvmsg, fd, (long)&l, flags_in(flags) | MSG_CMSG_CLOEXEC, 0, 0, 0);
	if (r < 0)
		return r;
	if (d->name)
		addr_out(&a, l.msg_namelen, d->name, &d->namelen);
	if (d->control && d->controllen)
		d->controllen = cmsg_out(&l, d->control, d->controllen);
	d->flags = flags_out(l.msg_flags);
	return r;
}

long darwin_sendto(int fd, const void *buf, size_t len, int flags, const void *addr, uint32_t alen,
                   const char *(*map)(const char *, char *, size_t))
{
	struct sockaddr_storage a;
	socklen_t al = 0;

	if (addr && alen) {
		int r = addr_in(addr, alen, &a, &al, map);
		if (r)
			return r;
	}
	return sys(SYS_sendto, fd, (long)buf, (long)len, flags_in(flags), addr ? (long)&a : 0, al);
}

long darwin_recvfrom(int fd, void *buf, size_t len, int flags, void *addr, uint32_t *alen)
{
	struct sockaddr_storage a;
	socklen_t al = sizeof(a);
	long r = sys(SYS_recvfrom, fd, (long)buf, (long)len, flags_in(flags), addr ? (long)&a : 0, addr ? (long)&al : 0);

	if (r >= 0 && addr)
		addr_out(&a, al, addr, alen);
	return r;
}
