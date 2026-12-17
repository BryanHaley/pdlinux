// lowercache.c - lowered copies of Mach-O files, so code is rewritten once and its pages are shared between processes
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0
// the original file is never written: the copy lives in the cache directory, keyed by the file's identity, and carries
// the SHA-256 of the original's content and a hash of its own body, both checked when it is opened

#if defined(__aarch64__)
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>

#include "arch.h"
#include "darwin_syscalls.h"

#define LOWER_VERSION 1
#define CACHE_MAGIC 0x504c4f5745523031ull // "PLOWER01"

// ---- SHA-256 ----

struct sha { uint32_t h[8]; uint64_t len; uint8_t buf[64]; size_t n; };

static const uint32_t K[64] = {
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01,
	0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
	0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
	0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08,
	0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
	0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha_block(struct sha *s, const uint8_t *p)
{
	uint32_t w[64], a, b, c, d, e, f, g, h;

	for (int i = 0; i < 16; i++)
		w[i] = (uint32_t)p[i * 4] << 24 | (uint32_t)p[i * 4 + 1] << 16 | (uint32_t)p[i * 4 + 2] << 8 | p[i * 4 + 3];
	for (int i = 16; i < 64; i++) {
		uint32_t s0 = ROR(w[i - 15], 7) ^ ROR(w[i - 15], 18) ^ (w[i - 15] >> 3);
		uint32_t s1 = ROR(w[i - 2], 17) ^ ROR(w[i - 2], 19) ^ (w[i - 2] >> 10);

		w[i] = w[i - 16] + s0 + w[i - 7] + s1;
	}
	a = s->h[0], b = s->h[1], c = s->h[2], d = s->h[3], e = s->h[4], f = s->h[5], g = s->h[6], h = s->h[7];
	for (int i = 0; i < 64; i++) {
		uint32_t t1 = h + (ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + w[i];
		uint32_t t2 = (ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));

		h = g, g = f, f = e, e = d + t1, d = c, c = b, b = a, a = t1 + t2;
	}
	s->h[0] += a, s->h[1] += b, s->h[2] += c, s->h[3] += d, s->h[4] += e, s->h[5] += f, s->h[6] += g, s->h[7] += h;
}

static void sha_init(struct sha *s)
{
	static const uint32_t iv[8] = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };

	memcpy(s->h, iv, sizeof(iv));
	s->len = 0;
	s->n = 0;
}

static void sha_update(struct sha *s, const void *data, size_t len)
{
	const uint8_t *p = data;

	s->len += len;
	while (len) {
		size_t take = 64 - s->n < len ? 64 - s->n : len;

		memcpy(s->buf + s->n, p, take);
		s->n += take, p += take, len -= take;
		if (s->n == 64) {
			sha_block(s, s->buf);
			s->n = 0;
		}
	}
}

static void sha_final(struct sha *s, uint8_t out[32])
{
	uint64_t bits = s->len * 8;
	uint8_t pad = 0x80, zero = 0;

	sha_update(s, &pad, 1);
	while (s->n != 56)
		sha_update(s, &zero, 1);
	for (int i = 7; i >= 0; i--) {
		uint8_t b = (uint8_t)(bits >> (i * 8));
		sha_update(s, &b, 1);
	}
	for (int i = 0; i < 8; i++)
		for (int k = 0; k < 4; k++)
			out[i * 4 + k] = (uint8_t)(s->h[i] >> (24 - 8 * k));
}

// a fast hash for the lowered body, checked every time a copy is opened
static uint64_t fast_hash(const uint8_t *p, size_t len)
{
	uint64_t h = 0x9e3779b97f4a7c15ull;
	size_t i = 0;

	for (; i + 8 <= len; i += 8) {
		uint64_t v;
		memcpy(&v, p + i, 8);
		h = (h ^ v) * 0xff51afd7ed558ccdull;
		h ^= h >> 32;
	}
	for (; i < len; i++)
		h = (h ^ p[i]) * 0x100000001b3ull;
	return h;
}

// ---- the cache ----

struct trailer {
	uint64_t magic;
	uint32_t version, pad;
	uint64_t src_size, src_dev, src_ino, src_mtime_ns, src_ctime_ns;
	uint8_t src_sha256[32];
	uint64_t body_size, body_hash;
};

extern const char *pdlinux_state_dir(void);

static const char *cache_dir(void)
{
	static char dir[1100];

	if (!dir[0]) {
		const char *e = getenv("PDLINUX_LOWER_CACHE");

		if (e)
			snprintf(dir, sizeof(dir), "%s", e);
		else
			snprintf(dir, sizeof(dir), "%s/var/cache/pdlinux-lower", pdlinux_state_dir());
		for (char *p = dir + 1; *p; p++) {
			if (*p == '/') {
				*p = 0;
				mkdir(dir, 0755);
				*p = '/';
			}
		}
		mkdir(dir, 0755);
	}
	return dir;
}

// a copy on a noexec mount (a container's tmpfs /tmp) cannot be mapped as code: then each process lowers its own pages
static int cache_noexec(void)
{
	static int v = -1;
	struct statvfs sv;

	if (v < 0)
		v = statvfs(cache_dir(), &sv) == 0 && (sv.f_flag & ST_NOEXEC);
	return v;
}

static uint64_t ns(struct timespec t)
{
	return (uint64_t)t.tv_sec * 1000000000ull + (uint64_t)t.tv_nsec;
}

static void fill_identity(struct trailer *t, const struct stat *st)
{
	memset(t, 0, sizeof(*t));
	t->magic = CACHE_MAGIC;
	t->version = LOWER_VERSION;
	t->src_size = (uint64_t)st->st_size;
	t->src_dev = (uint64_t)st->st_dev;
	t->src_ino = (uint64_t)st->st_ino;
	t->src_mtime_ns = ns(st->st_mtim);
	t->src_ctime_ns = ns(st->st_ctim);
}

static int same_identity(const struct trailer *a, const struct trailer *b)
{
	return a->magic == b->magic && a->version == b->version && a->src_size == b->src_size && a->src_dev == b->src_dev &&
	       a->src_ino == b->src_ino && a->src_mtime_ns == b->src_mtime_ns && a->src_ctime_ns == b->src_ctime_ns;
}

static void name_of(const struct trailer *id, char *out, size_t size)
{
	struct sha s;
	uint8_t d[32];

	sha_init(&s);
	sha_update(&s, id, offsetof(struct trailer, src_sha256));
	sha_final(&s, d);
	snprintf(out, size, "%s/", cache_dir());
	for (int i = 0; i < 16; i++)
		snprintf(out + strlen(out), size - strlen(out), "%02x", d[i]);
}

// the trailer sits after the lowered body, on its own 16 KiB page, so offsets in the copy are the original's
static size_t trailer_off(size_t size)
{
	return PD_ROUND_UP(size);
}

// opens a copy and checks it: identity from the trailer, then the body's hash. With PDLINUX_VERIFY_CACHE the
// original's content is hashed too
static int open_checked(const char *path, const struct trailer *id, int srcfd)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	struct trailer t;
	size_t off = trailer_off(id->src_size);

	if (fd < 0)
		return -1;
	if (pread(fd, &t, sizeof(t), (off_t)off) != (ssize_t)sizeof(t) || !same_identity(&t, id) || t.body_size != id->src_size)
		goto bad;
	{
		uint8_t *body = mmap(NULL, t.body_size ? t.body_size : 1, PROT_READ, MAP_PRIVATE, fd, 0);
		int ok;

		if (body == MAP_FAILED)
			goto bad;
		ok = fast_hash(body, t.body_size) == t.body_hash;
		if (ok && getenv("PDLINUX_VERIFY_CACHE")) {
			uint8_t *src = mmap(NULL, id->src_size, PROT_READ, MAP_PRIVATE, srcfd, 0);
			struct sha s;
			uint8_t d[32];

			if (src == MAP_FAILED) {
				ok = 0;
			} else {
				sha_init(&s);
				sha_update(&s, src, id->src_size);
				sha_final(&s, d);
				ok = !memcmp(d, t.src_sha256, 32);
				munmap(src, id->src_size);
			}
		}
		munmap(body, t.body_size ? t.body_size : 1);
		if (!ok)
			goto bad;
	}
	return fd;
bad:
	close(fd);
	unlink(path);
	return -1;
}

int pdlinux_lowered_file(int srcfd)
{
	struct stat st;
	struct trailer id, t;
	char path[1200], tmp[1300];

	if (getenv("PDLINUX_NO_LOWER_CACHE") || fstat(srcfd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 4096 ||
	    st.st_size > (1ll << 32) || cache_noexec())
		return -1;
	fill_identity(&id, &st);
	name_of(&id, path, sizeof(path));
	int fd = open_checked(path, &id, srcfd);

	if (fd >= 0)
		return fd;
	// build it: copy, lower in the copy, hash both, publish by rename
	size_t size = (size_t)st.st_size;
	uint8_t *buf = malloc(size);
	struct sha s;

	if (!buf)
		return -1;
	if (pread(srcfd, buf, size, 0) != (ssize_t)size) {
		free(buf);
		return -1;
	}
	t = id;
	sha_init(&s);
	sha_update(&s, buf, size);
	sha_final(&s, t.src_sha256);
	arch_lower_file_buffer(buf, size);
	t.body_size = size;
	t.body_hash = fast_hash(buf, size);
	snprintf(tmp, sizeof(tmp), "%s.%d.tmp", path, (int)getpid());
	int out = open(tmp, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);

	if (out < 0) {
		free(buf);
		return -1;
	}
	size_t toff = trailer_off(size);
	if (write(out, buf, size) != (ssize_t)size || pwrite(out, &t, sizeof(t), (off_t)toff) != (ssize_t)sizeof(t) ||
	    rename(tmp, path) != 0) {
		close(out);
		unlink(tmp);
		free(buf);
		return -1;
	}
	free(buf);
	close(out);
	return open_checked(path, &id, srcfd);
}
#endif
