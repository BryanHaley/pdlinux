// sandbox.c - sandbox_init's profiles enforced in the loader: PureDarwin's libsandbox compiles SBPL, we check the rules
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0
// the compiled layout is libsandbox's sandbox_profile.h: a header, 16-byte rules, then the strings. The last rule that
// matches decides, each operation on its own. The decoding follows brackish's sandbox_profile.zig

#define _GNU_SOURCE
#include <errno.h>
#include <regex.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "darwin_syscalls.h"
#include "sandbox.h"

#define SB_MAGIC 0x42535044
#define SB_HEADER 24
#define SB_RULE 16

// versions 2 to 4 add signals, mach-lookup and transport filters: their rules are read, and logged as not enforced here
#define SB_OP_KNOWN 0x3ff
#define SB_OP_SIGNAL 0x400
#define SB_OP_MACH_LOOKUP 0x800

enum { F_ANY, F_LITERAL, F_SUBPATH, F_REGEX, F_IP, F_IP_LOCALHOST, F_UNIX_LITERAL, F_LAST_KNOWN = F_UNIX_LITERAL };

struct rule {
	uint32_t ops;
	int deny, filter;
	char *pattern;
	regex_t re;
	int re_ok;
};

static struct {
	int active, default_deny;
	unsigned count;
	struct rule *rules;
	void *blob; // the profile as it was given, passed on to an exec
	size_t size;
} sb;

static uint32_t word(const uint8_t *p)
{
	return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

int sandbox_active(void)
{
	return sb.active;
}

// a profile's regex is POSIX extended with Darwin's habits: anchored where it says so
static int compile_regex(struct rule *r)
{
	r->re_ok = regcomp(&r->re, r->pattern, REG_EXTENDED | REG_NOSUB) == 0;
	return r->re_ok;
}

long sandbox_load(const void *data, size_t size)
{
	const uint8_t *b = data;

	if (sb.active)
		return -EPERM;
	if (!b || size < SB_HEADER || size > 4u << 20 || word(b) != SB_MAGIC)
		return -EINVAL;
	uint32_t version = word(b + 4), def = word(b + 8), count = word(b + 12), strings = word(b + 16);
	if (version < 1 || version > 4 || def > 1 || count > (size - SB_HEADER) / SB_RULE ||
	    size - SB_HEADER - (size_t)count * SB_RULE != strings)
		return -EINVAL;
	const char *str = (const char *)b + SB_HEADER + (size_t)count * SB_RULE;
	struct rule *rules = calloc(count ? count : 1, sizeof(*rules));
	if (!rules)
		return -ENOMEM;
	for (uint32_t i = 0; i < count; i++) {
		const uint8_t *p = b + SB_HEADER + (size_t)i * SB_RULE;
		struct rule *r = &rules[i];
		r->ops = word(p);
		r->deny = p[4] == 1;
		r->filter = p[5];
		uint32_t off = word(p + 8), len = word(p + 12);
		if (r->ops & ~SB_OP_KNOWN)
			pd_log("sandbox: rule %u names operations 0x%x not enforced here, they stay allowed\n", i,
			       r->ops & ~SB_OP_KNOWN);
		if (r->filter > F_LAST_KNOWN) {
			pd_log("sandbox: rule %u has filter %d not enforced here, it is skipped\n", i, r->filter);
			r->ops = 0;
			continue;
		}
		if (r->filter == F_LITERAL || r->filter == F_SUBPATH || r->filter == F_REGEX || r->filter == F_UNIX_LITERAL) {
			if (off >= strings || len >= strings - off || str[off + len] != 0) {
				free(rules);
				return -EINVAL;
			}
			r->pattern = strndup(str + off, len);
			if (r->filter == F_REGEX && !compile_regex(r))
				pd_log("sandbox: regex \"%s\" does not compile, its rule matches nothing\n", r->pattern);
		}
	}
	sb.blob = malloc(size);
	if (!sb.blob) {
		free(rules);
		return -ENOMEM;
	}
	memcpy(sb.blob, data, size);
	sb.size = size;
	sb.rules = rules;
	sb.count = count;
	sb.default_deny = def == 1;
	sb.active = 1;
	return 0;
}

static int path_matches(const struct rule *r, const char *path)
{
	size_t n;

	switch (r->filter) {
	case F_ANY: return 1;
	case F_LITERAL: return path && !strcmp(path, r->pattern);
	case F_SUBPATH:
		if (!path)
			return 0;
		n = strlen(r->pattern);
		while (n > 1 && r->pattern[n - 1] == '/')
			n--;
		return !strncmp(path, r->pattern, n) && (path[n] == 0 || path[n] == '/' || (n == 1 && r->pattern[0] == '/'));
	case F_REGEX: return path && r->re_ok && regexec(&r->re, path, 0, NULL, 0) == 0;
	default: return 0;
	}
}

// the operations asked for, all allowed or the call is refused
static int decide(uint32_t ops, int (*match)(const struct rule *, const void *), const void *subject)
{
	uint32_t allowed = sb.default_deny ? 0 : ops;

	for (unsigned i = 0; i < sb.count; i++) {
		const struct rule *r = &sb.rules[i];
		uint32_t covered = r->ops & ops;
		if (!covered || !match(r, subject))
			continue;
		if (r->deny)
			allowed &= ~covered;
		else
			allowed |= covered;
	}
	return allowed == ops;
}

static int match_path(const struct rule *r, const void *subject)
{
	return r->filter != F_IP && r->filter != F_IP_LOCALHOST && r->filter != F_UNIX_LITERAL && path_matches(r, subject);
}

long sandbox_check_path(uint32_t ops, const char *guest)
{
	if (!sb.active || !ops)
		return 0;
	if (decide(ops, match_path, guest))
		return 0;
	pd_log("sandbox: denied 0x%x on %s\n", ops, guest);
	return -EPERM;
}

struct net_subject {
	int ip, loopback;
	const char *unix_path;
};

static int match_net(const struct rule *r, const void *subject)
{
	const struct net_subject *s = subject;

	switch (r->filter) {
	case F_ANY: return 1;
	case F_IP: return s->ip;
	case F_IP_LOCALHOST: return s->ip && s->loopback;
	case F_UNIX_LITERAL: return s->unix_path && !strcmp(s->unix_path, r->pattern);
	// a path filter on a network operation names an AF_UNIX socket
	case F_LITERAL: case F_SUBPATH: case F_REGEX: return s->unix_path && path_matches(r, s->unix_path);
	default: return 0;
	}
}

long sandbox_check_net(uint32_t ops, int ip, int loopback, const char *unix_path)
{
	struct net_subject s = { ip, loopback, unix_path };

	if (!sb.active)
		return 0;
	if (decide(ops, match_net, &s))
		return 0;
	pd_log("sandbox: denied network 0x%x to %s\n", ops, unix_path ? unix_path : ip ? (loopback ? "loopback" : "ip") : "?");
	return -EPERM;
}

// the profile outlives an exec: a memfd the new loader reads with --sandbox-fd, the program never sees it
int sandbox_export_fd(void)
{
	if (!sb.active)
		return -1;
	int fd = memfd_create("pdlinux-sandbox", 0);
	if (fd < 0)
		return -1;
	if (write(fd, sb.blob, sb.size) != (ssize_t)sb.size) {
		close(fd);
		return -1;
	}
	return fd;
}

void sandbox_import_fd(int fd)
{
	off_t size = lseek(fd, 0, SEEK_END);
	void *data = size > 0 ? malloc((size_t)size) : NULL;

	if (data && pread(fd, data, (size_t)size, 0) == size && sandbox_load(data, (size_t)size) == 0) {
		free(data);
		close(fd);
		return;
	}
	// a profile that does not come through leaves nothing running unsandboxed
	fprintf(stderr, "pdlinux: the sandbox profile did not survive the exec\n");
	_exit(126);
}
