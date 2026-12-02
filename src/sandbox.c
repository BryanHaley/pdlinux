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
#include <sys/stat.h>
#include <unistd.h>

#include "darwin_syscalls.h"
#include "sandbox.h"

#define SB_MAGIC 0x42535044
#define SB_HEADER 24
#define SB_RULE 16

// version 2 adds signals, 3 mach-lookup, 4 TCP and UDP filters. Signal rules are read and not enforced here
#define SB_OP_KNOWN 0xfff
#define SB_OP_SIGNAL 0x400

enum {
	F_ANY, F_LITERAL, F_SUBPATH, F_REGEX, F_IP, F_IP_LOCALHOST, F_UNIX_LITERAL, F_SIGNAL_SELF, F_SIGNAL_SAME_SANDBOX,
	F_MACH_GLOBAL, F_MACH_LOCAL, F_TCP, F_TCP_LOCALHOST, F_UDP, F_UDP_LOCALHOST, F_XPC_NAME, F_XPC_REGEX,
	F_LAST_KNOWN = F_XPC_REGEX
};

struct rule {
	uint32_t ops;
	int deny, filter;
	char *pattern;
	regex_t re;
	int re_ok;
};

struct profile {
	int active, default_deny;
	unsigned count;
	struct rule *rules;
	void *blob; // the profile as it was given, passed on to an exec
	size_t size;
};

static struct profile sb;
static void publish(void);

static uint32_t word(const uint8_t *p)
{
	return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

int sandbox_active(void)
{
	return sb.active;
}

// a profile's regex is POSIX extended with Darwin's habits: anchored where it says so
static int compile_regex(struct rule *r);
static long parse(struct profile *out, const void *data, size_t size);

long sandbox_load(const void *data, size_t size)
{
	if (sb.active)
		return -EPERM;
	long r = parse(&sb, data, size);
	if (r == 0)
		publish();
	return r;
}

static int compile_regex(struct rule *r)
{
	r->re_ok = regcomp(&r->re, r->pattern, REG_EXTENDED | REG_NOSUB) == 0;
	return r->re_ok;
}

static long parse(struct profile *out, const void *data, size_t size)
{
	const uint8_t *b = data;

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
		if ((r->ops & SB_OP_SIGNAL) && out == &sb)
			pd_log("sandbox: rule %u is about signals, not enforced here\n", i);
		if (r->ops & ~SB_OP_KNOWN)
			pd_log("sandbox: rule %u names operations 0x%x not enforced here, they stay allowed\n", i,
			       r->ops & ~SB_OP_KNOWN);
		if (r->filter > F_LAST_KNOWN || r->filter == F_SIGNAL_SAME_SANDBOX) {
			pd_log("sandbox: rule %u has filter %d not enforced here, it is skipped\n", i, r->filter);
			r->ops = 0;
			continue;
		}
		if (r->filter == F_LITERAL || r->filter == F_SUBPATH || r->filter == F_REGEX || r->filter == F_UNIX_LITERAL ||
		    r->filter == F_MACH_GLOBAL || r->filter == F_MACH_LOCAL || r->filter == F_XPC_NAME || r->filter == F_XPC_REGEX) {
			if (off >= strings || len >= strings - off || str[off + len] != 0) {
				free(rules);
				return -EINVAL;
			}
			r->pattern = strndup(str + off, len);
			if ((r->filter == F_REGEX || r->filter == F_XPC_REGEX) && !compile_regex(r))
				pd_log("sandbox: regex \"%s\" does not compile, its rule matches nothing\n", r->pattern);
		}
	}
	out->blob = malloc(size);
	if (!out->blob) {
		free(rules);
		return -ENOMEM;
	}
	memcpy(out->blob, data, size);
	out->size = size;
	out->rules = rules;
	out->count = count;
	out->default_deny = def == 1;
	out->active = 1;
	return 0;
}

// /var, /etc and /tmp are links into /private on Darwin and a profile names either spelling, so the prefix is not compared
static const char *no_private(const char *p)
{
	return p && !strncmp(p, "/private/", 9) ? p + 8 : p;
}

static int path_matches(const struct rule *r, const char *path)
{
	size_t n;
	const char *pat = no_private(r->pattern);

	switch (r->filter) {
	case F_ANY: return 1;
	case F_LITERAL: return path && !strcmp(no_private(path), pat);
	case F_SUBPATH:
		if (!path)
			return 0;
		path = no_private(path);
		n = strlen(pat);
		while (n > 1 && pat[n - 1] == '/')
			n--;
		return !strncmp(path, pat, n) && (path[n] == 0 || path[n] == '/' || (n == 1 && pat[0] == '/'));
	case F_REGEX: return path && r->re_ok && regexec(&r->re, path, 0, NULL, 0) == 0;
	default: return 0;
	}
}

// the operations asked for, all allowed or the call is refused
static int decide_in(const struct profile *pr, uint32_t ops, int (*match)(const struct rule *, const void *), const void *subject)
{
	uint32_t allowed = pr->default_deny ? 0 : ops;

	for (unsigned i = 0; i < pr->count; i++) {
		const struct rule *r = &pr->rules[i];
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

static int decide(uint32_t ops, int (*match)(const struct rule *, const void *), const void *subject)
{
	return decide_in(&sb, ops, match, subject);
}

static int match_path(const struct rule *r, const void *subject)
{
	return (r->filter == F_ANY || r->filter == F_LITERAL || r->filter == F_SUBPATH || r->filter == F_REGEX) &&
	       path_matches(r, subject);
}

// the graphics stack stands where macOS has IOKit: a profile grants a GPU process the driver through iokit-open, which
// has no path, so the render node and the Vulkan driver lists the loader reads are open to every profile
static int gpu_path(const char *p)
{
	static const char *const dirs[] = { "/dev/dri", "/usr/share/vulkan", "/etc/vulkan", "/usr/share/glvnd", "/usr/share/drirc.d",
	                                      "/share/libdrm", "/usr/share/libdrm" };

	for (unsigned i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++) {
		size_t n = strlen(dirs[i]);
		if (!strncmp(p, dirs[i], n) && (p[n] == 0 || p[n] == '/'))
			return 1;
	}
	// the driver keeps compiled shaders in the home directory's cache
	return strstr(p, "/.cache/mesa_shader_cache") || strstr(p, "/.cache/radv_builtin_shaders");
}

// the X display stands where macOS has the window server's Mach services, which a GPU process profile reaches for
// CAContext: its socket and the Xauthority file it is opened with are open to every profile
static int display_path(const char *p)
{
	static const char x11[] = "/tmp/.X11-unix/";
	const char *xauth = getenv("XAUTHORITY");

	if (!strncmp(p, "/Volumes/Linux", 14))
		p += 14;
	if (xauth && !strncmp(xauth, "/Volumes/Linux", 14))
		xauth += 14;
	return !strncmp(p, x11, sizeof(x11) - 1) || (xauth && *xauth && !strcmp(p, xauth));
}

long sandbox_check_path(uint32_t ops, const char *guest)
{
	if (!sb.active || !ops)
		return 0;
	if (guest && (gpu_path(guest) || display_path(guest)))
		return 0;
	if (decide(ops, match_path, guest))
		return 0;
	pd_log("sandbox: denied 0x%x on %s\n", ops, guest);
	return -EPERM;
}

struct net_subject {
	int ip, loopback, protocol;
	const char *unix_path;
};

static int match_net(const struct rule *r, const void *subject)
{
	const struct net_subject *s = subject;

	switch (r->filter) {
	case F_ANY: return 1;
	case F_IP: return s->ip;
	case F_IP_LOCALHOST: return s->ip && s->loopback;
	case F_TCP: return s->ip && s->protocol == 6;
	case F_TCP_LOCALHOST: return s->ip && s->protocol == 6 && s->loopback;
	case F_UDP: return s->ip && s->protocol == 17;
	case F_UDP_LOCALHOST: return s->ip && s->protocol == 17 && s->loopback;
	case F_UNIX_LITERAL: return s->unix_path && !strcmp(no_private(s->unix_path), no_private(r->pattern));
	// a path filter on a network operation names an AF_UNIX socket
	case F_LITERAL: case F_SUBPATH: case F_REGEX: return s->unix_path && path_matches(r, s->unix_path);
	default: return 0;
	}
}

long sandbox_check_net(uint32_t ops, int ip, int loopback, int protocol, const char *unix_path)
{
	struct net_subject s = { ip, loopback, protocol, unix_path };

	if (!sb.active)
		return 0;
	if (unix_path && display_path(unix_path))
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

// ---- other processes' profiles: launchd asks whether a client may look a service up ----

// a profile is published under the host pid and the process's start time, so a reused pid finds none
static int registry_path(int pid, char *out, size_t size)
{
	char stat[64], line[1024];
	snprintf(stat, sizeof(stat), "/proc/%d/stat", pid);
	FILE *f = fopen(stat, "r");
	if (!f)
		return -1;
	size_t n = fread(line, 1, sizeof(line) - 1, f);
	fclose(f);
	line[n] = 0;
	// the start time is field 22, counted after the command name's closing parenthesis
	char *p = strrchr(line, ')');
	for (int field = 2; p && field < 22; field++)
		p = strchr(p + 1, ' ');
	if (!p)
		return -1;
	snprintf(out, size, "%s/sandbox/%d-%llu.sb", pdlinux_state_dir(), pid, strtoull(p + 1, NULL, 10));
	return 0;
}

static void publish(void)
{
	char path[4096];

	if (registry_path(getpid(), path, sizeof(path)) != 0)
		return;
	char *slash = strrchr(path, '/');
	*slash = 0;
	mkdir(path, 0700);
	*slash = '/';
	FILE *f = fopen(path, "w");
	if (f) {
		fwrite(sb.blob, 1, sb.size, f);
		fclose(f);
	}
}

static int load_other(int pid, struct profile *out)
{
	char path[4096];
	memset(out, 0, sizeof(*out));
	if (registry_path(pid, path, sizeof(path)) != 0)
		return -1;
	FILE *f = fopen(path, "r");
	if (!f)
		return -1;
	static char buf[4u << 20];
	size_t n = fread(buf, 1, sizeof(buf), f);
	fclose(f);
	return parse(out, buf, n) == 0 ? 0 : -1;
}

static void free_profile(struct profile *p)
{
	for (unsigned i = 0; i < p->count; i++) {
		if (p->rules[i].re_ok)
			regfree(&p->rules[i].re);
		free(p->rules[i].pattern);
	}
	free(p->rules);
	free(p->blob);
}

struct mach_subject {
	const char *name;
	int local, xpc;
	long guest_pid; // the Darwin pid of the process asking
};

// the XPC service a Mach name stands for: the name itself for a service of the system, and for one in the asking
// process's own bundle the name libxpc gives that process's instance of it, <service>.xpc.<pid>. Another process's
// instance is not the asker's service
static int xpc_service_of(const struct mach_subject *m, char *out, size_t size)
{
	size_t n = strlen(m->name);
	const char *dot = strstr(m->name, ".xpc.");
	char *end;

	if (n >= size)
		return 0;
	memcpy(out, m->name, n + 1);
	if (dot && dot > m->name) {
		long pid = strtol(dot + 5, &end, 10);
		if (*end || end == dot + 5 || pid != m->guest_pid)
			return 0;
		out[dot - m->name] = 0;
	}
	return 1;
}

static int match_xpc(const struct rule *r, const struct mach_subject *m)
{
	char service[256];

	if (!m->xpc || !xpc_service_of(m, service, sizeof(service)))
		return 0;
	if (r->filter == F_XPC_NAME)
		return !strcmp(service, r->pattern);
	return r->re_ok && regexec(&r->re, service, 0, NULL, 0) == 0;
}

static int match_mach(const struct rule *r, const void *subject)
{
	const struct mach_subject *m = subject;

	switch (r->filter) {
	case F_ANY: return 1;
	case F_MACH_GLOBAL: return !m->local && !strcmp(m->name, r->pattern);
	case F_MACH_LOCAL: return m->local && !strcmp(m->name, r->pattern);
	// XPC service filters match only a lookup libxpc made of a service, never a plain bootstrap name
	case F_XPC_NAME: case F_XPC_REGEX: return match_xpc(r, m);
	default: return 0;
	}
}

// sandbox_check(pid, operation, type, name): 1 when refused. With no operation, whether the process is sandboxed
long sandbox_query(int pid, long guest_pid, const char *operation, int type, const char *name, uint32_t flags, uint64_t *answer)
{
	struct profile other, *pr = &sb;
	int mine = pid == 0 || pid == getpid();

	*answer = 0;
	if (!mine) {
		if (load_other(pid, &other) != 0)
			return 0;
		pr = &other;
	}
	if (!operation) {
		*answer = !(flags & 0x80000000u) && pr->active;
	} else if (pr->active && !strcmp(operation, "mach-lookup") && name && (type == 2 || type == 3 || type == SB_CHECK_XPC)) {
		struct mach_subject m = { name, type == 3, type == SB_CHECK_XPC, guest_pid };
		*answer = !decide_in(pr, SB_MACH_LOOKUP, match_mach, &m);
		if (*answer)
			pd_log("sandbox: pid %d may not look up %s\n", pid, name);
	}
	if (!mine)
		free_profile(&other);
	return 0;
}
