// iokit_registry.c - the host GPU as IOKit shows it: an IOPCIDevice with an accelerator child, read from sysfs
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#include <ctype.h>
#include <dirent.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#include "darwin_syscalls.h"
#include "iokit_registry.h"

#define ENTRY_BASE 0x60000003u
#define ITERATOR_BASE 0x61000003u
#define MAX_ENTRIES 17
#define MAX_PROPS 12
#define MAX_ITERATORS 64
#define MAX_MEMBERS 16

#define KERN_SUCCESS 0
#define IO_RETURN_NO_DEVICE ((int32_t)0xe00002c0)
#define IO_RETURN_BAD_ARGUMENT ((int32_t)0xe00002c2)
#define IO_RETURN_NOT_FOUND ((int32_t)0xe00002f0)
#define MACH_MSGH_BITS_COMPLEX 0x80000000u
#define MACH_MSG_TYPE_PORT_SEND_ONCE 18
#define MACH_MSG_TYPE_PORT_SEND 17

// device.defs: the routines answered here
#define IO_OBJECT_GET_CLASS 2800
#define IO_OBJECT_CONFORMS_TO 2801
#define IO_ITERATOR_NEXT 2802
#define IO_ITERATOR_RESET 2803
#define IO_SERVICE_GET_MATCHING_SERVICES 2804
#define IO_REGISTRY_ENTRY_GET_PROPERTY 2805
#define IO_REGISTRY_ENTRY_FROM_PATH 2809
#define IO_REGISTRY_ENTRY_GET_NAME 2810
#define IO_REGISTRY_ENTRY_GET_PROPERTIES 2811
#define IO_REGISTRY_ENTRY_GET_CHILD_ITERATOR 2813
#define IO_REGISTRY_ENTRY_GET_PARENT_ITERATOR 2814
#define IO_REGISTRY_GET_ROOT_ENTRY 2827
#define IO_OBJECT_GET_RETAIN_COUNT 2830
#define IO_REGISTRY_ENTRY_GET_NAME_IN_PLANE 2843
#define IO_REGISTRY_ENTRY_GET_PROPERTY_RECURSIVELY 2855
#define IO_SERVICE_GET_MATCHING_SERVICE 2873
#define IO_REGISTRY_ENTRY_GET_REGISTRY_ENTRY_ID 2871

struct msg_header {
	uint32_t bits, size, remote, local, voucher;
	int32_t id;
};

static const uint8_t ndr[8] = { 0, 0, 0, 0, 1, 0, 0, 0 };

struct prop {
	char key[32];
	char xml[192];
};

struct entry {
	uint64_t id;
	char name[48];
	const char *classes[6]; // the class and what it descends from, null terminated
	int parent;
	int nprops;
	struct prop props[MAX_PROPS];
};

static struct entry entries[MAX_ENTRIES];
static int nentries;
static pthread_once_t built = PTHREAD_ONCE_INIT;

struct iterator {
	int members[MAX_MEMBERS];
	int count, next;
};

static struct iterator iterators[MAX_ITERATORS];
static unsigned next_iterator;
static pthread_mutex_t iterator_lock = PTHREAD_MUTEX_INITIALIZER;

static void put_prop(struct entry *e, const char *key, const char *xml)
{
	if (e->nprops >= MAX_PROPS)
		return;
	snprintf(e->props[e->nprops].key, sizeof(e->props[0].key), "%s", key);
	snprintf(e->props[e->nprops].xml, sizeof(e->props[0].xml), "%s", xml);
	e->nprops++;
}

static void put_string(struct entry *e, const char *key, const char *value)
{
	char xml[192];

	snprintf(xml, sizeof(xml), "<string>%s</string>", value);
	put_prop(e, key, xml);
}

// four bytes, the way IOKit shows a PCI register: little endian data
static void put_word(struct entry *e, const char *key, uint32_t value)
{
	static const char b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	uint8_t b[4] = { (uint8_t)value, (uint8_t)(value >> 8), (uint8_t)(value >> 16), (uint8_t)(value >> 24) };
	char xml[64];

	snprintf(xml, sizeof(xml), "<data>%c%c%c%c%c%c==</data>", b64[b[0] >> 2], b64[(b[0] & 3) << 4 | b[1] >> 4],
	         b64[(b[1] & 15) << 2 | b[2] >> 6], b64[b[2] & 63], b64[b[3] >> 2], b64[(b[3] & 3) << 4]);
	put_prop(e, key, xml);
}

static int sysfs_hex(const char *dir, const char *file, uint32_t *value)
{
	char path[4200], text[32];
	FILE *f;

	snprintf(path, sizeof(path), "%s/%s", dir, file);
	f = fopen(path, "r");
	if (!f)
		return -1;
	if (!fgets(text, sizeof(text), f)) {
		fclose(f);
		return -1;
	}
	fclose(f);
	*value = (uint32_t)strtoul(text, NULL, 16);
	return 0;
}

static struct entry *add_entry(const char *name, const char *c0, const char *c1, const char *c2, int parent)
{
	struct entry *e;

	if (nentries >= MAX_ENTRIES)
		return NULL;
	e = &entries[nentries];
	memset(e, 0, sizeof(*e));
	e->id = 0x100000100ull + (uint64_t)nentries;
	snprintf(e->name, sizeof(e->name), "%s", name);
	e->classes[0] = c0, e->classes[1] = c1, e->classes[2] = c2;
	e->parent = parent;
	nentries++;
	return e;
}

static void add_gpu(const char *dir, int index)
{
	uint32_t vendor, device, subvendor = 0, subdevice = 0, revision = 0, class_code = 0x30000;
	const char *accel, *prefix;
	char name[48], cls[48];
	struct entry *pci, *acc;

	if (sysfs_hex(dir, "vendor", &vendor) || sysfs_hex(dir, "device", &device))
		return;
	sysfs_hex(dir, "subsystem_vendor", &subvendor);
	sysfs_hex(dir, "subsystem_device", &subdevice);
	sysfs_hex(dir, "revision", &revision);
	sysfs_hex(dir, "class", &class_code);
	switch (vendor) {
	case 0x1002: prefix = "AMD"; break;
	case 0x10de: prefix = "NV"; break;
	case 0x8086: prefix = "Intel"; break;
	default: prefix = "GPU"; break;
	}
	snprintf(name, sizeof(name), "GFX%d", index);
	pci = add_entry(name, "IOPCIDevice", "IOService", "IORegistryEntry", 0);
	if (!pci)
		return;
	put_word(pci, "vendor-id", vendor);
	put_word(pci, "device-id", device);
	put_word(pci, "subsystem-vendor-id", subvendor);
	put_word(pci, "subsystem-id", subdevice);
	put_word(pci, "revision-id", revision);
	put_word(pci, "class-code", class_code);
	put_string(pci, "IOName", "display");
	put_string(pci, "IOClass", "IOPCIDevice");
	accel = "Accelerator";
	snprintf(cls, sizeof(cls), "%s%s", prefix, accel);
	acc = add_entry(cls, NULL, "IOGraphicsAccelerator2", "IOAccelerator", (int)(pci - entries));
	if (!acc)
		return;
	acc->classes[0] = acc->name;
	acc->classes[3] = "IOService";
	acc->classes[4] = "IORegistryEntry";
	put_string(acc, "IOClass", cls);
	put_string(acc, "IOProviderClass", "IOPCIDevice");
	put_string(acc, "IOName", cls);
}

static void build(void)
{
	DIR *d = opendir("/sys/class/drm");
	struct dirent *de;
	static char seen[MAX_ENTRIES][4096];
	int nseen = 0, index = 0;

	add_entry("Root", "IORegistryEntry", NULL, NULL, -1);
	if (!d) {
		pd_log("pdlinux: iokit registry cannot read /sys/class/drm\n");
		return;
	}
	while ((de = readdir(d))) {
		char link[512], real[4096];
		int dup = 0;

		if (strncmp(de->d_name, "renderD", 7))
			continue;
		snprintf(link, sizeof(link), "/sys/class/drm/%s/device", de->d_name);
		if (!realpath(link, real) || nseen >= MAX_ENTRIES)
			continue;
		for (int i = 0; i < nseen; i++)
			dup |= !strcmp(seen[i], real);
		if (dup)
			continue;
		snprintf(seen[nseen++], sizeof(seen[0]), "%s", real);
		add_gpu(real, index++);
	}
	closedir(d);
	pd_log("pdlinux: iokit registry has %d entries\n", nentries);
}

static int is_entry(uint32_t name)
{
	return name >= ENTRY_BASE && ((name - ENTRY_BASE) & 0xff) == 0 && ((name - ENTRY_BASE) >> 8) < MAX_ENTRIES;
}

static int is_iterator(uint32_t name)
{
	return name >= ITERATOR_BASE && ((name - ITERATOR_BASE) & 0xff) == 0 && ((name - ITERATOR_BASE) >> 8) < MAX_ITERATORS;
}

int iokit_is_name(uint32_t name)
{
	return is_entry(name) || is_iterator(name);
}

static uint32_t entry_name(int index)
{
	return ENTRY_BASE + ((uint32_t)index << 8);
}

// the reply forms: a return code, one send right, or a body the caller fills after the NDR and the return code
static uint8_t *reply_start(void *buf, const struct msg_header *req, uint32_t size, uint32_t bits)
{
	struct msg_header *h = buf;

	memset(buf, 0, size);
	h->bits = bits | (MACH_MSG_TYPE_PORT_SEND_ONCE << 8);
	h->size = size;
	h->local = req->local;
	h->id = req->id + 100;
	return buf;
}

static void reply_simple(void *buf, const struct msg_header *req, int32_t ret)
{
	uint8_t *r = reply_start(buf, req, sizeof(struct msg_header) + 12, 0);

	memcpy(r + sizeof(struct msg_header), ndr, 8);
	*(int32_t *)(r + sizeof(struct msg_header) + 8) = ret;
}

static void reply_port(void *buf, const struct msg_header *req, uint32_t name)
{
	uint8_t *r = reply_start(buf, req, sizeof(struct msg_header) + 4 + 12, MACH_MSGH_BITS_COMPLEX);

	*(uint32_t *)(r + sizeof(struct msg_header)) = 1;
	*(uint32_t *)(r + sizeof(struct msg_header) + 4) = name;
	r[sizeof(struct msg_header) + 4 + 10] = MACH_MSG_TYPE_PORT_SEND;
	r[sizeof(struct msg_header) + 4 + 11] = 0;
}

// a c_string out parameter: offset, length with the terminator, then the text padded to four bytes
static void reply_string(void *buf, const struct msg_header *req, const char *text)
{
	uint32_t n = (uint32_t)strlen(text) + 1, padded = (n + 3) & ~3u;
	uint8_t *r = reply_start(buf, req, (uint32_t)sizeof(struct msg_header) + 12 + 8 + padded, 0);
	uint8_t *b = r + sizeof(struct msg_header);

	memcpy(b, ndr, 8);
	((uint32_t *)b)[4] = n;
	memcpy(b + 20, text, n);
}

static void reply_words(void *buf, const struct msg_header *req, const uint32_t *words, int count)
{
	uint8_t *r = reply_start(buf, req, (uint32_t)sizeof(struct msg_header) + 12 + (uint32_t)count * 4, 0);

	memcpy(r + sizeof(struct msg_header), ndr, 8);
	memcpy(r + sizeof(struct msg_header) + 12, words, (size_t)count * 4);
}

// an out of line buffer, the form the registry's properties come in
static void reply_buffer(void *buf, const struct msg_header *req, const char *text)
{
	uint32_t n = (uint32_t)strlen(text);
	void *mem = mmap(NULL, n ? n : 1, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	struct __attribute__((packed)) {
		struct msg_header head;
		uint32_t count;
		uint64_t address;
		uint8_t deallocate, copy, pad, type;
		uint32_t size;
		uint8_t ndr[8];
		uint32_t cnt;
	} *r = buf;

	if (mem == MAP_FAILED) {
		reply_simple(buf, req, IO_RETURN_NO_DEVICE);
		return;
	}
	memcpy(mem, text, n);
	memset(r, 0, sizeof(*r));
	r->head.bits = (MACH_MSG_TYPE_PORT_SEND_ONCE << 8) | MACH_MSGH_BITS_COMPLEX;
	r->head.size = sizeof(*r);
	r->head.local = req->local;
	r->head.id = req->id + 100;
	r->count = 1;
	r->address = (uint64_t)mem;
	r->copy = 1, r->type = 1; // MACH_MSG_VIRTUAL_COPY, MACH_MSG_OOL_DESCRIPTOR
	r->size = n;
	memcpy(r->ndr, ndr, 8);
	r->cnt = n;
}

// the next c_string in a request body: offset, length, the text. The cursor moves past it
static const char *take_string(const uint8_t **cursor, const uint8_t *end)
{
	const uint8_t *p = *cursor;
	uint32_t n;

	if (p + 8 > end)
		return NULL;
	n = ((const uint32_t *)p)[1];
	if (n == 0 || n > 4096 || p + 8 + n > end || p[8 + n - 1] != 0)
		return NULL;
	*cursor = p + 8 + ((n + 3) & ~3u);
	return (const char *)p + 8;
}

static int conforms(const struct entry *e, const char *class)
{
	for (int i = 0; i < 6 && e->classes[i]; i++)
		if (!strcmp(e->classes[i], class))
			return 1;
	return 0;
}

// the text between the first tag after a key and its close, as a plain string
static int xml_value(const char *xml, const char *key, char *out, size_t size)
{
	char tag[96];
	const char *p, *v, *e;

	snprintf(tag, sizeof(tag), "<key>%s</key>", key);
	p = strstr(xml, tag);
	if (!p)
		return 0;
	v = strchr(p + strlen(tag), '>');
	e = v ? strchr(v + 1, '<') : NULL;
	if (!e || (size_t)(e - v - 1) >= size)
		return 0;
	memcpy(out, v + 1, (size_t)(e - v - 1));
	out[e - v - 1] = 0;
	return 1;
}

// a matching dictionary against an entry: each key known here has to agree
static int matches(const struct entry *e, const char *xml)
{
	char v[128];
	int known = 0;

	if (xml_value(xml, "IOProviderClass", v, sizeof(v))) {
		known = 1;
		if (!conforms(e, v))
			return 0;
	}
	if (xml_value(xml, "IOClass", v, sizeof(v))) {
		known = 1;
		if (!conforms(e, v))
			return 0;
	}
	if (xml_value(xml, "IONameMatch", v, sizeof(v))) {
		known = 1;
		if (strcmp(e->name, v) && !conforms(e, v))
			return 0;
	}
	if (xml_value(xml, "IORegistryEntryID", v, sizeof(v))) {
		known = 1;
		if (e->id != strtoull(v, NULL, 0))
			return 0;
	}
	return known;
}

static void dict_xml(const struct entry *e, char *out, size_t size)
{
	size_t n = (size_t)snprintf(out, size, "<dict>");

	for (int i = 0; i < e->nprops && n < size; i++)
		n += (size_t)snprintf(out + n, size - n, "<key>%s</key>%s", e->props[i].key, e->props[i].xml);
	if (n < size)
		snprintf(out + n, size - n, "</dict>");
}

static const char *property(const struct entry *e, const char *key)
{
	for (int i = 0; i < e->nprops; i++)
		if (!strcmp(e->props[i].key, key))
			return e->props[i].xml;
	return NULL;
}

static uint32_t new_iterator(const int *members, int count)
{
	uint32_t slot;
	struct iterator *it;

	pthread_mutex_lock(&iterator_lock);
	slot = next_iterator++ % MAX_ITERATORS;
	it = &iterators[slot];
	it->count = count < MAX_MEMBERS ? count : MAX_MEMBERS;
	memcpy(it->members, members, (size_t)it->count * sizeof(int));
	it->next = 0;
	pthread_mutex_unlock(&iterator_lock);
	return ITERATOR_BASE + (slot << 8);
}

static int entry_of(uint32_t name)
{
	return is_entry(name) ? (int)((name - ENTRY_BASE) >> 8) : -1;
}

int iokit_message(void *buf, uint32_t remote, uint32_t reply, int32_t id, uint32_t size, int trace)
{
	struct msg_header req = { 0, 0, remote, reply, 0, id };
	const uint8_t *body = (const uint8_t *)buf + sizeof(struct msg_header) + 8;
	const uint8_t *end = (const uint8_t *)buf + size;
	const uint8_t *cur = body;
	const char *s, *t;
	int e, members[MAX_MEMBERS], n = 0;
	char text[8192];

	pthread_once(&built, build);
	e = entry_of(remote);
	if (e >= nentries)
		e = -1;
	if (end < body)
		end = body;
	if (trace)
		pd_log("pdlinux:   iokit routine %d on %x\n", id, remote);
	switch (id) {
	case IO_SERVICE_GET_MATCHING_SERVICES:
	case IO_SERVICE_GET_MATCHING_SERVICE:
		if (!(s = take_string(&cur, end))) {
			reply_simple(buf, &req, IO_RETURN_BAD_ARGUMENT);
			return 1;
		}
		if (trace)
			pd_log("pdlinux:   matching %.200s\n", s);
		for (int i = 1; i < nentries && n < MAX_MEMBERS; i++)
			if (matches(&entries[i], s))
				members[n++] = i;
		if (trace)
			pd_log("pdlinux:   %d of %d entries match\n", n, nentries);
		if (id == IO_SERVICE_GET_MATCHING_SERVICE) {
			if (n == 0)
				reply_simple(buf, &req, IO_RETURN_NOT_FOUND);
			else
				reply_port(buf, &req, entry_name(members[0]));
		} else
			reply_port(buf, &req, new_iterator(members, n));
		return 1;
	case IO_REGISTRY_GET_ROOT_ENTRY:
		reply_port(buf, &req, entry_name(0));
		return 1;
	case IO_REGISTRY_ENTRY_FROM_PATH:
		if ((s = take_string(&cur, end)) && (!strcmp(s, "IOService:/") || !strcmp(s, "/")))
			reply_port(buf, &req, entry_name(0));
		else
			reply_simple(buf, &req, IO_RETURN_NOT_FOUND);
		return 1;
	case IO_ITERATOR_NEXT:
	case IO_ITERATOR_RESET: {
		struct iterator *it;
		int member = -1;

		if (!is_iterator(remote)) {
			reply_simple(buf, &req, IO_RETURN_BAD_ARGUMENT);
			return 1;
		}
		it = &iterators[(remote - ITERATOR_BASE) >> 8];
		pthread_mutex_lock(&iterator_lock);
		if (id == IO_ITERATOR_RESET)
			it->next = 0;
		else if (it->next < it->count)
			member = it->members[it->next++];
		pthread_mutex_unlock(&iterator_lock);
		if (id == IO_ITERATOR_RESET)
			reply_simple(buf, &req, KERN_SUCCESS);
		else if (member < 0)
			reply_simple(buf, &req, IO_RETURN_NO_DEVICE);
		else
			reply_port(buf, &req, entry_name(member));
		return 1;
	}
	case IO_REGISTRY_ENTRY_GET_PARENT_ITERATOR:
	case IO_REGISTRY_ENTRY_GET_CHILD_ITERATOR:
		if (e < 0) {
			reply_simple(buf, &req, IO_RETURN_BAD_ARGUMENT);
			return 1;
		}
		if (id == IO_REGISTRY_ENTRY_GET_PARENT_ITERATOR) {
			if (entries[e].parent >= 0)
				members[n++] = entries[e].parent;
		} else
			for (int i = 0; i < nentries && n < MAX_MEMBERS; i++)
				if (entries[i].parent == e && i != e)
					members[n++] = i;
		reply_port(buf, &req, new_iterator(members, n));
		return 1;
	case IO_OBJECT_GET_CLASS:
		reply_string(buf, &req, e >= 0 ? entries[e].classes[0] : "IOIterator");
		return 1;
	case IO_OBJECT_CONFORMS_TO: {
		uint32_t yes;

		s = take_string(&cur, end);
		if (e < 0 || !s) {
			reply_simple(buf, &req, IO_RETURN_BAD_ARGUMENT);
			return 1;
		}
		yes = (uint32_t)conforms(&entries[e], s);
		reply_words(buf, &req, &yes, 1);
		return 1;
	}
	case IO_OBJECT_GET_RETAIN_COUNT: {
		uint32_t one = 1;

		reply_words(buf, &req, &one, 1);
		return 1;
	}
	case IO_REGISTRY_ENTRY_GET_NAME:
		if (e < 0)
			reply_simple(buf, &req, IO_RETURN_BAD_ARGUMENT);
		else
			reply_string(buf, &req, entries[e].name);
		return 1;
	case IO_REGISTRY_ENTRY_GET_NAME_IN_PLANE:
		if (e < 0)
			reply_simple(buf, &req, IO_RETURN_BAD_ARGUMENT);
		else
			reply_string(buf, &req, entries[e].name);
		return 1;
	case IO_REGISTRY_ENTRY_GET_REGISTRY_ENTRY_ID: {
		uint32_t w[2];

		if (e < 0) {
			reply_simple(buf, &req, IO_RETURN_BAD_ARGUMENT);
			return 1;
		}
		w[0] = (uint32_t)entries[e].id, w[1] = (uint32_t)(entries[e].id >> 32);
		reply_words(buf, &req, w, 2);
		return 1;
	}
	case IO_REGISTRY_ENTRY_GET_PROPERTIES:
		if (e < 0) {
			reply_simple(buf, &req, IO_RETURN_BAD_ARGUMENT);
			return 1;
		}
		dict_xml(&entries[e], text, sizeof(text));
		reply_buffer(buf, &req, text);
		return 1;
	case IO_REGISTRY_ENTRY_GET_PROPERTY:
	case IO_REGISTRY_ENTRY_GET_PROPERTY_RECURSIVELY: {
		uint32_t options = 0;

		if (e < 0) {
			reply_simple(buf, &req, IO_RETURN_BAD_ARGUMENT);
			return 1;
		}
		if (id == IO_REGISTRY_ENTRY_GET_PROPERTY_RECURSIVELY)
			take_string(&cur, end); // the plane
		s = take_string(&cur, end);
		if (id == IO_REGISTRY_ENTRY_GET_PROPERTY_RECURSIVELY && cur + 4 <= end)
			options = *(const uint32_t *)cur;
		if (!s) {
			reply_simple(buf, &req, IO_RETURN_BAD_ARGUMENT);
			return 1;
		}
		if (trace)
			pd_log("pdlinux:   property %s options %u\n", s, options);
		// kIORegistryIterateRecursively 1 with kIORegistryIterateParents 2 looks up the tree too
		for (int at = e; at >= 0; at = (options & 3) == 3 ? entries[at].parent : -1)
			if ((t = property(&entries[at], s))) {
				reply_buffer(buf, &req, t);
				return 1;
			}
		reply_simple(buf, &req, IO_RETURN_NOT_FOUND);
		return 1;
	}
	default:
		return 0;
	}
}
