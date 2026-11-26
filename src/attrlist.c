// attrlist.c - getattrlist and fgetattrlist: file attributes packed in the order of the caller's bitmap
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <time.h>
#include <unistd.h>

#include "attrlist.h"

// the attribute list the caller passes: a bitmap for each group
struct attrlist {
	uint16_t bitmapcount, reserved;
	uint32_t common, vol, dir, file, fork;
};

#define ATTR_BIT_MAP_COUNT 5
#define FSOPT_NOFOLLOW 0x1
#define FSOPT_PACK_INVAL_ATTRS 0x8

// the common attributes this answers, as the bits getattrlist(2) names them
#define CMN_NAME 0x1
#define CMN_DEVID 0x2
#define CMN_FSID 0x4
#define CMN_OBJTYPE 0x8
#define CMN_OBJTAG 0x10
#define CMN_OBJID 0x20
#define CMN_OBJPERMANENTID 0x40
#define CMN_PAROBJID 0x80
#define CMN_CRTIME 0x200
#define CMN_MODTIME 0x400
#define CMN_CHGTIME 0x800
#define CMN_ACCTIME 0x1000
#define CMN_OWNERID 0x8000
#define CMN_GRPID 0x10000
#define CMN_ACCESSMASK 0x20000
#define CMN_FLAGS 0x40000
#define CMN_FILEID 0x2000000
#define CMN_PARENTID 0x4000000
#define CMN_RETURNED_ATTRS 0x80000000u
#define CMN_KNOWN (CMN_NAME | CMN_DEVID | CMN_FSID | CMN_OBJTYPE | CMN_OBJTAG | CMN_OBJID | CMN_OBJPERMANENTID | CMN_PAROBJID | \
                   CMN_CRTIME | CMN_MODTIME | CMN_CHGTIME | CMN_ACCTIME | CMN_OWNERID | CMN_GRPID | CMN_ACCESSMASK | \
                   CMN_FLAGS | CMN_FILEID | CMN_PARENTID | CMN_RETURNED_ATTRS)

// fsobj_type_t
#define VREG 1
#define VDIR 2
#define VBLK 3
#define VCHR 4
#define VLNK 5
#define VSOCK 6
#define VFIFO 7
#define VT_NON_HFS 16 // the filesystem tag of one that is not HFS

static uint32_t objtype(mode_t m)
{
	switch (m & S_IFMT) {
	case S_IFREG: return VREG;
	case S_IFDIR: return VDIR;
	case S_IFBLK: return VBLK;
	case S_IFCHR: return VCHR;
	case S_IFLNK: return VLNK;
	case S_IFSOCK: return VSOCK;
	case S_IFIFO: return VFIFO;
	}
	return 0;
}

long darwin_getattrlist(int fd, const char *path, const void *attrlist, void *buf, size_t size, unsigned long options)
{
	return darwin_getattrlist_named(fd, path, NULL, attrlist, buf, size, options);
}

long darwin_getattrlist_named(int fd, const char *path, const char *name, const void *attrlist, void *buf, size_t size,
                              unsigned long options)
{
	const struct attrlist *al = attrlist;
	struct stat st;
	int r;

	if (!al || al->bitmapcount != ATTR_BIT_MAP_COUNT)
		return -EINVAL;
	// volume, directory, file and fork groups are not answered here
	if ((al->common & ~CMN_KNOWN) || al->vol || al->dir || al->file || al->fork)
		return -ENOTSUP;
	if (fd >= 0)
		r = fstat(fd, &st);
	else
		r = fstatat(AT_FDCWD, path, &st, options & FSOPT_NOFOLLOW ? AT_SYMLINK_NOFOLLOW : 0);
	if (r != 0)
		return -errno;

	// every attribute lands on a 4-byte boundary after the length word, the name's text follows them all
	uint8_t out[2048];
	uint32_t *w = (uint32_t *)out;
	uint32_t c = al->common;
	uint32_t *length = w++;

	if (c & CMN_RETURNED_ATTRS) {
		*w++ = c & ~CMN_RETURNED_ATTRS;
		*w++ = 0, *w++ = 0, *w++ = 0, *w++ = 0;
	}
	uint32_t *name_ref = NULL;
	if (c & CMN_NAME) {
		name_ref = w;
		w += 2;
	}
	if (c & CMN_DEVID)
		*w++ = (uint32_t)st.st_dev;
	if (c & CMN_FSID) {
		*w++ = (uint32_t)st.st_dev;
		*w++ = 0;
	}
	if (c & CMN_OBJTYPE)
		*w++ = objtype(st.st_mode);
	if (c & CMN_OBJTAG)
		*w++ = VT_NON_HFS;
	if (c & (CMN_OBJID | CMN_OBJPERMANENTID)) {
		if (c & CMN_OBJID) {
			*w++ = (uint32_t)st.st_ino;
			*w++ = 0;
		}
		if (c & CMN_OBJPERMANENTID) {
			*w++ = (uint32_t)st.st_ino;
			*w++ = 0;
		}
	}
	if (c & CMN_PAROBJID) {
		*w++ = 0;
		*w++ = 0;
	}
	struct timespec times[4] = { st.st_ctim, st.st_mtim, st.st_ctim, st.st_atim }; // no birth time here: the change time
	uint32_t tbits[4] = { CMN_CRTIME, CMN_MODTIME, CMN_CHGTIME, CMN_ACCTIME };
	for (int i = 0; i < 4; i++)
		if (c & tbits[i]) {
			memcpy(w, &(int64_t[2]){ times[i].tv_sec, times[i].tv_nsec }, 16);
			w += 4;
		}
	if (c & CMN_OWNERID)
		*w++ = st.st_uid;
	if (c & CMN_GRPID)
		*w++ = st.st_gid;
	if (c & CMN_ACCESSMASK)
		*w++ = st.st_mode;
	if (c & CMN_FLAGS)
		*w++ = 0;
	if (c & CMN_FILEID) {
		uint64_t id = st.st_ino;
		memcpy(w, &id, 8);
		w += 2;
	}
	if (c & CMN_PARENTID) {
		uint64_t id = 0;
		memcpy(w, &id, 8);
		w += 2;
	}
	if (name_ref) {
		// the last component, as the name of the object
		const char *p = "";
		if (name) {
			p = name;
		} else if (fd < 0) {
			const char *slash = strrchr(path, '/');
			p = slash && slash[1] ? slash + 1 : path;
		}
		size_t n = strlen(p) + 1;
		if ((uint8_t *)w + n > out + sizeof(out))
			return -ENOMEM;
		name_ref[0] = (uint32_t)((uint8_t *)w - (uint8_t *)name_ref);
		name_ref[1] = (uint32_t)n;
		memcpy(w, p, n);
		w = (uint32_t *)((uint8_t *)w + ((n + 3) & ~(size_t)3));
	}
	*length = (uint32_t)((uint8_t *)w - out);
	if (*length > size)
		return -ERANGE; // the caller's buffer is too small: Darwin fills in what fits and the length it needed
	memcpy(buf, out, *length);
	return 0;
}

// the attributes setattrlist(2) takes, packed in bit order: times are timespecs, the rest 32-bit words
long darwin_setattrlist(int fd, int dirfd, const char *path, const void *attrlist, const void *buf, size_t size,
                        unsigned long options)
{
	const struct attrlist *al = attrlist;
	const uint8_t *p = buf;
	struct timespec times[2] = { { 0, UTIME_OMIT }, { 0, UTIME_OMIT } };
	uint32_t owner = (uint32_t)-1, group = (uint32_t)-1, mode = (uint32_t)-1, bit;
	int flags = options & FSOPT_NOFOLLOW ? AT_SYMLINK_NOFOLLOW : 0;
	size_t left = size;

	if (al->bitmapcount != ATTR_BIT_MAP_COUNT)
		return -EINVAL;
	if (al->vol || al->dir || al->file || al->fork)
		return -ENOTSUP;
	// each attribute and its size: creation, modification, change, access and backup times, finder info, owner,
	// group, access mask, flags
	static const struct { uint32_t bit; size_t size; } order[] = {
		{ 0x200, 16 }, { 0x400, 16 }, { 0x800, 16 }, { 0x1000, 16 }, { 0x2000, 16 }, { 0x4000, 32 },
		{ 0x8000, 4 }, { 0x10000, 4 }, { 0x20000, 4 }, { 0x40000, 4 },
	};
	for (size_t i = 0; i < sizeof(order) / sizeof(order[0]); i++) {
		bit = order[i].bit;
		if (!(al->common & bit))
			continue;
		if (left < order[i].size)
			return -EINVAL;
		if (bit == 0x400)
			memcpy(&times[1], p, 16);
		else if (bit == 0x1000)
			memcpy(&times[0], p, 16);
		else if (bit == 0x8000)
			memcpy(&owner, p, 4);
		else if (bit == 0x10000)
			memcpy(&group, p, 4);
		else if (bit == 0x20000)
			memcpy(&mode, p, 4);
		p += order[i].size, left -= order[i].size;
	}
	if (al->common & ~(0x200u | 0x400 | 0x800 | 0x1000 | 0x2000 | 0x4000 | 0x8000 | 0x10000 | 0x20000 | 0x40000))
		return -ENOTSUP;
	if ((al->common & (0x400 | 0x1000)) && (fd >= 0 ? futimens(fd, times) : utimensat(dirfd, path, times, flags)) != 0)
		return -errno;
	if ((owner != (uint32_t)-1 || group != (uint32_t)-1) &&
	    (fd >= 0 ? fchown(fd, owner, group) : fchownat(dirfd, path, owner, group, flags)) != 0 && errno != EPERM)
		return -errno;
	if (mode != (uint32_t)-1 && (fd >= 0 ? fchmod(fd, mode & 07777) : fchmodat(dirfd, path, mode & 07777, 0)) != 0)
		return -errno;
	return 0;
}
