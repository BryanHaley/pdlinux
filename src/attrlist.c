// attrlist.c - getattrlist and fgetattrlist: file attributes packed in the order of the caller's bitmap
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>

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
		if (fd < 0) {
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
