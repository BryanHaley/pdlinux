// attrlist.c - getattrlist and fgetattrlist: file attributes packed in the order of the caller's bitmap
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <sys/syscall.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <time.h>
#include <unistd.h>

#include "attrlist.h"

long uid_out(long uid);
long gid_out(long gid);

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

// the directory and file attributes this answers
#define DIR_KNOWN 0x3f
#define FILE_KNOWN 0x3fef
#define CMN_ERROR 0x20000000
#define CMN_USERACCESS 0x200000

// the entries in a directory, not counting . and ..
static uint32_t entry_count(int dirfd, const char *name)
{
	uint32_t n = 0;
	int fd = openat(dirfd, name, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (fd < 0)
		return 0;
	char b[4096];
	long r;
	while ((r = syscall(SYS_getdents64, fd, b, sizeof(b))) > 0)
		for (long o = 0; o < r;) {
			struct linux_dirent64 { uint64_t ino; int64_t off; uint16_t reclen; uint8_t type; char name[]; } *d = (void *)(b + o);
			if (strcmp(d->name, ".") && strcmp(d->name, ".."))
				n++;
			o += d->reclen;
		}
	close(fd);
	return n;
}

static uint32_t *put_val(uint32_t *w, uint64_t v, int size)
{
	memcpy(w, &v, size);
	return w + size / 4;
}

// one object's attributes in the order of the caller's lists, the length word first and the name's text last,
// bulk entries are padded to 8 bytes and may leave out what the file does not have, 0 when out is too small
static size_t pack(const struct attrlist *al, const struct stat *st, const char *name, int at_fd, const char *at_name,
                   uint32_t error, unsigned long options, int bulk, uint8_t *out, size_t cap)
{
	uint32_t c = al->common;
	int isdir = S_ISDIR(st->st_mode), inval = options & FSOPT_PACK_INVAL_ATTRS;
	uint32_t dir = isdir ? al->dir & DIR_KNOWN : 0, file = !isdir ? al->file & FILE_KNOWN : 0;
	uint32_t known = CMN_KNOWN | CMN_ERROR | CMN_USERACCESS;
	uint32_t ret = c & known;
	if (error == 0 && !inval)
		ret &= ~CMN_ERROR;
	if (error)
		ret = (c & (CMN_NAME | CMN_ERROR)) | CMN_RETURNED_ATTRS, dir = file = 0;
	uint32_t *w = (uint32_t *)out;
	uint32_t *length = w++;

	memset(out, 0, cap < 512 ? cap : 512);
	if (c & CMN_RETURNED_ATTRS) {
		*w++ = ret;
		*w++ = 0, *w++ = dir, *w++ = file, *w++ = 0;
	}
	if (ret & CMN_ERROR)
		*w++ = error;
	uint32_t *name_ref = NULL;
	if (ret & CMN_NAME) {
		name_ref = w;
		w += 2;
	}
	if (error)
		goto name;
	if (ret & CMN_DEVID)
		*w++ = (uint32_t)st->st_dev;
	if (ret & CMN_FSID) {
		*w++ = (uint32_t)st->st_dev;
		*w++ = 0;
	}
	if (ret & CMN_OBJTYPE)
		*w++ = objtype(st->st_mode);
	if (ret & CMN_OBJTAG)
		*w++ = VT_NON_HFS;
	if (ret & CMN_OBJID)
		w = put_val(put_val(w, st->st_ino, 4), 0, 4);
	if (ret & CMN_OBJPERMANENTID)
		w = put_val(put_val(w, st->st_ino, 4), 0, 4);
	if (ret & CMN_PAROBJID)
		w = put_val(put_val(w, 0, 4), 0, 4);
	struct timespec times[4] = { st->st_ctim, st->st_mtim, st->st_ctim, st->st_atim }; // no birth time here: the change time
	uint32_t tbits[4] = { CMN_CRTIME, CMN_MODTIME, CMN_CHGTIME, CMN_ACCTIME };
	for (int i = 0; i < 4; i++)
		if (ret & tbits[i]) {
			memcpy(w, &(int64_t[2]){ times[i].tv_sec, times[i].tv_nsec }, 16);
			w += 4;
		}
	if (ret & CMN_OWNERID)
		*w++ = (uint32_t)uid_out(st->st_uid);
	if (ret & CMN_GRPID)
		*w++ = (uint32_t)gid_out(st->st_gid);
	if (ret & CMN_ACCESSMASK)
		*w++ = st->st_mode;
	if (ret & CMN_FLAGS)
		*w++ = 0;
	if (ret & CMN_USERACCESS) {
		uint32_t a = 0;
		if (at_name && faccessat(at_fd, at_name, R_OK, AT_EACCESS) == 0)
			a |= 4;
		if (at_name && faccessat(at_fd, at_name, W_OK, AT_EACCESS) == 0)
			a |= 2;
		if (at_name && faccessat(at_fd, at_name, X_OK, AT_EACCESS) == 0)
			a |= 1;
		*w++ = a;
	}
	if (ret & CMN_FILEID)
		w = put_val(w, st->st_ino, 8);
	if (ret & CMN_PARENTID)
		w = put_val(w, 0, 8);
	// directory attributes: link count, entry count, mount status, allocated size, block size, data length
	if (dir & 0x1)
		*w++ = (uint32_t)st->st_nlink;
	if (dir & 0x2)
		*w++ = isdir && at_name ? entry_count(at_fd, at_name) : 0;
	if (dir & 0x4)
		*w++ = 0;
	if (dir & 0x8)
		w = put_val(w, isdir ? (uint64_t)st->st_blocks * 512 : 0, 8);
	if (dir & 0x10)
		*w++ = (uint32_t)st->st_blksize;
	if (dir & 0x20)
		w = put_val(w, isdir ? (uint64_t)st->st_size : 0, 8);
	// file attributes: link count, sizes, block size, device type, fork count, the data fork, no resource fork
	if (file & 0x1)
		*w++ = (uint32_t)st->st_nlink;
	if (file & 0x2)
		w = put_val(w, st->st_size, 8);
	if (file & 0x4)
		w = put_val(w, (uint64_t)st->st_blocks * 512, 8);
	if (file & 0x8)
		*w++ = (uint32_t)st->st_blksize;
	if (file & 0x20)
		*w++ = (uint32_t)st->st_rdev;
	if (file & 0x80)
		*w++ = 1;
	if (file & 0x200)
		w = put_val(w, st->st_size, 8);
	if (file & 0x400)
		w = put_val(w, (uint64_t)st->st_blocks * 512, 8);
	if (file & 0x1000)
		w = put_val(w, 0, 8);
	if (file & 0x2000)
		w = put_val(w, 0, 8);
name:
	if (name_ref) {
		size_t n = strlen(name) + 1;
		if ((uint8_t *)w + n + 8 > out + cap)
			return 0;
		name_ref[0] = (uint32_t)((uint8_t *)w - (uint8_t *)name_ref);
		name_ref[1] = (uint32_t)n;
		memcpy(w, name, n);
		w = (uint32_t *)((uint8_t *)w + ((n + 3) & ~(size_t)3));
	}
	size_t len = (uint8_t *)w - out;
	if (bulk)
		len = (len + 7) & ~(size_t)7;
	if (len > cap)
		return 0;
	*length = (uint32_t)len;
	return len;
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
	// volume and fork groups are not answered here
	if ((al->common & ~(CMN_KNOWN | CMN_USERACCESS)) || al->vol || al->fork || (al->dir & ~DIR_KNOWN) || (al->file & ~FILE_KNOWN))
		return -ENOTSUP;
	if (fd >= 0)
		r = fstat(fd, &st);
	else
		r = fstatat(AT_FDCWD, path, &st, options & FSOPT_NOFOLLOW ? AT_SYMLINK_NOFOLLOW : 0);
	if (r != 0)
		return -errno;

	// the last component, as the name of the object
	const char *p = "";
	if (name) {
		p = name;
	} else if (fd < 0) {
		const char *slash = strrchr(path, '/');
		p = slash && slash[1] ? slash + 1 : path;
	}
	uint8_t out[2048];
	size_t len = pack(al, &st, p, AT_FDCWD, fd < 0 ? path : NULL, 0, options, 0, out, sizeof(out));
	if (len == 0)
		return -ENOMEM;
	if (len > size)
		return -ERANGE; // the caller's buffer is too small: Darwin fills in what fits and the length it needed
	memcpy(buf, out, len);
	return 0;
}

// getattrlistbulk: as many entries of the directory as fit, the count back, 0 at the end
long darwin_getattrlistbulk(int fd, const void *attrlist, void *buf, size_t size, uint64_t options)
{
	const struct attrlist *al = attrlist;
	struct stat dst;

	if (!al || al->bitmapcount != ATTR_BIT_MAP_COUNT)
		return -EINVAL;
	if (al->vol || !(al->common & CMN_NAME) || !(al->common & CMN_RETURNED_ATTRS))
		return -EINVAL;
	if (fstat(fd, &dst) != 0)
		return -errno;
	if (!S_ISDIR(dst.st_mode))
		return -ENOTDIR;

	uint8_t *out = buf;
	size_t used = 0;
	long count = 0;
	char raw[8192];
	off_t pos = lseek(fd, 0, SEEK_CUR);
	long r = syscall(SYS_getdents64, fd, raw, sizeof(raw));
	if (r < 0)
		return -errno;
	for (long o = 0; o < r;) {
		struct linux_dirent64 { uint64_t ino; int64_t off; uint16_t reclen; uint8_t type; char name[]; } *d = (void *)(raw + o);
		o += d->reclen;
		if (!strcmp(d->name, ".") || !strcmp(d->name, "..")) {
			pos = d->off;
			continue;
		}
		struct stat st;
		uint32_t err = 0;
		if (fstatat(fd, d->name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
			err = errno;
			memset(&st, 0, sizeof(st));
		}
		size_t n = pack(al, &st, d->name, fd, d->name, err, options, 1, out + used, size - used);
		if (n == 0) {
			if (count == 0)
				count = -ERANGE;
			break;
		}
		used += n;
		count++;
		pos = d->off;
	}
	// the next call starts after the last entry that fit
	lseek(fd, pos, SEEK_SET);
	return count;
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
