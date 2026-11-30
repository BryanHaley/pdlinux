// rootpath.h - guest paths looked up inside the PureDarwin root
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#ifndef PDLINUX_ROOTPATH_H
#define PDLINUX_ROOTPATH_H

#include <stddef.h>

// the host path of an absolute guest path under root, links followed inside the root (the last one too unless
// nofollow): 0 when it is there, 1 when a link led to a missing file (out is where it would be), -errno otherwise
int pd_root_resolve(const char *root, const char *guest, int nofollow, char *out, size_t size);

#endif
