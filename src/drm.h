// drm.h - the host's DRM render nodes for Darwin programs
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#ifndef PDLINUX_DRM_H
#define PDLINUX_DRM_H

// a drm, sync_file or dma-buf ioctl in Darwin's numbering, sent to the host; -ENOTTY for any other request
long pdlinux_drm_ioctl(int fd, unsigned long req, void *arg);

// kern.pd_dri.major (an int) and kern.pd_dri.devices (text), 0 or -ENOENT
int pdlinux_drm_sysctl(const char *name, int *ival, const char **sval);

// fcntl F_PD_SAMEFILE (0x5044), as PureDarwin's mesa asks it: the same open file description
long pdlinux_same_file(int fd1, int fd2);

#endif
