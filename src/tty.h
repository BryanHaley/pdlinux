// tty.h - terminal ioctls in Darwin's forms
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#ifndef PDLINUX_TTY_H
#define PDLINUX_TTY_H

long darwin_ioctl(int fd, unsigned long req, void *arg, long (*pid_in)(long), long (*pid_out)(long));

#endif
