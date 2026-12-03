// darwin_syscalls.h - Darwin system call emulation on Linux, through Syscall User Dispatch
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#ifndef PDLINUX_DARWIN_SYSCALLS_H
#define PDLINUX_DARWIN_SYSCALLS_H

// installs the trap handler and turns dispatch on, with the loader's own calls still let through
void darwin_syscalls_start(void);
void pdlinux_register_schemes(const char *exe);
const char *pdlinux_guest_path_in_root(const char *host, char *out, size_t size);
const char *pdlinux_guest_path(const char *host, char *out, size_t size);
const char *pdlinux_root_lookup(const char *guest, char *out, size_t size);
// where /var and /private live for the guest
const char *pdlinux_state_dir(void);

// from now on the program's syscall instructions trap into the emulation
void darwin_syscalls_block(void);

// a diagnostic line: stderr, or the file named by PDLINUX_LOG so a program's own terminal stays quiet
void pd_log(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
void pd_describe_fault(const char *what, unsigned long addr);

#endif
