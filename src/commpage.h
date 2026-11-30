// commpage.h - the fixed x86_64 commpage, filled from the host before the program runs
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#ifndef PDLINUX_COMMPAGE_H
#define PDLINUX_COMMPAGE_H

void commpage_map(void);

// the CPU count the program sees
long pdlinux_cpus(void);

#endif
