// iokit_registry.h - the IOKit registry a program sees: the host GPU as a PCI device with an accelerator
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#ifndef PDLINUX_IOKIT_REGISTRY_H
#define PDLINUX_IOKIT_REGISTRY_H

#include <stdint.h>

// whether name is a registry entry or iterator the registry handed out
int iokit_is_name(uint32_t name);
// answers a device.defs request to the main port or to one of those names, buf holds the request and takes the
// reply. Zero when the routine is not one answered here
int iokit_message(void *buf, uint32_t remote, uint32_t reply, int32_t id, uint32_t size, int trace);

#endif
