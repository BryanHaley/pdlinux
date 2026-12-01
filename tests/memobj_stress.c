// memobj_stress.c - memory entries made, shared read-only, mapped and given up many times over, as Chromium does for its shared memory
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#include <dirent.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int open_fds(void)
{
	DIR *d = opendir("/dev/fd");
	int n = 0;

	while (d && readdir(d))
		n++;
	if (d)
		closedir(d);
	return n;
}

int main(void)
{
	int start = open_fds(), failed = 0;

	for (int i = 0; i < 4000 && !failed; i++) {
		mach_port_t rw = MACH_PORT_NULL, ro = MACH_PORT_NULL;
		memory_object_size_t size = (1 + i % 64) * 4096 + (i % 7) * 100;
		mach_vm_address_t a = 0, b = 0;
		kern_return_t kr;

		kr = mach_make_memory_entry_64(mach_task_self(), &size, 0, MAP_MEM_NAMED_CREATE | VM_PROT_READ | VM_PROT_WRITE, &rw, MACH_PORT_NULL);
		if (kr != KERN_SUCCESS) { printf("FAIL %d make rw kr=%d\n", i, kr); failed = 1; break; }
		kr = mach_vm_map(mach_task_self(), &a, size, 0, VM_FLAGS_ANYWHERE, rw, 0, FALSE, VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE, VM_INHERIT_NONE);
		if (kr != KERN_SUCCESS) { printf("FAIL %d map rw kr=%d\n", i, kr); failed = 1; break; }
		memory_object_size_t rsize = size;
		kr = mach_make_memory_entry_64(mach_task_self(), &rsize, a, VM_PROT_READ | MAP_MEM_VM_SHARE, &ro, MACH_PORT_NULL);
		if (kr != KERN_SUCCESS) { printf("FAIL %d make ro kr=%d\n", i, kr); failed = 1; break; }
		mach_port_deallocate(mach_task_self(), rw);
		kr = mach_vm_map(mach_task_self(), &b, size, 0, VM_FLAGS_ANYWHERE, ro, 0, FALSE, VM_PROT_READ, VM_PROT_READ, VM_INHERIT_NONE);
		if (kr != KERN_SUCCESS) { printf("FAIL %d map ro kr=%d\n", i, kr); failed = 1; break; }
		strcpy((char *)a, "x");
		if (((char *)b)[0] != 'x') { printf("FAIL %d not shared\n", i); failed = 1; break; }
		mach_vm_deallocate(mach_task_self(), b, size);
		mach_vm_deallocate(mach_task_self(), a, size);
		mach_port_deallocate(mach_task_self(), ro);
	}
	int end = open_fds();
	printf("fds %d -> %d\n", start, end);
	if (end > start + 8) { printf("FAIL descriptors leaked\n"); failed = 1; }
	printf(failed ? "memobj_stress: FAIL\n" : "memobj_stress: ok\n");
	return failed;
}
