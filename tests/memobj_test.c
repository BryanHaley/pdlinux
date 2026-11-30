// memobj_test.c - memory entries under pdlinux: made, mapped twice, shared with a forked child
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <stdio.h>
#include <string.h>
#include <spawn.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures;
#define CHECK(ok, what) do { if (ok) printf("ok %s\n", what); else { printf("FAIL %s\n", what); failures++; } } while (0)

extern char **environ;

// the child of the spawn test: looks the entry up through the registered ports and writes to it
static int child(void)
{
	mach_port_t *ports = NULL;
	mach_msg_type_number_t count = 0;
	mach_vm_address_t c = 0;
	kern_return_t kr = mach_ports_lookup(mach_task_self(), &ports, &count);

	printf("child: lookup kr=%d count=%u port0=%x\n", kr, count, count ? ports[0] : 0);
	if (kr != KERN_SUCCESS || count == 0 || ports[0] == MACH_PORT_NULL)
		return 1;
	kr = mach_vm_map(mach_task_self(), &c, 3 * 4096, 0, VM_FLAGS_ANYWHERE, ports[0], 0, FALSE, VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE, VM_INHERIT_NONE);
	printf("child: map kr=%d\n", kr);
	if (kr != KERN_SUCCESS)
		return 1;
	strcpy((char *)c, "from a spawned child");
	return 0;
}

int main(int argc, char **argv)
{
	if (argc > 1)
		return child();
	mach_port_t entry = MACH_PORT_NULL;
	memory_object_size_t size = 3 * 4096;
	mach_vm_address_t a = 0, b = 0;
	kern_return_t kr;

	kr = mach_make_memory_entry_64(mach_task_self(), &size, 0, MAP_MEM_NAMED_CREATE | VM_PROT_READ | VM_PROT_WRITE, &entry, MACH_PORT_NULL);
	printf("make entry kr=%d size=%llu port=%x\n", kr, (unsigned long long)size, entry);
	CHECK(kr == KERN_SUCCESS && entry != MACH_PORT_NULL, "make a memory entry");
	if (kr != KERN_SUCCESS)
		return 1;
	kr = mach_vm_map(mach_task_self(), &a, size, 0, VM_FLAGS_ANYWHERE, entry, 0, FALSE, VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE, VM_INHERIT_NONE);
	printf("map a kr=%d at %llx\n", kr, (unsigned long long)a);
	CHECK(kr == KERN_SUCCESS, "map the entry");
	kr = mach_vm_map(mach_task_self(), &b, size, 0, VM_FLAGS_ANYWHERE, entry, 0, FALSE, VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE, VM_INHERIT_NONE);
	CHECK(kr == KERN_SUCCESS && a != b, "map it again elsewhere");
	if (a && b) {
		strcpy((char *)a, "shared pages");
		CHECK(strcmp((char *)b, "shared pages") == 0, "both mappings see one memory");
	}
	int st;
	{
		mach_port_t reg[1] = { entry };
		pid_t pid;
		char *args[] = { argv[0], "child", NULL };

		CHECK(mach_ports_register(mach_task_self(), reg, 1) == KERN_SUCCESS, "registered the entry for children");
		{
			mach_port_t *got = NULL;
			mach_msg_type_number_t n = 0;

			mach_ports_lookup(mach_task_self(), &got, &n);
			CHECK(n > 0 && got[0] == entry, "the registered port reads back in the same task");
		}
		if (posix_spawn(&pid, argv[0], NULL, NULL, args, environ) == 0) {
			waitpid(pid, &st, 0);
			CHECK(st == 0, "a spawned child looked the entry up");
			CHECK(strcmp((char *)a, "from a spawned child") == 0, "the spawned child's write shows in the parent");
		} else
			CHECK(0, "spawned a child");
	}
	if (failures)
		printf("memobj_test: %d failures\n", failures);
	else
		printf("memobj_test: ok\n");
	return failures != 0;
}
