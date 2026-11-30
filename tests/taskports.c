// taskports.c - task ports for other processes under pdlinux: task_for_pid, task and thread info, regions, memory
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures;
#define CHECK(ok, what) do { if (ok) printf("ok %s\n", what); else { printf("FAIL %s\n", what); failures++; } } while (0)

extern char **environ;
// in libSystem, the SDK headers here do not declare it
extern kern_return_t task_read_for_pid(mach_port_t target, int pid, mach_port_t *task);

// the child's value the parent reads and writes through the task port
static volatile uint64_t marker = 0x50445441534b5031ull;

static int child(int fd)
{
	uint64_t addr = (uint64_t)&marker;

	if (write(fd, &addr, sizeof(addr)) != sizeof(addr))
		return 1;
	close(fd);
	// wait for the parent's write, then report what is there
	while (marker == 0x50445441534b5031ull)
		usleep(10000);
	return marker == 0x1122334455667788ull ? 0 : 2;
}

int main(int argc, char **argv)
{
	if (argc == 3 && !strcmp(argv[1], "child"))
		return child(atoi(argv[2]));

	int p[2];
	if (pipe(p) != 0)
		return 1;
	char fdarg[16];
	snprintf(fdarg, sizeof(fdarg), "%d", p[1]);
	char *args[] = { argv[0], "child", fdarg, NULL };
	pid_t pid;
	CHECK(posix_spawn(&pid, argv[0], NULL, NULL, args, environ) == 0, "spawned the child");
	close(p[1]);
	uint64_t addr = 0;
	CHECK(read(p[0], &addr, sizeof(addr)) == sizeof(addr), "the child named its marker");

	mach_port_t task = MACH_PORT_NULL;
	kern_return_t kr = task_for_pid(mach_task_self(), pid, &task);
	CHECK(kr == KERN_SUCCESS && task != MACH_PORT_NULL && task != mach_task_self(), "task_for_pid of the child");
	mach_port_t rtask = MACH_PORT_NULL;
	CHECK(task_read_for_pid(mach_task_self(), pid, &rtask) == KERN_SUCCESS && rtask == task, "task_read_for_pid names the same port");
	mach_port_deallocate(mach_task_self(), rtask);
	int back = 0;
	CHECK(pid_for_task(task, &back) == KERN_SUCCESS && back == pid, "pid_for_task gives the child's pid");
	mach_port_t none;
	CHECK(task_for_pid(mach_task_self(), 99999, &none) != KERN_SUCCESS, "task_for_pid of no process fails");

	struct task_basic_info_64 bi;
	mach_msg_type_number_t count = TASK_BASIC_INFO_64_COUNT;
	kr = task_info(task, TASK_BASIC_INFO_64, (task_info_t)&bi, &count);
	CHECK(kr == KERN_SUCCESS && bi.virtual_size > bi.resident_size && bi.resident_size > 0, "task_info basic: sizes");
	struct mach_task_basic_info mbi;
	count = MACH_TASK_BASIC_INFO_COUNT;
	CHECK(task_info(task, MACH_TASK_BASIC_INFO, (task_info_t)&mbi, &count) == KERN_SUCCESS && mbi.resident_size > 0,
	      "task_info mach basic");
	task_thread_times_info_data_t tt;
	count = TASK_THREAD_TIMES_INFO_COUNT;
	CHECK(task_info(task, TASK_THREAD_TIMES_INFO, (task_info_t)&tt, &count) == KERN_SUCCESS, "task_info thread times");
	task_events_info_data_t ev;
	count = TASK_EVENTS_INFO_COUNT;
	CHECK(task_info(task, TASK_EVENTS_INFO, (task_info_t)&ev, &count) == KERN_SUCCESS && ev.faults > 0, "task_info events: faults");
	task_vm_info_data_t vm;
	count = TASK_VM_INFO_COUNT;
	CHECK(task_info(task, TASK_VM_INFO, (task_info_t)&vm, &count) == KERN_SUCCESS && vm.phys_footprint > 0, "task_info vm: footprint");

	thread_act_array_t threads;
	mach_msg_type_number_t tcnt = 0;
	CHECK(task_threads(task, &threads, &tcnt) == KERN_SUCCESS && tcnt >= 1, "task_threads of the child");
	if (tcnt >= 1) {
		thread_basic_info_data_t th;
		count = THREAD_BASIC_INFO_COUNT;
		kr = thread_info(threads[0], THREAD_BASIC_INFO, (thread_info_t)&th, &count);
		CHECK(kr == KERN_SUCCESS && th.run_state >= TH_STATE_RUNNING && th.run_state <= TH_STATE_HALTED, "thread_info basic: a run state");
		for (mach_msg_type_number_t i = 0; i < tcnt; i++)
			mach_port_deallocate(mach_task_self(), threads[i]);
		mach_vm_deallocate(mach_task_self(), (mach_vm_address_t)threads, tcnt * sizeof(*threads));
	}
	thread_basic_info_data_t self;
	count = THREAD_BASIC_INFO_COUNT;
	CHECK(thread_info(mach_thread_self(), THREAD_BASIC_INFO, (thread_info_t)&self, &count) == KERN_SUCCESS &&
	      self.run_state == TH_STATE_RUNNING, "thread_info of the own thread: running");

	mach_vm_address_t raddr = addr;
	mach_vm_size_t rsize = 0;
	vm_region_basic_info_data_64_t rb;
	mach_port_t object = MACH_PORT_NULL;
	count = VM_REGION_BASIC_INFO_COUNT_64;
	kr = mach_vm_region(task, &raddr, &rsize, VM_REGION_BASIC_INFO_64, (vm_region_info_t)&rb, &count, &object);
	CHECK(kr == KERN_SUCCESS && raddr <= addr && addr < raddr + rsize && (rb.protection & VM_PROT_WRITE), "mach_vm_region finds the marker's region");
	natural_t depth = 0;
	vm_region_submap_info_data_64_t sub;
	raddr = 0;
	count = VM_REGION_SUBMAP_INFO_COUNT_64;
	CHECK(mach_vm_region_recurse(task, &raddr, &rsize, &depth, (vm_region_recurse_info_t)&sub, &count) == KERN_SUCCESS && rsize > 0,
	      "mach_vm_region_recurse from 0");

	uint64_t got = 0;
	mach_vm_size_t outsize = 0;
	kr = mach_vm_read_overwrite(task, addr, sizeof(got), (mach_vm_address_t)&got, &outsize);
	if (kr == KERN_PROTECTION_FAILURE)
		printf("note: the host does not let this process read the child's memory (ptrace_scope)\n");
	CHECK(kr == KERN_SUCCESS && outsize == 8 && got == 0x50445441534b5031ull, "mach_vm_read_overwrite reads the marker");
	vm_offset_t data = 0;
	mach_msg_type_number_t dcnt = 0;
	kr = mach_vm_read(task, addr, 8, &data, &dcnt);
	CHECK(kr == KERN_SUCCESS && dcnt == 8 && *(uint64_t *)data == 0x50445441534b5031ull, "mach_vm_read reads the marker");
	if (kr == KERN_SUCCESS)
		mach_vm_deallocate(mach_task_self(), data, dcnt);
	uint64_t value = 0x1122334455667788ull;
	kr = mach_vm_write(task, addr, (vm_offset_t)&value, 8);
	CHECK(kr == KERN_SUCCESS, "mach_vm_write the marker");
	if (kr != KERN_SUCCESS)
		kill(pid, SIGKILL);

	processor_set_name_array_t psets;
	mach_msg_type_number_t pcnt = 0;
	CHECK(host_processor_sets(mach_host_self(), &psets, &pcnt) == KERN_SUCCESS && pcnt == 1, "host_processor_sets: one set");
	processor_set_t pset = MACH_PORT_NULL;
	CHECK(pcnt && host_processor_set_priv(mach_host_self(), psets[0], &pset) == KERN_SUCCESS, "host_processor_set_priv");
	task_array_t tasks;
	mach_msg_type_number_t ncnt = 0;
	int found = 0;
	if (processor_set_tasks(pset, &tasks, &ncnt) == KERN_SUCCESS) {
		for (mach_msg_type_number_t i = 0; i < ncnt; i++) {
			int tp = 0;
			if (pid_for_task(tasks[i], &tp) == KERN_SUCCESS && tp == pid)
				found = 1;
			if (tasks[i] != mach_task_self())
				mach_port_deallocate(mach_task_self(), tasks[i]);
		}
	}
	CHECK(found, "processor_set_tasks lists the child");
	thread_act_array_t all;
	mach_msg_type_number_t acnt = 0;
	CHECK(processor_set_threads(pset, &all, &acnt) == KERN_SUCCESS && acnt >= 2, "processor_set_threads: the parent's and the child's");
	for (mach_msg_type_number_t i = 0; i < acnt; i++)
		mach_port_deallocate(mach_task_self(), all[i]);

	int mib[CTL_MAXNAME];
	size_t miblen = CTL_MAXNAME;
	cpu_type_t type = 0;
	size_t len = sizeof(type);
	CHECK(sysctlnametomib("sysctl.proc_cputype", mib, &miblen) == 0, "sysctlnametomib sysctl.proc_cputype");
	mib[miblen] = pid;
	CHECK(sysctl(mib, (u_int)miblen + 1, &type, &len, NULL, 0) == 0 && type != 0, "the child's cpu type");

	int status = 0;
	alarm(10);
	waitpid(pid, &status, 0);
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0, "the child saw the written marker");
	mach_port_deallocate(mach_task_self(), task);
	printf("%s\n", failures ? "FAILED" : "PASSED");
	return failures ? 1 : 0;
}
