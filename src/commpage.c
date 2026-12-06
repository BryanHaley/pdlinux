// commpage.c - the page macOS maps at a fixed address in every x86_64 process: CPU facts and the clock that mach_absolute_time reads
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#define _GNU_SOURCE
#include "arch.h"
#ifndef PD_ARM64
#include <cpuid.h>
#endif
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>
#ifndef PD_ARM64
#include <x86intrin.h>
#endif

#include "darwin_syscalls.h"
#include "commpage.h"

#ifdef PD_ARM64
// offsets from xnu's osfmk/arm/cpu_capabilities.h: a 16 KiB page at the top of the first 64 GiB and a read-only one below it
#define COMMPAGE_BASE 0x0000000FFFFFC000ULL
#define COMMPAGE_RO_BASE 0x0000000FFFFF4000ULL
#define COMMPAGE_SIZE 0x4000
#define OFF_SIGNATURE 0x000
#define OFF_CPU_CAPABILITIES64 0x010
#define OFF_VERSION 0x01e
#define OFF_CPU_CAPABILITIES 0x020
#define OFF_NCPUS 0x022
#define OFF_USER_PAGE_SHIFT_32 0x024
#define OFF_USER_PAGE_SHIFT_64 0x025
#define OFF_CACHE_LINESIZE 0x026
#define OFF_CPU_CLUSTERS 0x02f
#define OFF_ACTIVE_CPUS 0x034
#define OFF_PHYSICAL_CPUS 0x035
#define OFF_LOGICAL_CPUS 0x036
#define OFF_KERNEL_PAGE_SHIFT 0x037
#define OFF_MEMORY_SIZE 0x038
#define OFF_USER_TIMEBASE 0x090
#define OFF_APPROX_TIME_SUPPORTED 0x0c8
#define COMMPAGE_VERSION 3

static void fill_page(uint8_t *page, long ncpus, uint64_t memory)
{
	memcpy(page + OFF_SIGNATURE, "commpage 64-bit", 16);
	*(uint16_t *)(page + OFF_VERSION) = COMMPAGE_VERSION;
	page[OFF_NCPUS] = (uint8_t)(ncpus > 255 ? 255 : ncpus);
	page[OFF_USER_PAGE_SHIFT_32] = page[OFF_USER_PAGE_SHIFT_64] = page[OFF_KERNEL_PAGE_SHIFT] = 14;
	*(uint16_t *)(page + OFF_CACHE_LINESIZE) = 64;
	page[OFF_CPU_CLUSTERS] = 1;
	page[OFF_ACTIVE_CPUS] = page[OFF_PHYSICAL_CPUS] = page[OFF_LOGICAL_CPUS] = page[OFF_NCPUS];
	*(uint64_t *)(page + OFF_MEMORY_SIZE) = memory;
	// no user timebase: mach_absolute_time traps and the answer is nanoseconds, as on x86
	page[OFF_USER_TIMEBASE] = 0;
	page[OFF_APPROX_TIME_SUPPORTED] = 0;
}

void commpage_map(void)
{
	long ncpus = pdlinux_cpus();
	uint64_t memory = (uint64_t)sysconf(_SC_PHYS_PAGES) * (uint64_t)sysconf(_SC_PAGESIZE);
	uint64_t bases[2] = { COMMPAGE_BASE, COMMPAGE_RO_BASE };

	for (int i = 0; i < 2; i++) {
		uint8_t *page = mmap((void *)bases[i], COMMPAGE_SIZE, PROT_READ | PROT_WRITE,
		                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);

		if (page == MAP_FAILED || (uint64_t)page != bases[i]) {
			pd_log("pdlinux: cannot map the commpage at %llx\n", (unsigned long long)bases[i]);
			return;
		}
		fill_page(page, ncpus, memory);
		mprotect(page, COMMPAGE_SIZE, PROT_READ);
	}
}
#else
// offsets and bits from xnu's osfmk/i386/cpu_capabilities.h
#define COMMPAGE_BASE 0x7fffffe00000ULL
#define COMMPAGE_SIZE 0x2000
#define OFF_SIGNATURE 0x000
#define OFF_CPU_CAPABILITIES64 0x010
#define OFF_VERSION 0x01e
#define OFF_CPU_CAPABILITIES 0x020
#define OFF_NCPUS 0x022
#define OFF_CACHE_LINESIZE 0x026
#define OFF_ACTIVE_CPUS 0x034
#define OFF_PHYSICAL_CPUS 0x035
#define OFF_LOGICAL_CPUS 0x036
#define OFF_CPU_CLUSTERS 0x037
#define OFF_MEMORY_SIZE 0x038
#define OFF_CPUFAMILY 0x040
#define OFF_KERNEL_PAGE_SHIFT 0x04d
#define OFF_USER_PAGE_SHIFT_64 0x04e
#define OFF_NT_TSC_BASE 0x050
#define OFF_NT_SCALE 0x058
#define OFF_NT_SHIFT 0x05c
#define OFF_NT_NS_BASE 0x060
#define OFF_NT_GENERATION 0x068
#define OFF_GTOD_GENERATION 0x06c
#define COMMPAGE_VERSION 14

#define kHasMMX 0x00000001
#define kHasSSE 0x00000002
#define kHasSSE2 0x00000004
#define kHasSSE3 0x00000008
#define kCache64 0x00000020
#define kHasSupplementalSSE3 0x00000100
#define k64Bit 0x00000200
#define kHasSSE4_1 0x00000400
#define kHasSSE4_2 0x00000800
#define kHasAES 0x00001000
#define kUP 0x00008000
#define kNumCPUsShift 16
#define kHasAVX1_0 0x01000000
#define kHasRDRAND 0x02000000
#define kHasF16C 0x04000000
#define kHasENFSTRG 0x08000000
#define kHasFMA 0x10000000
#define kHasAVX2_0 0x20000000
#define kHasBMI1 0x40000000
#define kHasBMI2 0x80000000

static uint64_t capabilities(unsigned ncpus)
{
	unsigned a = 0, b = 0, c = 0, d = 0;
	uint64_t caps = kHasMMX | kHasSSE | kHasSSE2 | kCache64 | k64Bit;

	__get_cpuid(1, &a, &b, &c, &d);
	if (c & bit_SSE3) caps |= kHasSSE3;
	if (c & bit_SSSE3) caps |= kHasSupplementalSSE3;
	if (c & bit_SSE4_1) caps |= kHasSSE4_1;
	if (c & bit_SSE4_2) caps |= kHasSSE4_2;
	if (c & bit_AES) caps |= kHasAES;
	if (c & bit_AVX) caps |= kHasAVX1_0;
	if (c & bit_RDRND) caps |= kHasRDRAND;
	if (c & bit_F16C) caps |= kHasF16C;
	if (c & bit_FMA) caps |= kHasFMA;
	if (__get_cpuid_count(7, 0, &a, &b, &c, &d)) {
		if (b & bit_AVX2) caps |= kHasAVX2_0;
		if (b & bit_BMI) caps |= kHasBMI1;
		if (b & bit_BMI2) caps |= kHasBMI2;
		if (b & (1u << 9)) caps |= kHasENFSTRG; // ERMS
	}
	if (ncpus == 1)
		caps |= kUP;
	caps |= (uint64_t)(ncpus > 255 ? 255 : ncpus) << kNumCPUsShift;
	return caps;
}

static uint64_t monotonic_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ull + ts.tv_nsec;
}

// nanotime = ((tsc - tsc_base) * scale >> 32) + ns_base, so scale is nanoseconds per tick as a 32.32 fraction
static void set_clock(uint8_t *page)
{
	uint64_t ns0 = monotonic_ns(), tsc0 = __rdtsc(), ns1, tsc1;

	do {
		ns1 = monotonic_ns();
	} while (ns1 - ns0 < 20000000);
	tsc1 = __rdtsc();
	double ns_per_tick = (double)(ns1 - ns0) / (double)(tsc1 - tsc0);
	uint32_t scale = (uint32_t)(ns_per_tick * 4294967296.0);

	*(uint64_t *)(page + OFF_NT_TSC_BASE) = tsc1;
	*(uint32_t *)(page + OFF_NT_SCALE) = scale;
	*(uint32_t *)(page + OFF_NT_SHIFT) = 0;
	*(uint64_t *)(page + OFF_NT_NS_BASE) = ns1;
	// a nonzero generation says the values are valid; gettimeofday's stays 0 so it takes the system call
	*(uint32_t *)(page + OFF_NT_GENERATION) = 1;
	*(uint32_t *)(page + OFF_GTOD_GENERATION) = 0;
}

void commpage_map(void)
{
	long ncpus = pdlinux_cpus();
	uint64_t memory = (uint64_t)sysconf(_SC_PHYS_PAGES) * (uint64_t)sysconf(_SC_PAGESIZE);
	uint8_t *page = mmap((void *)COMMPAGE_BASE, COMMPAGE_SIZE, PROT_READ | PROT_WRITE,
	                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);

	// a host that keeps this address for itself (elftrans on macOS, where it is the host's commpage) places the page
	// elsewhere and points the Darwin code it maps there: the page is filled where it was put
	if (page == MAP_FAILED) {
		pd_log("pdlinux: cannot map the commpage at %llx\n", COMMPAGE_BASE);
		return;
	}
	uint64_t caps = capabilities((unsigned)ncpus);

	memcpy(page + OFF_SIGNATURE, "commpage 64-bit", 16);
	*(uint64_t *)(page + OFF_CPU_CAPABILITIES64) = caps;
	*(uint16_t *)(page + OFF_VERSION) = COMMPAGE_VERSION;
	*(uint32_t *)(page + OFF_CPU_CAPABILITIES) = (uint32_t)caps;
	page[OFF_NCPUS] = (uint8_t)(ncpus > 255 ? 255 : ncpus);
	*(uint16_t *)(page + OFF_CACHE_LINESIZE) = 64;
	page[OFF_ACTIVE_CPUS] = page[OFF_PHYSICAL_CPUS] = page[OFF_LOGICAL_CPUS] = page[OFF_NCPUS];
	page[OFF_CPU_CLUSTERS] = 1;
	*(uint64_t *)(page + OFF_MEMORY_SIZE) = memory;
	*(uint32_t *)(page + OFF_CPUFAMILY) = 0;
	// 4 KB pages: mach_init sets vm_page_shift from this, and malloc sizes everything from it
	page[OFF_KERNEL_PAGE_SHIFT] = page[OFF_USER_PAGE_SHIFT_64] = 12;
	set_clock(page);
	// read-only to the program, as on macOS
	mprotect(page, COMMPAGE_SIZE, PROT_READ);
}

#endif

// the CPU count the program is told: the host's, or PDLINUX_CPUS for testing
long pdlinux_cpus(void)
{
	const char *e = getenv("PDLINUX_CPUS");

	return e ? atol(e) : sysconf(_SC_NPROCESSORS_ONLN);
}
