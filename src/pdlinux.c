// pdlinux.c - runs an x86_64 Mach-O program on Linux: maps its segments, builds the stack the macOS kernel would, and jumps to it
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include "arch.h"
#include "commpage.h"
#include "console.h"
#include "machc.h"
#include "machd.h"
#include "vmmap.h"
#include "darwin_syscalls.h"
#include "sandbox.h"

// the Mach-O file format, as it is laid out on disk
#define MH_MAGIC_64 0xfeedfacfu
#ifdef PD_ARM64
#define CPU_TYPE_HOST 0x0100000c
#define ARCH_NAME "arm64"
#else
#define CPU_TYPE_HOST 0x01000007
#define ARCH_NAME "x86_64"
#endif
#define MH_EXECUTE 2
#define MH_DYLINKER 7
#define MH_PIE 0x200000u
#define LC_SEGMENT_64 0x19
#define LC_UNIXTHREAD 0x5
#define LC_MAIN (0x28 | 0x80000000u)
#define LC_LOAD_DYLINKER 0xe
#ifdef PD_ARM64
#define THREAD_STATE_FLAVOR 6 /* ARM_THREAD_STATE64 */
#define THREAD_STATE_PC 32 /* x0-x28, fp, lr, sp, then pc */
#else
#define THREAD_STATE_FLAVOR 4 /* x86_THREAD_STATE64 */
#define THREAD_STATE_PC 16
#endif

struct mach_header_64 {
	uint32_t magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, reserved;
};

struct load_command {
	uint32_t cmd, cmdsize;
};

struct segment_command_64 {
	uint32_t cmd, cmdsize;
	char segname[16];
	uint64_t vmaddr, vmsize, fileoff, filesize;
	int32_t maxprot, initprot;
	uint32_t nsects, flags;
};

struct entry_point_command {
	uint32_t cmd, cmdsize;
	uint64_t entryoff, stacksize;
};

// LC_UNIXTHREAD: flavor, count, then the x86_64 thread state, rip is its 17th register
struct thread_command {
	uint32_t cmd, cmdsize, flavor, count;
	uint64_t regs[34];
};

static void die(const char *what, const char *detail)
{
	fprintf(stderr, "pdlinux: %s%s%s\n", what, detail ? ": " : "", detail ? detail : "");
	exit(127);
}

// VM_PROT_READ 1, WRITE 2, EXECUTE 4 are the same bits as PROT_*
static int prot_of(int32_t vmprot)
{
	return vmprot & (PROT_READ | PROT_WRITE | PROT_EXEC);
}

// where the program's code starts and where it wants to start running
struct image {
	uint64_t slide, text_base, entry;
	int has_main, has_thread, has_dylinker;
	char dylinker[1024];
};

static void map_image(const char *path, struct image *img, int slid)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	struct stat st;
	uint8_t *file;

	if (fd < 0)
		die("cannot open", path);
	if (fstat(fd, &st) != 0 || st.st_size < (off_t)sizeof(struct mach_header_64))
		die("not a Mach-O file", path);
	file = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
	if (file == MAP_FAILED) {
		fprintf(stderr, "pdlinux: cannot read: %s: %s\n", path, strerror(errno));
		exit(127);
	}

	// a universal file holds one Mach-O per architecture, big-endian table in front: take the x86_64 one
	uint8_t *whole = file;
	size_t whole_size = st.st_size;
	uint64_t pick_off = 0, pick_size = 0;
	int found = 0;
	if (file[0] == 0xca && file[1] == 0xfe && file[2] == 0xba && file[3] == 0xbe) {
		uint32_t n = __builtin_bswap32(*(const uint32_t *)(file + 4));
		for (uint32_t i = 0; i < n && 8 + (i + 1) * 20 <= (size_t)st.st_size; i++) {
			const uint32_t *arch = (const void *)(file + 8 + i * 20);
			uint64_t off = __builtin_bswap32(arch[2]), size = __builtin_bswap32(arch[3]);

			if (__builtin_bswap32(arch[0]) == CPU_TYPE_HOST && off + size <= (uint64_t)st.st_size) {
				// arm64e is preferred over plain arm64: the lowering makes either run
				int e = (__builtin_bswap32(arch[1]) & 0xff) == 2;

				if (!found || e) {
					pick_off = off;
					pick_size = size;
					found = 1;
				}
			}
		}
		if (found) {
			file += pick_off;
			st.st_size = pick_size;
		}
	}
	const struct mach_header_64 *mh = (const void *)file;
	if (st.st_size < (off_t)sizeof(*mh) || mh->magic != MH_MAGIC_64 || mh->cputype != CPU_TYPE_HOST)
		die("not an " ARCH_NAME " Mach-O", path);
	if (mh->filetype != MH_EXECUTE && mh->filetype != MH_DYLINKER)
		die("not an executable or dyld", path);
	memset(img, 0, sizeof(*img));

	// dyld goes wherever there's room, like the kernel slides it: reserve its whole span, then place the segments in it
	uint64_t lo = UINT64_MAX, hi = 0;
	const uint8_t *scan = file + sizeof(*mh);
	for (uint32_t i = 0; i < mh->ncmds; i++) {
		const struct load_command *cmd = (const void *)scan;
		if (cmd->cmd == LC_SEGMENT_64) {
			const struct segment_command_64 *seg = (const void *)scan;
			if (seg->vmsize && (seg->initprot || seg->maxprot)) {
				lo = seg->vmaddr < lo ? seg->vmaddr : lo;
				hi = seg->vmaddr + seg->vmsize > hi ? seg->vmaddr + seg->vmsize : hi;
			}
		}
		scan += cmd->cmdsize;
	}
	int map_flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE;
	if (slid && hi > lo) {
		long b = pd_mmap(NULL, hi - lo, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0, 0);
		void *base = (void *)b;
		if (b < 0 && b > -4096)
			die("cannot reserve space for", path);
		img->slide = (uint64_t)base - lo;
		map_flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED;
	}

	const uint8_t *lc = file + sizeof(*mh);
	for (uint32_t i = 0; i < mh->ncmds; i++) {
		const struct load_command *cmd = (const void *)lc;

		if (lc + sizeof(*cmd) > file + st.st_size || cmd->cmdsize < sizeof(*cmd))
			die("truncated load commands", path);
		if (cmd->cmd == LC_SEGMENT_64) {
			const struct segment_command_64 *seg = (const void *)lc;

			// the page-zero guard is a reservation of nothing, Linux keeps low memory unmapped anyway
			if (seg->vmsize == 0 || (seg->initprot == 0 && seg->maxprot == 0))
				goto next;
			uint64_t base = seg->vmaddr + img->slide;
			uint8_t *at = mmap((void *)base, seg->vmsize, PROT_READ | PROT_WRITE, map_flags, -1, 0);
			if (at == MAP_FAILED || (uint64_t)at != base)
				die("cannot map segment", seg->segname);
			if (seg->filesize)
				memcpy(at, file + seg->fileoff, seg->filesize);
#ifdef PD_ARM64
			// no code in memory carries a PAC instruction, an svc or a tpidrro read as it came from the file
			if (seg->initprot & 4)
				arch_lower_image(img->slide, file, (size_t)st.st_size);
#endif
			if (mprotect(at, seg->vmsize, prot_of(seg->initprot)) != 0)
				die("cannot protect segment", seg->segname);
			if (strncmp(seg->segname, "__TEXT", 16) == 0)
				img->text_base = base;
		} else if (cmd->cmd == LC_MAIN) {
			img->entry = ((const struct entry_point_command *)lc)->entryoff;
			img->has_main = 1;
		} else if (cmd->cmd == LC_UNIXTHREAD) {
			const struct thread_command *th = (const void *)lc;

			if (th->flavor != THREAD_STATE_FLAVOR)
				die("LC_UNIXTHREAD is not " ARCH_NAME " thread state", path);
			img->entry = th->regs[THREAD_STATE_PC];
			img->has_thread = 1;
		} else if (cmd->cmd == LC_LOAD_DYLINKER) {
			// the name sits at the offset its lc_str gives, from the start of the command
			uint32_t off = *(const uint32_t *)(lc + 8);
			img->has_dylinker = 1;
			snprintf(img->dylinker, sizeof(img->dylinker), "%s", (const char *)lc + off);
		}
	next:
		lc += cmd->cmdsize;
	}
	if (img->has_main)
		img->entry += img->text_base;
	else if (img->has_thread)
		img->entry += img->slide;
	else
		die("no entry point", path);
	munmap(whole, whole_size);
	close(fd);
}

// the stack a static macOS program starts with: argc, argv, NULL, envp, NULL, apple strings, NULL
#ifdef PD_ARM64
#define STACK_BASE 0x16f600000ull
#else
#define STACK_BASE 0x7ff7bf700000ull
#endif

static uint64_t *build_stack(int argc, char **argv, char **envp, const char *exec_path, uint64_t main_header)
{
	size_t envc = 0, stack_size = 8 << 20;
	// where libpthread takes the main thread's stack to be, so stack walkers find their frames inside its bounds
	uint8_t *stack = mmap((void *)STACK_BASE, stack_size, PROT_READ | PROT_WRITE,
	                      MAP_PRIVATE | MAP_ANONYMOUS | MAP_GROWSDOWN | MAP_FIXED_NOREPLACE, -1, 0);
	static char apple_path[4096];

	if (stack == MAP_FAILED)
		stack = mmap(NULL, stack_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_GROWSDOWN, -1, 0);

	if (stack == MAP_FAILED)
		die("cannot allocate the stack", NULL);
	while (envp[envc])
		envc++;
	// dyld finds @executable_path and @loader_path libraries through this, so it names the file as the guest does
	char real[4096], guest[4096];
	const char *ep = realpath(exec_path, real) ? real : exec_path;
	pdlinux_guest_path(ep, guest, sizeof(guest));
	snprintf(apple_path, sizeof(apple_path), "executable_path=%s", guest);

	size_t words = 1 + 1 + (size_t)argc + 1 + envc + 1 + 1 + 1;
	uint64_t *sp = (uint64_t *)(stack + stack_size) - words;
	// 16-byte alignment at the point of entry, as the ABI expects with argc on top
	sp = (uint64_t *)((uintptr_t)sp & ~(uintptr_t)15);

	// dyld is handed the main program's Mach-O header above argc, a static program starts at argc
	uint64_t *w = sp;
	if (main_header)
		*w++ = main_header;
	*w++ = (uint64_t)argc;
	for (int i = 0; i < argc; i++)
		*w++ = (uint64_t)argv[i];
	*w++ = 0;
	for (size_t i = 0; i < envc; i++)
		*w++ = (uint64_t)envp[i];
	*w++ = 0;
	*w++ = (uint64_t)apple_path;
	*w++ = 0;
	return sp;
}

// a static program's own start code reads argc from the stack, LC_MAIN programs are handed main's arguments
typedef int (*main_fn)(int, char **, char **, char **);

// a script runs its interpreter, through this loader again; a Linux program runs as it is
static void exec_shebang_or_elf(const char *path, int argc, char **argv, char **envp, const char *task)
{
	char head[256] = { 0 };
	int fd = open(path, O_RDONLY | O_CLOEXEC);

	if (fd < 0)
		return;
	ssize_t n = read(fd, head, sizeof(head) - 1);
	close(fd);
	if (n >= 4 && !memcmp(head, "\177ELF", 4)) {
		// a Linux program would be out of a sandbox profile's reach
		if (sandbox_active())
			die("a sandboxed program cannot run a Linux program", path);
		execve(path, argv, envp);
		die("cannot run the Linux program", path);
	}
	if (n < 3 || head[0] != '#' || head[1] != '!')
		return;
	char *line = head + 2, *end = strchr(line, '\n');
	if (end)
		*end = 0;
	while (*line == ' ' || *line == '\t')
		line++;
	char *interp = line, *arg = NULL;
	while (*line && *line != ' ' && *line != '\t')
		line++;
	if (*line) {
		*line++ = 0;
		while (*line == ' ' || *line == '\t')
			line++;
		if (*line)
			arg = line;
	}
	char rooted_interp[2048], self[2048];
	const char *root = getenv("PDLINUX_ROOT");
	ssize_t sl = readlink("/proc/self/exe", self, sizeof(self) - 1);
	if (sl < 0)
		die("cannot find this loader", "/proc/self/exe");
	self[sl] = 0;
	// an interpreter missing from the root is the host's, which darwin_execve has already allowed
	if (root && interp[0] == '/')
		pdlinux_root_lookup(interp, rooted_interp, sizeof(rooted_interp));
	else
		snprintf(rooted_interp, sizeof(rooted_interp), "%s", interp);
	char **nargv = calloc((size_t)argc + 10, sizeof(char *));
	int i = 0;
	nargv[i++] = self;
	char sbfd[16];
	int sfd = sandbox_export_fd();
	if (sfd >= 0) {
		snprintf(sbfd, sizeof(sbfd), "%d", sfd);
		nargv[i++] = "--sandbox-fd";
		nargv[i++] = sbfd;
	}
	// the interpreter takes over the same process and keeps its guest PID
	if (task) {
		nargv[i++] = "--task";
		nargv[i++] = (char *)task;
	}
	nargv[i++] = "--argv0";
	nargv[i++] = interp;
	nargv[i++] = rooted_interp;
	if (arg)
		nargv[i++] = arg;
	// the interpreter is a guest program and opens the script by the guest's name for it: the host path may lie
	// where the guest sees something else, /Users on a macOS host
	char guest_script[4096];
	nargv[i++] = (char *)pdlinux_guest_path(path, guest_script, sizeof(guest_script));
	for (int k = 1; k < argc; k++)
		nargv[i++] = argv[k];
	execve(self, nargv, envp);
	die("cannot run the interpreter", rooted_interp);
}

int main(int argc, char **argv, char **envp)
{
	struct image img;

	if (argc < 2) {
		fprintf(stderr, "usage: pdlinux program [arguments]\n");
		return 2;
	}
	// an exec from a Darwin program comes back here as: pdlinux --task ID --argv0 NAME PATH ARGS...
	// --console ARGS: run the rest on a pseudo-terminal that becomes the Darwin side's /dev/console
	if (argc >= 3 && !strcmp(argv[1], "--console")) {
		char self[1024];
		ssize_t n = readlink("/proc/self/exe", self, sizeof(self) - 1);
		if (n <= 0)
			return 1;
		self[n] = 0;
		argv[1] = self;
		return console_main(argv + 1, envp);
	}
	// the Mach IPC broker is this binary too
	if (argc >= 2 && !strcmp(argv[1], "--machd"))
		return machd_main(argc >= 3 ? argv[2] : NULL);
	// --root-user: the host user is Darwin's root for this process and everything it starts
	if (argc >= 3 && !strcmp(argv[1], "--root-user")) {
		setenv("PDLINUX_ROOTLESS", "1", 1);
		envp = environ;
		argv += 1;
		argc -= 1;
	}
	// --sandbox-fd N: the profile a sandboxed program had before its exec, in force before anything of the new one runs
	if (argc >= 4 && !strcmp(argv[1], "--sandbox-fd")) {
		sandbox_import_fd(atoi(argv[2]));
		argv += 2;
		argc -= 2;
	}
	// --pid1 PROGRAM: this process plays pid 1 for itself and everything it starts
	if (argc >= 3 && !strcmp(argv[1], "--pid1")) {
		char pid[16];
		snprintf(pid, sizeof(pid), "%d", (int)getpid());
		setenv("PDLINUX_PID1", pid, 1);
		envp = environ;
		argv += 1;
		argc -= 1;
	}
	const char *task = NULL;
	if (argc >= 4 && !strcmp(argv[1], "--task")) {
		task = argv[2];
		machc_set_exec_task((uint32_t)strtoul(task, NULL, 10));
		argv += 2;
		argc -= 2;
	}
	const char *argv0 = NULL;
	if (argc >= 4 && !strcmp(argv[1], "--argv0")) {
		argv0 = argv[2];
		argv += 2;
		argc -= 2;
	}
	const char *path = argv[1];
	// a program named inside the root is looked up there, so a link on the way stays inside it
	const char *root = getenv("PDLINUX_ROOT");
	size_t rl = root ? strlen(root) : 0;
	char in_root[4096];
	if (rl && !strncmp(path, root, rl) && path[rl] == '/') {
		path = pdlinux_root_lookup(path + rl, in_root, sizeof(in_root));
		argv[1] = (char *)path;
	}
	exec_shebang_or_elf(path, argc - 1, argv + 1, envp, task);
#ifdef PD_ARM64
	arch_init_process();
#endif
	commpage_map();
	map_image(path, &img, 0);
	if (argv0)
		argv[1] = (char *)argv0;

	uint64_t main_header = 0;
	if (img.has_dylinker) {
		// dyld from the PureDarwin root when one is given, its own entry point, the program's header on its stack
		char dyld_path[2048];
		struct image dyld;

		// LC_LOAD_DYLINKER names a guest path, its links stay inside the root
		if (root)
			pdlinux_root_lookup(img.dylinker, dyld_path, sizeof(dyld_path));
		else
			snprintf(dyld_path, sizeof(dyld_path), "%s", img.dylinker);
		main_header = img.text_base;
		map_image(dyld_path, &dyld, 1);
		if (!dyld.has_thread)
			die("dyld has no LC_UNIXTHREAD entry", dyld_path);
		img.entry = dyld.entry;
		img.has_main = 0;
		img.has_thread = 1;
	}

	uint64_t *sp = build_stack(argc - 1, argv + 1, envp, path, main_header);
	darwin_syscalls_start();
	pdlinux_register_schemes(path);
#ifdef PD_ARM64
	if (img.has_main)
		die("an LC_MAIN program needs dyld", path);
#else
	if (img.has_main) {
		char **pargv = (char **)(sp + 1), **penvp = pargv + (argc - 1) + 1, **papple = penvp;

		while (*papple)
			papple++;
		papple++;
		darwin_syscalls_block();
		exit(((main_fn)img.entry)(argc - 1, pargv, penvp, papple));
	}
#endif
	// LC_UNIXTHREAD: enter like the kernel would, the new stack with argc on top and nothing else set up
	darwin_syscalls_block();
#ifdef PD_ARM64
	// TPIDR_EL0 is the program's TSD base from here on, zero until libpthread sets it, x18 keeps the host's
	__asm__ volatile("mov sp, %0\n\t"
	                 "mov x29, xzr\n\t"
	                 "mov x30, xzr\n\t"
	                 "msr tpidr_el0, xzr\n\t"
	                 "br %1\n\t"
	                 :
	                 : "r"(sp), "r"(img.entry)
	                 : "memory");
#else
	__asm__ volatile("mov %0, %%rsp\n\t"
	                 "xor %%rbp, %%rbp\n\t"
	                 "jmp *%1\n\t"
	                 :
	                 : "r"(sp), "r"(img.entry)
	                 : "memory");
#endif
	__builtin_unreachable();
}
