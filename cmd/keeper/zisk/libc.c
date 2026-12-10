// Code generated from lean/ZiskLibc/Libc/*.lean by lean/lean.sh. DO NOT EDIT.

// Copyright 2026 The go-ethereum Authors
// This file is part of the go-ethereum library.
//
// The go-ethereum library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// The go-ethereum library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with the go-ethereum library. If not, see <http://www.gnu.org/licenses/>.

// Minimal OpenBSD libc replacement for running a GOOS=openbsd GOARCH=riscv64
// Go program on the ZisK zkVM, which has no operating system. The source and
// its documentation are in lean/ZiskLibc/Libc.

typedef signed char int8_t;
typedef short int16_t;
typedef int int32_t;
typedef long int64_t;
typedef unsigned char uint8_t;
typedef unsigned short uint16_t;
typedef unsigned int uint32_t;
typedef unsigned long uint64_t;

// Memory accesses may be unaligned and may alias anything.
typedef uint16_t __attribute__((may_alias, aligned(1))) zl_u16;
typedef uint32_t __attribute__((may_alias, aligned(1))) zl_u32;
typedef uint64_t __attribute__((may_alias, aligned(1))) zl_u64;

#define ZL static inline __attribute__((always_inline, unused))

ZL uint64_t zl_load8(uint64_t a) { return *(uint8_t *)a; }
ZL uint64_t zl_load16(uint64_t a) { return *(zl_u16 *)a; }
ZL uint64_t zl_load32(uint64_t a) { return *(zl_u32 *)a; }
ZL uint64_t zl_load64(uint64_t a) { return *(zl_u64 *)a; }
ZL void zl_store8(uint64_t a, uint64_t v) { *(uint8_t *)a = (uint8_t)v; }
ZL void zl_store16(uint64_t a, uint64_t v) { *(zl_u16 *)a = (uint16_t)v; }
ZL void zl_store32(uint64_t a, uint64_t v) { *(zl_u32 *)a = (uint32_t)v; }
ZL void zl_store64(uint64_t a, uint64_t v) { *(zl_u64 *)a = v; }
ZL void zl_mmio8(uint64_t a, uint64_t v) { *(volatile uint8_t *)a = (uint8_t)v; }

ZL uint64_t zl_sext8(uint64_t v) { return (uint64_t)(int64_t)(int8_t)v; }
ZL uint64_t zl_sext16(uint64_t v) { return (uint64_t)(int64_t)(int16_t)v; }
ZL uint64_t zl_sext32(uint64_t v) { return (uint64_t)(int64_t)(int32_t)v; }
ZL uint64_t zl_sext64(uint64_t v) { return v; }

ZL uint64_t zl_mulhu(uint64_t a, uint64_t b) { return (uint64_t)(((unsigned __int128)a * b) >> 64); }
ZL uint64_t zl_divu(uint64_t a, uint64_t b) { return b ? a / b : 0; }
ZL uint64_t zl_remu(uint64_t a, uint64_t b) { return b ? a % b : a; }
ZL uint64_t zl_shl(uint64_t a, uint64_t b) { return a << (b & 63); }
ZL uint64_t zl_shr(uint64_t a, uint64_t b) { return a >> (b & 63); }
ZL uint64_t zl_lts(uint64_t a, uint64_t b) { return (int64_t)a < (int64_t)b; }
ZL uint64_t zl_les(uint64_t a, uint64_t b) { return (int64_t)a <= (int64_t)b; }

// Stops the machine (ZisK's exit system call).
static __attribute__((noreturn, unused)) void zl_halt(uint64_t code) {
	register uint64_t a0 __asm__("a0") = code;
	register uint64_t a7 __asm__("a7") = 93;
	__asm__ volatile("ecall" : : "r"(a0), "r"(a7) : "memory");
	for (;;) {
	}
}

extern char _heap_bottom[];
extern char _heap_top[];
uint64_t __zisk_switch(uint64_t a0, uint64_t a1);
uint64_t __zisk_thread_enter(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3);

uint64_t __errno(void);
static uint64_t fail(uint64_t err);
uint64_t memset(uint64_t dst, uint64_t c, uint64_t n);
uint64_t memcpy(uint64_t dst, uint64_t src, uint64_t n);
static uint64_t uart_write(uint64_t buf, uint64_t n);
static uint64_t uart_hex(uint64_t v);
uint64_t __zisk_boot_frame(uint64_t sp);
static uint64_t align_up(uint64_t v, uint64_t a);
static uint64_t align_down(uint64_t v, uint64_t a);
static uint64_t mem_init(void);
static uint64_t sparse_charge(uint64_t len);
static uint64_t small_alloc(uint64_t len);
static uint64_t arena_alloc(uint64_t hint, uint64_t len);
static uint64_t guard_arm(uint64_t addr);
static uint64_t guard_intact(uint64_t addr);
static uint64_t guards_intact(void);
static uint64_t guarded_alloc(uint64_t len);
uint64_t mmap(uint64_t addr, uint64_t len, uint64_t prot, uint64_t flags, uint64_t fd, uint64_t off);
uint64_t munmap(uint64_t addr, uint64_t len);
uint64_t madvise(uint64_t addr, uint64_t len, uint64_t advice);
uint64_t exit(uint64_t status);
static uint64_t timespec_ns(uint64_t ts);
uint64_t clock_gettime(uint64_t clock_id, uint64_t tp);
static uint64_t schedule(void);
static uint64_t block(uint64_t ident, uint64_t deadline);
static uint64_t wake(uint64_t ident, uint64_t n);
uint64_t __zisk_thread_exit(void);
uint64_t pthread_attr_init(uint64_t attr);
uint64_t pthread_attr_destroy(uint64_t attr);
uint64_t pthread_attr_getstacksize(uint64_t attr, uint64_t size);
uint64_t pthread_attr_setdetachstate(uint64_t attr, uint64_t state);
uint64_t pthread_create(uint64_t thread, uint64_t attr, uint64_t start, uint64_t arg);
uint64_t __thrsleep(uint64_t ident, uint64_t clock_id, uint64_t abstime, uint64_t lock, uint64_t abort);
uint64_t __thrwakeup(uint64_t ident, uint64_t n);
uint64_t usleep(uint64_t usec);
uint64_t sched_yield(void);
uint64_t getthrid(void);
uint64_t getpid(void);
uint64_t issetugid(void);
static uint64_t die_from_signal(uint64_t sig);
static uint64_t raise_signal(uint64_t sig);
uint64_t thrkill(uint64_t tid, uint64_t sig, uint64_t tcb);
uint64_t kill(uint64_t pid, uint64_t sig);
uint64_t sigaction(uint64_t sig, uint64_t act, uint64_t oact);
uint64_t pthread_sigmask(uint64_t how, uint64_t set, uint64_t oset);
uint64_t sigaltstack(uint64_t ss, uint64_t oss);
uint64_t setitimer(uint64_t which, uint64_t value, uint64_t ovalue);
uint64_t kqueue(void);
uint64_t kevent(uint64_t kq, uint64_t changelist, uint64_t nchanges, uint64_t eventlist, uint64_t nevents, uint64_t timeout);
uint64_t pipe2(uint64_t fds, uint64_t flags);
uint64_t write(uint64_t fd, uint64_t buf, uint64_t n);
uint64_t read(uint64_t fd, uint64_t buf, uint64_t n);
uint64_t open(uint64_t path, uint64_t flags, uint64_t mode);
uint64_t openat(uint64_t dirfd, uint64_t path, uint64_t flags, uint64_t mode);
uint64_t close(uint64_t fd);
uint64_t fcntl(uint64_t fd, uint64_t cmd, uint64_t arg);
uint64_t sysctl(uint64_t name, uint64_t namelen, uint64_t oldp, uint64_t oldlenp, uint64_t newp, uint64_t newlen);
uint64_t getrlimit(uint64_t resource, uint64_t rlp);
uint64_t setrlimit(uint64_t resource, uint64_t rlp);
uint64_t arc4random_buf(uint64_t buf, uint64_t n);
uint64_t bind(void);
uint64_t chmod(void);
uint64_t connect(void);
uint64_t dup3(void);
uint64_t execve(void);
uint64_t flock(void);
uint64_t fstat(void);
uint64_t fstatat(void);
uint64_t fsync(void);
uint64_t ftruncate(void);
uint64_t getcwd(void);
uint64_t getdents(void);
uint64_t getpeername(void);
uint64_t getrusage(void);
uint64_t getsockname(void);
uint64_t getsockopt(void);
uint64_t listen(void);
uint64_t lseek(void);
uint64_t lstat(void);
uint64_t mkdir(void);
uint64_t pread(void);
uint64_t pwrite(void);
uint64_t readlinkat(void);
uint64_t rename(void);
uint64_t rmdir(void);
uint64_t setsockopt(void);
uint64_t socket(void);
uint64_t stat(void);
uint64_t unlink(void);
uint64_t unlinkat(void);

static uint64_t arena_next;
static uint64_t arena_end;
static uint64_t small_next;
static uint64_t small_end;
static uint64_t small2_next;
static uint64_t small2_end;
static uint64_t mem_ready;
static uint64_t nguards;
static uint64_t clock_ns = 0x3b9aca00UL;
static uint64_t nthreads = 1UL;
static uint64_t current;
static uint64_t pipe_pending;
static uint64_t rand_state = 0x9e3779b97f4a7c15UL;
static uint64_t guards[32];
static uint64_t thr_state[64];
static uint64_t thr_ident[64];
static uint64_t thr_deadline[64] = {0xffffffffffffffffUL};
static uint64_t thr_timed_out[64];
static uint64_t thr_start[64];
static uint64_t thr_arg[64];
static uint64_t thr_stack[64];
static uint64_t thr_new[64];
static uint8_t errno_value[8] __attribute__((aligned(8)));
static uint8_t arg0[7] __attribute__((aligned(1))) = {107, 101, 101, 112, 101, 114, 0};
static uint8_t env0[9] __attribute__((aligned(1))) = {71, 79, 71, 67, 61, 111, 102, 102, 0};
uint8_t __zisk_tls[64] __attribute__((aligned(64)));
static uint8_t thr_ctx[13312] __attribute__((aligned(8)));
static uint8_t kevent_waiters[8] __attribute__((aligned(8)));

uint64_t __errno(void) {
	return (uint64_t)&errno_value;
}

static uint64_t fail(uint64_t err) {
	zl_store32((uint64_t)&errno_value, err);
	return (0UL - 1UL);
}

uint64_t memset(uint64_t dst, uint64_t c, uint64_t n) {
	uint64_t i = 0;
	i = 0UL;
	while ((uint64_t)(i < n)) {
		zl_store8((dst + i), c);
		i = (i + 1UL);
	}
	return dst;
}

uint64_t memcpy(uint64_t dst, uint64_t src, uint64_t n) {
	uint64_t i = 0;
	i = 0UL;
	while ((uint64_t)(i < n)) {
		zl_store8((dst + i), zl_load8((src + i)));
		i = (i + 1UL);
	}
	return dst;
}

static uint64_t uart_write(uint64_t buf, uint64_t n) {
	uint64_t i = 0;
	i = 0UL;
	while ((uint64_t)(i < n)) {
		zl_mmio8(0xc0400200UL, zl_load8((buf + i)));
		i = (i + 1UL);
	}
	return 0UL;
}

static uint64_t uart_hex(uint64_t v) {
	uint64_t i = 0, digit = 0;
	zl_mmio8(0xc0400200UL, 48UL);
	zl_mmio8(0xc0400200UL, 120UL);
	i = 0UL;
	while ((uint64_t)(i < 16UL)) {
		digit = (zl_shr(v, (60UL - (4UL * i))) & 15UL);
		if ((uint64_t)(digit < 10UL)) {
			zl_mmio8(0xc0400200UL, (48UL + digit));
		} else {
			zl_mmio8(0xc0400200UL, (87UL + digit));
		}
		i = (i + 1UL);
	}
	return 0UL;
}

uint64_t __zisk_boot_frame(uint64_t sp) {
	zl_store64(sp, 1UL);
	zl_store64((sp + 8UL), (uint64_t)&arg0);
	zl_store64((sp + 16UL), 0UL);
	zl_store64((sp + 24UL), (uint64_t)&env0);
	zl_store64((sp + 32UL), 0UL);
	zl_store64((sp + 40UL), 0UL);
	zl_store64((sp + 48UL), 0UL);
	return 0UL;
}

static uint64_t align_up(uint64_t v, uint64_t a) {
	return (((v + a) - 1UL) & ((a - 1UL) ^ 0xffffffffffffffffUL));
}

static uint64_t align_down(uint64_t v, uint64_t a) {
	return (v & ((a - 1UL) ^ 0xffffffffffffffffUL));
}

static uint64_t mem_init(void) {
	uint64_t bottom = 0, top = 0, first = 0, last = 0;
	bottom = align_up((uint64_t)&_heap_bottom, 4096UL);
	top = align_down((uint64_t)&_heap_top, 4096UL);
	if ((uint64_t)((uint64_t)(bottom < (uint64_t)&_heap_bottom) || (uint64_t)(top < bottom))) {
		top = bottom;
	}
	first = align_up(bottom, 0x4000000UL);
	last = align_down(top, 0x4000000UL);
	if ((uint64_t)((uint64_t)(first < bottom) || (uint64_t)(top < first))) {
		first = bottom;
		last = bottom;
	}
	arena_next = first;
	arena_end = last;
	small_next = last;
	small_end = top;
	small2_next = bottom;
	small2_end = first;
	mem_ready = 1UL;
	return 0UL;
}

static uint64_t sparse_charge(uint64_t len) {
	uint64_t ret_ = 0, touched = 0, charge = 0;
	if ((uint64_t)(len < 0x800000UL)) {
		ret_ = align_up(len, 4096UL);
		return ret_;
	}
	touched = (zl_shl(zl_mulhu(len, (uint64_t)&_heap_top), 16UL) | zl_shr((len * (uint64_t)&_heap_top), 48UL));
	charge = align_up(touched, 4096UL);
	return ((charge + (2UL * 4096UL)) + 4096UL);
}

static uint64_t small_alloc(uint64_t len) {
	uint64_t charge = 0, p = 0;
	charge = sparse_charge(len);
	if ((uint64_t)((small_end - small_next) < charge)) {
		small_next = small2_next;
		small_end = small2_end;
		small2_next = 0UL;
		small2_end = 0UL;
		if ((uint64_t)((small_end - small_next) < charge)) {
			return 0UL;
		}
	}
	p = small_next;
	small_next = (small_next + charge);
	return p;
}

static uint64_t arena_alloc(uint64_t hint, uint64_t len) {
	uint64_t p = 0;
	if ((uint64_t)((uint64_t)(hint != 0UL) && (uint64_t)(hint != arena_next))) {
		return 0UL;
	}
	if ((uint64_t)((arena_end - arena_next) < len)) {
		return 0UL;
	}
	p = arena_next;
	arena_next = (arena_next + len);
	return p;
}

static uint64_t guard_arm(uint64_t addr) {
	uint64_t i = 0;
	i = 0UL;
	while ((uint64_t)(i < 4096UL)) {
		zl_store64((addr + i), 0x7a69736b67756172UL);
		i = (i + 8UL);
	}
	guards[nguards] = addr;
	nguards = (nguards + 1UL);
	return 0UL;
}

static uint64_t guard_intact(uint64_t addr) {
	uint64_t i = 0;
	i = 0UL;
	while ((uint64_t)(i < 4096UL)) {
		if ((uint64_t)(zl_load64((addr + i)) != 0x7a69736b67756172UL)) {
			return 0UL;
		}
		i = (i + 8UL);
	}
	return 1UL;
}

static uint64_t guards_intact(void) {
	uint64_t g = 0, addr = 0, intact = 0;
	g = 0UL;
	while ((uint64_t)(g < nguards)) {
		addr = guards[g];
		intact = guard_intact(addr);
		if ((uint64_t)(intact == 0UL)) {
			return 0UL;
		}
		g = (g + 1UL);
	}
	return 1UL;
}

static uint64_t guarded_alloc(uint64_t len) {
	uint64_t ret_ = 0, p = 0, charge = 0;
	if ((uint64_t)(len < 0x800000UL)) {
		ret_ = small_alloc(len);
		return ret_;
	}
	if ((uint64_t)(nguards == 32UL)) {
		return 0UL;
	}
	p = small_alloc(len);
	if ((uint64_t)(p != 0UL)) {
		charge = sparse_charge(len);
		guard_arm(((p + charge) - 4096UL));
	}
	return p;
}

uint64_t mmap(uint64_t addr, uint64_t len, uint64_t prot, uint64_t flags, uint64_t fd, uint64_t off) {
	uint64_t ret_ = 0, p = 0;
	if ((uint64_t)(mem_ready == 0UL)) {
		mem_init();
	}
	if ((uint64_t)((uint64_t)((flags & 4096UL) == 0UL) || (uint64_t)(zl_sext32(fd) != (0UL - 1UL)))) {
		ret_ = fail(78UL);
		return ret_;
	}
	if ((uint64_t)(len == 0UL)) {
		ret_ = fail(22UL);
		return ret_;
	}
	if ((flags & 16UL)) {
		if ((uint64_t)((uint64_t)((uint64_t)(addr < (uint64_t)&_heap_bottom) || (uint64_t)((uint64_t)&_heap_top < (addr + len))) || (uint64_t)((addr + len) < addr))) {
			zl_mmio8(0xc0400200UL, 122UL);
			zl_mmio8(0xc0400200UL, 105UL);
			zl_mmio8(0xc0400200UL, 115UL);
			zl_mmio8(0xc0400200UL, 107UL);
			zl_mmio8(0xc0400200UL, 32UL);
			zl_mmio8(0xc0400200UL, 108UL);
			zl_mmio8(0xc0400200UL, 105UL);
			zl_mmio8(0xc0400200UL, 98UL);
			zl_mmio8(0xc0400200UL, 99UL);
			zl_mmio8(0xc0400200UL, 58UL);
			zl_mmio8(0xc0400200UL, 32UL);
			zl_mmio8(0xc0400200UL, 77UL);
			zl_mmio8(0xc0400200UL, 65UL);
			zl_mmio8(0xc0400200UL, 80UL);
			zl_mmio8(0xc0400200UL, 95UL);
			zl_mmio8(0xc0400200UL, 70UL);
			zl_mmio8(0xc0400200UL, 73UL);
			zl_mmio8(0xc0400200UL, 88UL);
			zl_mmio8(0xc0400200UL, 69UL);
			zl_mmio8(0xc0400200UL, 68UL);
			zl_mmio8(0xc0400200UL, 32UL);
			zl_mmio8(0xc0400200UL, 111UL);
			zl_mmio8(0xc0400200UL, 117UL);
			zl_mmio8(0xc0400200UL, 116UL);
			zl_mmio8(0xc0400200UL, 115UL);
			zl_mmio8(0xc0400200UL, 105UL);
			zl_mmio8(0xc0400200UL, 100UL);
			zl_mmio8(0xc0400200UL, 101UL);
			zl_mmio8(0xc0400200UL, 32UL);
			zl_mmio8(0xc0400200UL, 82UL);
			zl_mmio8(0xc0400200UL, 65UL);
			zl_mmio8(0xc0400200UL, 77UL);
			zl_mmio8(0xc0400200UL, 32UL);
			zl_mmio8(0xc0400200UL, 97UL);
			zl_mmio8(0xc0400200UL, 116UL);
			zl_mmio8(0xc0400200UL, 32UL);
			uart_hex(addr);
			zl_mmio8(0xc0400200UL, 10UL);
			ret_ = fail(12UL);
			return ret_;
		}
		return addr;
	}
	p = 0UL;
	if ((uint64_t)((uint64_t)((uint64_t)(addr != 0UL) && (uint64_t)(zl_remu(len, 0x4000000UL) == 0UL)) || (uint64_t)((uint64_t)((uint64_t)(addr == 0UL) && (uint64_t)(zl_sext32(prot) == 0UL)) && (uint64_t)(len == (2UL * 0x4000000UL))))) {
		p = arena_alloc(addr, len);
	} else {
		p = guarded_alloc(len);
	}
	if ((uint64_t)(p == 0UL)) {
		ret_ = fail(12UL);
		return ret_;
	}
	return p;
}

uint64_t munmap(uint64_t addr, uint64_t len) {
	return 0UL;
}

uint64_t madvise(uint64_t addr, uint64_t len, uint64_t advice) {
	return 0UL;
}

uint64_t exit(uint64_t status) {
	uint64_t intact = 0;
	intact = guards_intact();
	if ((uint64_t)(intact == 0UL)) {
		zl_mmio8(0xc0400200UL, 122UL);
		zl_mmio8(0xc0400200UL, 105UL);
		zl_mmio8(0xc0400200UL, 115UL);
		zl_mmio8(0xc0400200UL, 107UL);
		zl_mmio8(0xc0400200UL, 32UL);
		zl_mmio8(0xc0400200UL, 108UL);
		zl_mmio8(0xc0400200UL, 105UL);
		zl_mmio8(0xc0400200UL, 98UL);
		zl_mmio8(0xc0400200UL, 99UL);
		zl_mmio8(0xc0400200UL, 58UL);
		zl_mmio8(0xc0400200UL, 32UL);
		zl_mmio8(0xc0400200UL, 97UL);
		zl_mmio8(0xc0400200UL, 32UL);
		zl_mmio8(0xc0400200UL, 115UL);
		zl_mmio8(0xc0400200UL, 112UL);
		zl_mmio8(0xc0400200UL, 97UL);
		zl_mmio8(0xc0400200UL, 114UL);
		zl_mmio8(0xc0400200UL, 115UL);
		zl_mmio8(0xc0400200UL, 101UL);
		zl_mmio8(0xc0400200UL, 32UL);
		zl_mmio8(0xc0400200UL, 109UL);
		zl_mmio8(0xc0400200UL, 97UL);
		zl_mmio8(0xc0400200UL, 112UL);
		zl_mmio8(0xc0400200UL, 112UL);
		zl_mmio8(0xc0400200UL, 105UL);
		zl_mmio8(0xc0400200UL, 110UL);
		zl_mmio8(0xc0400200UL, 103UL);
		zl_mmio8(0xc0400200UL, 32UL);
		zl_mmio8(0xc0400200UL, 119UL);
		zl_mmio8(0xc0400200UL, 97UL);
		zl_mmio8(0xc0400200UL, 115UL);
		zl_mmio8(0xc0400200UL, 32UL);
		zl_mmio8(0xc0400200UL, 119UL);
		zl_mmio8(0xc0400200UL, 114UL);
		zl_mmio8(0xc0400200UL, 105UL);
		zl_mmio8(0xc0400200UL, 116UL);
		zl_mmio8(0xc0400200UL, 116UL);
		zl_mmio8(0xc0400200UL, 101UL);
		zl_mmio8(0xc0400200UL, 110UL);
		zl_mmio8(0xc0400200UL, 32UL);
		zl_mmio8(0xc0400200UL, 98UL);
		zl_mmio8(0xc0400200UL, 101UL);
		zl_mmio8(0xc0400200UL, 121UL);
		zl_mmio8(0xc0400200UL, 111UL);
		zl_mmio8(0xc0400200UL, 110UL);
		zl_mmio8(0xc0400200UL, 100UL);
		zl_mmio8(0xc0400200UL, 32UL);
		zl_mmio8(0xc0400200UL, 105UL);
		zl_mmio8(0xc0400200UL, 116UL);
		zl_mmio8(0xc0400200UL, 115UL);
		zl_mmio8(0xc0400200UL, 32UL);
		zl_mmio8(0xc0400200UL, 98UL);
		zl_mmio8(0xc0400200UL, 97UL);
		zl_mmio8(0xc0400200UL, 99UL);
		zl_mmio8(0xc0400200UL, 107UL);
		zl_mmio8(0xc0400200UL, 101UL);
		zl_mmio8(0xc0400200UL, 100UL);
		zl_mmio8(0xc0400200UL, 32UL);
		zl_mmio8(0xc0400200UL, 112UL);
		zl_mmio8(0xc0400200UL, 97UL);
		zl_mmio8(0xc0400200UL, 114UL);
		zl_mmio8(0xc0400200UL, 116UL);
		zl_mmio8(0xc0400200UL, 10UL);
		zl_halt(3UL);
	}
	zl_halt(status);
}

static uint64_t timespec_ns(uint64_t ts) {
	return ((zl_load64(ts) * 0x3b9aca00UL) + zl_load64((ts + 8UL)));
}

uint64_t clock_gettime(uint64_t clock_id, uint64_t tp) {
	zl_store64(tp, zl_divu(clock_ns, 0x3b9aca00UL));
	zl_store64((tp + 8UL), zl_remu(clock_ns, 0x3b9aca00UL));
	return 0UL;
}

static uint64_t schedule(void) {
	uint64_t next = 0, i = 0, j = 0, state = 0, deadline = 0, earliest = 0, prev = 0, fresh = 0, sp = 0, start = 0, arg = 0;
	next = 0xffffffffffffffffUL;
	i = 1UL;
	while ((uint64_t)((uint64_t)(i <= nthreads) && (uint64_t)(next == 0xffffffffffffffffUL))) {
		j = zl_remu((current + i), nthreads);
		state = thr_state[j];
		deadline = thr_deadline[j];
		if ((uint64_t)((uint64_t)((uint64_t)(state == 1UL) && (uint64_t)(deadline != 0xffffffffffffffffUL)) && zl_les(deadline, clock_ns))) {
			thr_state[j] = 0UL;
			thr_timed_out[j] = 1UL;
			state = 0UL;
		}
		if ((uint64_t)(state == 0UL)) {
			next = j;
		}
		i = (i + 1UL);
	}
	if ((uint64_t)(next == 0xffffffffffffffffUL)) {
		earliest = 0UL;
		j = 0UL;
		while ((uint64_t)(j < nthreads)) {
			state = thr_state[j];
			deadline = thr_deadline[j];
			if ((uint64_t)((uint64_t)((uint64_t)(state == 1UL) && (uint64_t)(deadline != 0xffffffffffffffffUL)) && (uint64_t)((uint64_t)(next == 0xffffffffffffffffUL) || zl_lts(deadline, earliest)))) {
				next = j;
				earliest = deadline;
			}
			j = (j + 1UL);
		}
		if ((uint64_t)(next == 0xffffffffffffffffUL)) {
			zl_mmio8(0xc0400200UL, 122UL);
			zl_mmio8(0xc0400200UL, 105UL);
			zl_mmio8(0xc0400200UL, 115UL);
			zl_mmio8(0xc0400200UL, 107UL);
			zl_mmio8(0xc0400200UL, 32UL);
			zl_mmio8(0xc0400200UL, 108UL);
			zl_mmio8(0xc0400200UL, 105UL);
			zl_mmio8(0xc0400200UL, 98UL);
			zl_mmio8(0xc0400200UL, 99UL);
			zl_mmio8(0xc0400200UL, 58UL);
			zl_mmio8(0xc0400200UL, 32UL);
			zl_mmio8(0xc0400200UL, 100UL);
			zl_mmio8(0xc0400200UL, 101UL);
			zl_mmio8(0xc0400200UL, 97UL);
			zl_mmio8(0xc0400200UL, 100UL);
			zl_mmio8(0xc0400200UL, 108UL);
			zl_mmio8(0xc0400200UL, 111UL);
			zl_mmio8(0xc0400200UL, 99UL);
			zl_mmio8(0xc0400200UL, 107UL);
			zl_mmio8(0xc0400200UL, 58UL);
			zl_mmio8(0xc0400200UL, 32UL);
			zl_mmio8(0xc0400200UL, 97UL);
			zl_mmio8(0xc0400200UL, 108UL);
			zl_mmio8(0xc0400200UL, 108UL);
			zl_mmio8(0xc0400200UL, 32UL);
			zl_mmio8(0xc0400200UL, 116UL);
			zl_mmio8(0xc0400200UL, 104UL);
			zl_mmio8(0xc0400200UL, 114UL);
			zl_mmio8(0xc0400200UL, 101UL);
			zl_mmio8(0xc0400200UL, 97UL);
			zl_mmio8(0xc0400200UL, 100UL);
			zl_mmio8(0xc0400200UL, 115UL);
			zl_mmio8(0xc0400200UL, 32UL);
			zl_mmio8(0xc0400200UL, 97UL);
			zl_mmio8(0xc0400200UL, 114UL);
			zl_mmio8(0xc0400200UL, 101UL);
			zl_mmio8(0xc0400200UL, 32UL);
			zl_mmio8(0xc0400200UL, 98UL);
			zl_mmio8(0xc0400200UL, 108UL);
			zl_mmio8(0xc0400200UL, 111UL);
			zl_mmio8(0xc0400200UL, 99UL);
			zl_mmio8(0xc0400200UL, 107UL);
			zl_mmio8(0xc0400200UL, 101UL);
			zl_mmio8(0xc0400200UL, 100UL);
			zl_mmio8(0xc0400200UL, 32UL);
			zl_mmio8(0xc0400200UL, 119UL);
			zl_mmio8(0xc0400200UL, 105UL);
			zl_mmio8(0xc0400200UL, 116UL);
			zl_mmio8(0xc0400200UL, 104UL);
			zl_mmio8(0xc0400200UL, 111UL);
			zl_mmio8(0xc0400200UL, 117UL);
			zl_mmio8(0xc0400200UL, 116UL);
			zl_mmio8(0xc0400200UL, 32UL);
			zl_mmio8(0xc0400200UL, 97UL);
			zl_mmio8(0xc0400200UL, 32UL);
			zl_mmio8(0xc0400200UL, 116UL);
			zl_mmio8(0xc0400200UL, 105UL);
			zl_mmio8(0xc0400200UL, 109UL);
			zl_mmio8(0xc0400200UL, 101UL);
			zl_mmio8(0xc0400200UL, 111UL);
			zl_mmio8(0xc0400200UL, 117UL);
			zl_mmio8(0xc0400200UL, 116UL);
			zl_mmio8(0xc0400200UL, 10UL);
			zl_halt(2UL);
		}
		clock_ns = earliest;
		thr_state[next] = 0UL;
		thr_timed_out[next] = 1UL;
	}
	if ((uint64_t)(next == current)) {
		return 0UL;
	}
	prev = current;
	current = next;
	fresh = thr_new[next];
	if (fresh) {
		thr_new[next] = 0UL;
		sp = thr_stack[next];
		start = thr_start[next];
		arg = thr_arg[next];
		__zisk_thread_enter(((uint64_t)&thr_ctx + (prev * 208UL)), sp, start, arg);
		return 0UL;
	}
	__zisk_switch(((uint64_t)&thr_ctx + (prev * 208UL)), ((uint64_t)&thr_ctx + (next * 208UL)));
	return 0UL;
}

static uint64_t block(uint64_t ident, uint64_t deadline) {
	uint64_t self = 0, timed_out = 0;
	self = current;
	thr_state[self] = 1UL;
	thr_ident[self] = ident;
	thr_deadline[self] = deadline;
	thr_timed_out[self] = 0UL;
	schedule();
	timed_out = thr_timed_out[self];
	return timed_out;
}

static uint64_t wake(uint64_t ident, uint64_t n) {
	uint64_t woken = 0, j = 0, state = 0, waits_on = 0;
	woken = 0UL;
	j = 0UL;
	while ((uint64_t)((uint64_t)(j < nthreads) && (uint64_t)(zl_les(n, 0UL) || (uint64_t)(woken < n)))) {
		state = thr_state[j];
		waits_on = thr_ident[j];
		if ((uint64_t)((uint64_t)(state == 1UL) && (uint64_t)(waits_on == ident))) {
			thr_state[j] = 0UL;
			woken = (woken + 1UL);
		}
		j = (j + 1UL);
	}
	return woken;
}

uint64_t __zisk_thread_exit(void) {
	thr_state[current] = 2UL;
	schedule();
	zl_mmio8(0xc0400200UL, 122UL);
	zl_mmio8(0xc0400200UL, 105UL);
	zl_mmio8(0xc0400200UL, 115UL);
	zl_mmio8(0xc0400200UL, 107UL);
	zl_mmio8(0xc0400200UL, 32UL);
	zl_mmio8(0xc0400200UL, 108UL);
	zl_mmio8(0xc0400200UL, 105UL);
	zl_mmio8(0xc0400200UL, 98UL);
	zl_mmio8(0xc0400200UL, 99UL);
	zl_mmio8(0xc0400200UL, 58UL);
	zl_mmio8(0xc0400200UL, 32UL);
	zl_mmio8(0xc0400200UL, 101UL);
	zl_mmio8(0xc0400200UL, 120UL);
	zl_mmio8(0xc0400200UL, 105UL);
	zl_mmio8(0xc0400200UL, 116UL);
	zl_mmio8(0xc0400200UL, 101UL);
	zl_mmio8(0xc0400200UL, 100UL);
	zl_mmio8(0xc0400200UL, 32UL);
	zl_mmio8(0xc0400200UL, 116UL);
	zl_mmio8(0xc0400200UL, 104UL);
	zl_mmio8(0xc0400200UL, 114UL);
	zl_mmio8(0xc0400200UL, 101UL);
	zl_mmio8(0xc0400200UL, 97UL);
	zl_mmio8(0xc0400200UL, 100UL);
	zl_mmio8(0xc0400200UL, 32UL);
	zl_mmio8(0xc0400200UL, 114UL);
	zl_mmio8(0xc0400200UL, 101UL);
	zl_mmio8(0xc0400200UL, 115UL);
	zl_mmio8(0xc0400200UL, 117UL);
	zl_mmio8(0xc0400200UL, 109UL);
	zl_mmio8(0xc0400200UL, 101UL);
	zl_mmio8(0xc0400200UL, 100UL);
	zl_mmio8(0xc0400200UL, 10UL);
	zl_halt(2UL);
}

uint64_t pthread_attr_init(uint64_t attr) {
	return 0UL;
}

uint64_t pthread_attr_destroy(uint64_t attr) {
	return 0UL;
}

uint64_t pthread_attr_getstacksize(uint64_t attr, uint64_t size) {
	zl_store64(size, 0x40000UL);
	return 0UL;
}

uint64_t pthread_attr_setdetachstate(uint64_t attr, uint64_t state) {
	return 0UL;
}

uint64_t pthread_create(uint64_t thread, uint64_t attr, uint64_t start, uint64_t arg) {
	uint64_t stack = 0;
	if ((uint64_t)(nthreads == 64UL)) {
		return 35UL;
	}
	if ((uint64_t)(mem_ready == 0UL)) {
		mem_init();
	}
	stack = small_alloc(0x40000UL);
	if ((uint64_t)(stack == 0UL)) {
		return 35UL;
	}
	thr_stack[nthreads] = (stack + 0x40000UL);
	thr_start[nthreads] = start;
	thr_arg[nthreads] = arg;
	thr_new[nthreads] = 1UL;
	thr_state[nthreads] = 0UL;
	thr_deadline[nthreads] = 0xffffffffffffffffUL;
	zl_store64(thread, nthreads);
	nthreads = (nthreads + 1UL);
	return 0UL;
}

uint64_t __thrsleep(uint64_t ident, uint64_t clock_id, uint64_t abstime, uint64_t lock, uint64_t abort) {
	uint64_t deadline = 0, timed_out = 0;
	if ((uint64_t)((uint64_t)(abort != 0UL) && (uint64_t)(zl_load32(abort) != 0UL))) {
		return 4UL;
	}
	deadline = 0xffffffffffffffffUL;
	if ((uint64_t)(abstime != 0UL)) {
		deadline = timespec_ns(abstime);
	}
	timed_out = block(ident, deadline);
	if (timed_out) {
		return 35UL;
	}
	return 0UL;
}

uint64_t __thrwakeup(uint64_t ident, uint64_t n) {
	uint64_t woken = 0;
	woken = wake(ident, zl_sext32(n));
	if ((uint64_t)(0UL < woken)) {
		return 0UL;
	}
	return 3UL;
}

uint64_t usleep(uint64_t usec) {
	block(0UL, (clock_ns + ((usec & 0xffffffffUL) * 1000UL)));
	return 0UL;
}

uint64_t sched_yield(void) {
	schedule();
	return 0UL;
}

uint64_t getthrid(void) {
	return (0x186a0UL + current);
}

uint64_t getpid(void) {
	return 1UL;
}

uint64_t issetugid(void) {
	return 0UL;
}

static uint64_t die_from_signal(uint64_t sig) {
	zl_mmio8(0xc0400200UL, 122UL);
	zl_mmio8(0xc0400200UL, 105UL);
	zl_mmio8(0xc0400200UL, 115UL);
	zl_mmio8(0xc0400200UL, 107UL);
	zl_mmio8(0xc0400200UL, 32UL);
	zl_mmio8(0xc0400200UL, 108UL);
	zl_mmio8(0xc0400200UL, 105UL);
	zl_mmio8(0xc0400200UL, 98UL);
	zl_mmio8(0xc0400200UL, 99UL);
	zl_mmio8(0xc0400200UL, 58UL);
	zl_mmio8(0xc0400200UL, 32UL);
	zl_mmio8(0xc0400200UL, 107UL);
	zl_mmio8(0xc0400200UL, 105UL);
	zl_mmio8(0xc0400200UL, 108UL);
	zl_mmio8(0xc0400200UL, 108UL);
	zl_mmio8(0xc0400200UL, 101UL);
	zl_mmio8(0xc0400200UL, 100UL);
	zl_mmio8(0xc0400200UL, 32UL);
	zl_mmio8(0xc0400200UL, 98UL);
	zl_mmio8(0xc0400200UL, 121UL);
	zl_mmio8(0xc0400200UL, 32UL);
	zl_mmio8(0xc0400200UL, 115UL);
	zl_mmio8(0xc0400200UL, 105UL);
	zl_mmio8(0xc0400200UL, 103UL);
	zl_mmio8(0xc0400200UL, 110UL);
	zl_mmio8(0xc0400200UL, 97UL);
	zl_mmio8(0xc0400200UL, 108UL);
	zl_mmio8(0xc0400200UL, 32UL);
	zl_mmio8(0xc0400200UL, (48UL + zl_divu(sig, 10UL)));
	zl_mmio8(0xc0400200UL, (48UL + zl_remu(sig, 10UL)));
	zl_mmio8(0xc0400200UL, 10UL);
	zl_halt((128UL + sig));
}

static uint64_t raise_signal(uint64_t sig) {
	if ((uint64_t)((uint64_t)(sig != 0UL) && (uint64_t)(sig != 16UL))) {
		die_from_signal(sig);
	}
	return 0UL;
}

uint64_t thrkill(uint64_t tid, uint64_t sig, uint64_t tcb) {
	uint64_t ret_ = 0;
	ret_ = raise_signal(zl_sext32(sig));
	return ret_;
}

uint64_t kill(uint64_t pid, uint64_t sig) {
	uint64_t ret_ = 0;
	ret_ = raise_signal(zl_sext32(sig));
	return ret_;
}

uint64_t sigaction(uint64_t sig, uint64_t act, uint64_t oact) {
	if ((uint64_t)(oact != 0UL)) {
		memset(oact, 0UL, 16UL);
	}
	return 0UL;
}

uint64_t pthread_sigmask(uint64_t how, uint64_t set, uint64_t oset) {
	if ((uint64_t)(oset != 0UL)) {
		zl_store32(oset, 0UL);
	}
	return 0UL;
}

uint64_t sigaltstack(uint64_t ss, uint64_t oss) {
	if ((uint64_t)(oss != 0UL)) {
		zl_store64(oss, 0UL);
		zl_store64((oss + 8UL), 0UL);
		zl_store32((oss + 16UL), 4UL);
	}
	return 0UL;
}

uint64_t setitimer(uint64_t which, uint64_t value, uint64_t ovalue) {
	if ((uint64_t)(ovalue != 0UL)) {
		memset(ovalue, 0UL, 32UL);
	}
	return 0UL;
}

uint64_t kqueue(void) {
	return 3UL;
}

uint64_t kevent(uint64_t kq, uint64_t changelist, uint64_t nchanges, uint64_t eventlist, uint64_t nevents, uint64_t timeout) {
	uint64_t ns = 0;
	if ((uint64_t)(zl_sext32(nevents) == 0UL)) {
		return 0UL;
	}
	if ((uint64_t)(pipe_pending == 0UL)) {
		if ((uint64_t)(timeout == 0UL)) {
			block((uint64_t)&kevent_waiters, 0xffffffffffffffffUL);
		} else {
			ns = timespec_ns(timeout);
			if (zl_lts(0UL, ns)) {
				block((uint64_t)&kevent_waiters, (clock_ns + ns));
			}
		}
	}
	if ((uint64_t)(pipe_pending == 0UL)) {
		return 0UL;
	}
	memset(eventlist, 0UL, 32UL);
	zl_store64(eventlist, 4UL);
	zl_store16((eventlist + 8UL), 65535UL);
	zl_store64((eventlist + 16UL), 1UL);
	return 1UL;
}

uint64_t pipe2(uint64_t fds, uint64_t flags) {
	zl_store32(fds, 4UL);
	zl_store32((fds + 4UL), 5UL);
	return 0UL;
}

uint64_t write(uint64_t fd, uint64_t buf, uint64_t n) {
	uint64_t f = 0, ret_ = 0;
	f = zl_sext32(fd);
	if ((uint64_t)((uint64_t)(f == 1UL) || (uint64_t)(f == 2UL))) {
		uart_write(buf, n);
		return n;
	}
	if ((uint64_t)(f == 5UL)) {
		pipe_pending = 1UL;
		wake((uint64_t)&kevent_waiters, 0UL);
		return n;
	}
	ret_ = fail(9UL);
	return ret_;
}

uint64_t read(uint64_t fd, uint64_t buf, uint64_t n) {
	uint64_t f = 0, ret_ = 0;
	f = zl_sext32(fd);
	if ((uint64_t)(f == 0UL)) {
		return 0UL;
	}
	if ((uint64_t)(f == 4UL)) {
		if ((uint64_t)(pipe_pending == 0UL)) {
			ret_ = fail(35UL);
			return ret_;
		}
		pipe_pending = 0UL;
		if ((uint64_t)(n == 0UL)) {
			return 0UL;
		}
		zl_store8(buf, 0UL);
		return 1UL;
	}
	ret_ = fail(9UL);
	return ret_;
}

uint64_t open(uint64_t path, uint64_t flags, uint64_t mode) {
	uint64_t ret_ = 0;
	ret_ = fail(2UL);
	return ret_;
}

uint64_t openat(uint64_t dirfd, uint64_t path, uint64_t flags, uint64_t mode) {
	uint64_t ret_ = 0;
	ret_ = fail(2UL);
	return ret_;
}

uint64_t close(uint64_t fd) {
	return 0UL;
}

uint64_t fcntl(uint64_t fd, uint64_t cmd, uint64_t arg) {
	return 0UL;
}

uint64_t sysctl(uint64_t name, uint64_t namelen, uint64_t oldp, uint64_t oldlenp, uint64_t newp, uint64_t newlen) {
	uint64_t which = 0, ret_ = 0;
	if ((uint64_t)((uint64_t)((uint64_t)((uint64_t)((uint64_t)((namelen & 0xffffffffUL) == 2UL) && (uint64_t)(zl_load32(name) == 6UL)) && (uint64_t)(oldp != 0UL)) && (uint64_t)(oldlenp != 0UL)) && (uint64_t)(4UL <= zl_load64(oldlenp)))) {
		which = zl_load32((name + 4UL));
		if ((uint64_t)((uint64_t)(which == 3UL) || (uint64_t)(which == 25UL))) {
			zl_store32(oldp, 1UL);
			zl_store64(oldlenp, 4UL);
			return 0UL;
		}
		if ((uint64_t)(which == 7UL)) {
			zl_store32(oldp, 4096UL);
			zl_store64(oldlenp, 4UL);
			return 0UL;
		}
	}
	ret_ = fail(2UL);
	return ret_;
}

uint64_t getrlimit(uint64_t resource, uint64_t rlp) {
	zl_store64(rlp, 1024UL);
	zl_store64((rlp + 8UL), 1024UL);
	return 0UL;
}

uint64_t setrlimit(uint64_t resource, uint64_t rlp) {
	return 0UL;
}

uint64_t arc4random_buf(uint64_t buf, uint64_t n) {
	uint64_t i = 0, z = 0, k = 0;
	i = 0UL;
	while ((uint64_t)(i < n)) {
		rand_state = (rand_state + 0x9e3779b97f4a7c15UL);
		z = rand_state;
		z = ((z ^ zl_shr(z, 30UL)) * 0xbf58476d1ce4e5b9UL);
		z = ((z ^ zl_shr(z, 27UL)) * 0x94d049bb133111ebUL);
		z = (z ^ zl_shr(z, 31UL));
		k = 0UL;
		while ((uint64_t)((uint64_t)(k < 8UL) && (uint64_t)(i < n))) {
			zl_store8((buf + i), zl_shr(z, (8UL * k)));
			k = (k + 1UL);
			i = (i + 1UL);
		}
	}
	return 0UL;
}

uint64_t bind(void) {
	uint64_t ret_ = 0;
	ret_ = fail(78UL);
	return ret_;
}

uint64_t chmod(void) {
	uint64_t ret_ = 0;
	ret_ = fail(78UL);
	return ret_;
}

uint64_t connect(void) {
	uint64_t ret_ = 0;
	ret_ = fail(78UL);
	return ret_;
}

uint64_t dup3(void) {
	uint64_t ret_ = 0;
	ret_ = fail(78UL);
	return ret_;
}

uint64_t execve(void) {
	uint64_t ret_ = 0;
	ret_ = fail(78UL);
	return ret_;
}

uint64_t flock(void) {
	uint64_t ret_ = 0;
	ret_ = fail(78UL);
	return ret_;
}

uint64_t fstat(void) {
	uint64_t ret_ = 0;
	ret_ = fail(78UL);
	return ret_;
}

uint64_t fstatat(void) {
	uint64_t ret_ = 0;
	ret_ = fail(78UL);
	return ret_;
}

uint64_t fsync(void) {
	uint64_t ret_ = 0;
	ret_ = fail(78UL);
	return ret_;
}

uint64_t ftruncate(void) {
	uint64_t ret_ = 0;
	ret_ = fail(78UL);
	return ret_;
}

uint64_t getcwd(void) {
	uint64_t ret_ = 0;
	ret_ = fail(78UL);
	return ret_;
}

uint64_t getdents(void) {
	uint64_t ret_ = 0;
	ret_ = fail(78UL);
	return ret_;
}

uint64_t getpeername(void) {
	uint64_t ret_ = 0;
	ret_ = fail(78UL);
	return ret_;
}

uint64_t getrusage(void) {
	uint64_t ret_ = 0;
	ret_ = fail(78UL);
	return ret_;
}

uint64_t getsockname(void) {
	uint64_t ret_ = 0;
	ret_ = fail(78UL);
	return ret_;
}

uint64_t getsockopt(void) {
	uint64_t ret_ = 0;
	ret_ = fail(78UL);
	return ret_;
}

uint64_t listen(void) {
	uint64_t ret_ = 0;
	ret_ = fail(78UL);
	return ret_;
}

uint64_t lseek(void) {
	uint64_t ret_ = 0;
	ret_ = fail(78UL);
	return ret_;
}

uint64_t lstat(void) {
	uint64_t ret_ = 0;
	ret_ = fail(78UL);
	return ret_;
}

uint64_t mkdir(void) {
	uint64_t ret_ = 0;
	ret_ = fail(78UL);
	return ret_;
}

uint64_t pread(void) {
	uint64_t ret_ = 0;
	ret_ = fail(78UL);
	return ret_;
}

uint64_t pwrite(void) {
	uint64_t ret_ = 0;
	ret_ = fail(78UL);
	return ret_;
}

uint64_t readlinkat(void) {
	uint64_t ret_ = 0;
	ret_ = fail(78UL);
	return ret_;
}

uint64_t rename(void) {
	uint64_t ret_ = 0;
	ret_ = fail(78UL);
	return ret_;
}

uint64_t rmdir(void) {
	uint64_t ret_ = 0;
	ret_ = fail(78UL);
	return ret_;
}

uint64_t setsockopt(void) {
	uint64_t ret_ = 0;
	ret_ = fail(78UL);
	return ret_;
}

uint64_t socket(void) {
	uint64_t ret_ = 0;
	ret_ = fail(78UL);
	return ret_;
}

uint64_t stat(void) {
	uint64_t ret_ = 0;
	ret_ = fail(78UL);
	return ret_;
}

uint64_t unlink(void) {
	uint64_t ret_ = 0;
	ret_ = fail(78UL);
	return ret_;
}

uint64_t unlinkat(void) {
	uint64_t ret_ = 0;
	ret_ = fail(78UL);
	return ret_;
}
