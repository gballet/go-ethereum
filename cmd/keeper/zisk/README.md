# Keeper on the ZisK zkVM, as a RISC-V program

[ZisK](https://github.com/0xPolygonHermez/zisk) runs RISC-V (RV64GC) programs with no operating system. Keeper targets it by compiling for `GOOS=openbsd GOARCH=riscv64`: on OpenBSD, the Go runtime and the `syscall` package never issue system calls themselves and call libc instead. The files in this directory replace libc with an implementation for the zkvm, so the resulting program makes no system calls.

This is the `zisk-riscv64` target of `build/ci.go`: the same `zisk,zkvm` build as the `zisk` target (see [the keeper's README](../README.md)), which is a wasm module. The ZisK accelerators are reached through the same Go bindings, whose riscv64 backend issues the ZisK instructions from assembly.

## Building

[zig](https://ziglang.org) is required as the C compiler and linker (tested with 0.16.0). It cross-compiles to bare-metal RISC-V without a dedicated toolchain. Set `ZIG` to use a zig binary that isn't on the `PATH`. The scripts only need a POSIX shell.

From `cmd/keeper` (Go 1.27.4, the release `build/checksums.txt` pins):

```bash
{
    printf '{"Replace":{'
    for r in runtime/memmove_riscv64.s=zisk/memmove_riscv64.s runtime/malloc.go=_overlay/runtime_malloc.go \
        encoding/binary/binary.go=_overlay/encoding_binary.go \
        internal/byteorder/byteorder.go=_overlay/internal_byteorder.go \
        internal/bytealg/equal_riscv64.s=_overlay/equal_riscv64.s \
        internal/runtime/maps/runtime_alg.go=_overlay/runtime_alg.go \
        internal/abi/abi_riscv64.go=_overlay/abi_riscv64.go \
        runtime/asm_riscv64.s=_overlay/runtime_asm_riscv64.s \
        runtime/preempt_riscv64.s=_overlay/runtime_preempt_riscv64.s \
        runtime/sys_openbsd_riscv64.s=_overlay/runtime_sys_openbsd_riscv64.s \
        reflect/float32reg_riscv64.s=_overlay/reflect_float32reg_riscv64.s \
        math/floor_asm.go=_overlay/math_floor_asm.go math/dim_asm.go=_overlay/math_dim_asm.go \
        math/exp_asm.go=_overlay/math_exp_asm.go math/exp2_asm.go=_overlay/math_exp2_asm.go \
        internal/runtime/atomic/atomic_riscv64.s=_overlay/atomic_riscv64.s \
        runtime/atomic_riscv64.s=_overlay/runtime_atomic_riscv64.s \
        crypto/internal/fips140/sha256/sha256block_riscv64.s=_overlay/sha256block_riscv64.s; do
        printf '%s"%s/src/%s":"%s/%s"' "$sep" "$(go env GOROOT)" "${r%%=*}" "$PWD" "${r#*=}"
        sep=,
    done
    printf '}}'
} > /tmp/keeper-zisk-overlay.json
ZISK_COMPILE=$(zisk/gocompile.sh) ZISK_FLOAT=soft GOEXPERIMENT=nosizespecializedmalloc \
GOOS=openbsd GOARCH=riscv64 GORISCV64=rva22u64 CGO_ENABLED=0 go build -tags zisk,zkvm \
    -gcflags=all=-d=compressinstructions=0,softfloat -asmflags=all=-d=compressinstructions=0 \
    -overlay /tmp/keeper-zisk-overlay.json \
    -toolexec "$PWD/zisk/toolexec.sh" -o keeper-zisk.elf .
```

The ELF contains no compressed (RVC) instructions: ZisK only decodes them when built with its `compressed` feature, which is off by default. `extld.sh` builds the shim for RV64IMFD, and the flags above stop the Go compiler and assembler from emitting RVC, which they do by default since Go 1.26. Nor does it contain a floating-point instruction, see [Floating point](#floating-point).

Nor an atomic one, of the A extension (`LR`, `SC`, `AMO*`), nor a `FENCE`: a guest has one thread, which nothing interrupts, and an atomic operation is the loads and stores that it is made of. Go does them with those instructions in two places, and both are replaced. The runtime's are assembly: `internal/runtime/atomic/atomic_riscv64.s` and `runtime/atomic_riscv64.s`, which `-overlay` replaces with `../_overlay/atomic_riscv64.s` and `../_overlay/runtime_atomic_riscv64.s`. The others the compiler generates inline, for `sync/atomic` and what is built on it (a `Mutex`, a `Pool`): the compiler of `gocompile.sh`, below, generates loads and stores. Without `ZISK_COMPILE` the build has those. To check a build:

```bash
llvm-objdump -d --mattr=+a keeper-zisk.elf | grep -cE '\s(lr|sc|amo[a-z]+)\.[wd]|\sfence'   # 0
```

`--mattr=+a` is there because the ELF no longer says that it has the A extension, and a disassembler that believes it would not name such an instruction if there were one. The same goes for the words of `.text` themselves: none has the opcode of the A extension (`0x2f`) or that of `FENCE` (`0x0f`).

The stock build has 2,901 atomic instructions and 473 `FENCE`, of which a mainnet block executes 97,000 times one of the former, for a mutex or a pool most of the time. `internal/atomiccheck` is a program that checks what the operations do, those of the compiler and those of the runtime: build it as the keeper is built above, with `-ldflags=-checklinkname=0` and `./internal/atomiccheck` for the package, and run it in the emulator, where it prints how many of its checks passed.

Three settings are there for the step count only, and the build works without any of them. What each saves is given for 10 mainnet blocks (3,552,383,426 steps) and for the example block (1,718,180):

- `GORISCV64=rva22u64` lets the compiler use the Zba, Zbb and Zbs extensions, which ZisK decodes: 1.6%, 57,856 steps. `rva23u64` does not run.
- `-overlay` replaces three files of the Go tree, each with a whole file made from the one of Go 1.27.4. With another release, leave out a replacement whose original has changed (`build/ci.go` compares their SHA-256 and does so).
  - `runtime/memmove_riscv64.s` with `memmove_riscv64.s`, which is ZisK's instruction for copying memory: 8.4%, 149,423 steps. The runtime's own copies a word per instruction, and a byte when the source and the destination are not aligned alike.
  - `internal/bytealg/equal_riscv64.s` and `internal/runtime/maps/runtime_alg.go` with the files of `../_overlay`: `memequal` and the hash of a byte key read words whatever the alignment, where the runtime's read bytes (an address, which is 20 bytes, is compared a byte at a time). Together 3.7%, 34,542 steps.
- `encoding/binary/binary.go` and `internal/byteorder/byteorder.go` with `../_overlay/encoding_binary.go` and `../_overlay/internal_byteorder.go`: a 16, 32 or 64-bit word is read with one load and written with one store. The riscv64 compiler assumes that an unaligned load traps, and takes a word from a byte slice a byte at a time, 22 instructions for 64 bits; ZisK loads an unaligned word like any other. 2% of the steps of 10 mainnet blocks, where the compiler is the release's.
- `crypto/internal/fips140/sha256/sha256block_riscv64.s` with `../_overlay/sha256block_riscv64.s`: the block function of SHA-256 is ZisK's precompile, one instruction a block, for every digest of the program: the SHA-256 precompile of the EVM, the hash of a block's requests, the versioned hash of a blob. The root of a stateless input's payload request, which is nearly all the SHA-256 of a block, calls the precompile itself (`../sha256_zisk.go`).
- `ZISK_COMPILE=$(zisk/gocompile.sh)` compiles with a Go compiler that `gocompile.sh` builds from the sources of the toolchain in use, with changes to the riscv64 back end: the atomic operations above, and two for the step count. The release's assumes that an unaligned load traps. A value whose type is an array of bytes (an address, a hash) is aligned to one byte: the compiler copies and zeroes it a byte at a time, 76 instructions for a hash where four loads and four stores do, and one instruction in four that the keeper executed was a load or a store of one byte. The two changes are that the rules for moving and zeroing memory take any type to be aligned to a word, and that the compiler may load an unaligned word, as it does for amd64 and arm64, which also lets it turn the loads of the bytes of a word into one load. ZisK loads a word from any address. 22% of the steps of a mainnet block. `toolexec.sh` runs that compiler in place of the release's, and the release's when the variable is not set. The script takes 12 seconds the first time and keeps the compiler in the build cache; it refuses the sources of another release than Go 1.27.4.
- `runtime/malloc.go` with `../_overlay/runtime_malloc.go`, and `GOEXPERIMENT=nosizespecializedmalloc` with it: an allocator that never frees, for a program whose collector is off. An object is the next bytes of a chunk of fresh memory, where the stock allocator spends hundreds of instructions an object on the size classes, spans and bitmaps of a collector that never runs. It is the runtime's own `sbrk` debug mode with a shorter path to it, which the rest of the runtime knows: memory is not collected and finalizers do not run. It takes its memory from the heap's arenas and not from the system directly: the `mmap` of this libc (below) backs only the start of a mapping of 8MB or more that is not an arena, and an object of that size would share its memory with what is allocated after it.
- `ZISK_LIBC` selects the libc, at link time. `fast`, the default, is `libc_fast.c`. `guarded` is `libc.c`, which adds the guard pages described below: filling and checking them is 100,547 steps of every run.

Add the `example` tag to embed the example Hoodi block instead of reading the input. The release build is `go run build/ci.go keeper`, which produces `build/bin/keeper-zisk-riscv64` with these settings (`ZISK_LIBC` is taken from the environment). It downloads the zig version pinned in `build/checksums.txt` into `build/cache` and verifies it, so there's nothing to install.

The linker prints `loadinternal: cannot find runtime/cgo`; this is expected.

## How it works

- `toolexec.sh`: the go command refuses `-linkmode=external` without cgo, but cmd/link supports it. This wrapper adds it to the final link, with `extld.sh` as the external linker.
- `extld.sh`: compiles the files below with `zig cc` (clang) and links them statically with the Go object using `zig ld.lld` and `zisk.ld`. zig's caches go to a temporary directory unless `ZIG_GLOBAL_CACHE_DIR`/`ZIG_LOCAL_CACHE_DIR` are set, so the build doesn't write to `$HOME`.
- `zisk.ld`: the ZisK memory layout. This is the layout of ZisK 1.5, whose addresses are 33 bits wide: code and read-only data go to ROM at `0xa8000000`, the initial stack at `0xc0000000`, data after the ZisK system and output areas and the RAM of the ZisK libraries (`0xc0470000`), and the heap fills the rest of the 512MB of RAM that the executors reserve, up to `0xe0000000`. Earlier revisions of ZisK had the ROM at `0x90000000`, the RAM at `0xa0000000` and the input at `0x10000000`: a guest linked for one layout does not run on the other.
- `crt0.S`, `libc.c`, `libc_fast.c` and `switch.S` are generated from a Lean model of this libc, in which properties of it are formally proved (the `lean/` paths in their headers). The model is not part of this tree yet; the generated files are checked in, so building keeper does not need Lean.
- `crt0.S`: sets up the stack as the OpenBSD kernel would (argc, argv, `GOGC=off` in envp, auxv) and enters the Go runtime.
- `libc_fast.c`: the libc functions referenced by the runtime, `syscall` and `os`:
  - memory: `mmap` is a bump allocator, and nothing is freed. Go heap arenas are placed 64MB-aligned, and everything else goes around them. The runtime reserves tables of up to 512MB indexed by address over a 48-bit address space. Without an MMU they can't be backed lazily, but no address above `0xc0000000` exists, so only their first few KB are ever touched. Only that part is allocated. `libc.c` is the same libc with a check of that: each such part is followed by a guard page filled with a known pattern, which `exit` verifies.
  - threads: cooperative, on the single hart. The runtime needs a few OS threads even with GOMAXPROCS=1. One is `sysmon`. Another is needed during package initialization, when the main goroutine is locked to the initial thread: when it blocks, the runtime hands its work to a new thread. A thread only gives up the hart when it blocks or yields, and the next one is picked round-robin, so execution is deterministic.
  - time: a virtual clock. It only advances when all threads sleep, jumping to the earliest deadline.
  - I/O: fd 1 and 2 go to the ZisK UART. There is no filesystem.
  - randomness: `arc4random_buf` is a fixed-seed generator. It is not a source of secrets.
- `switch.S`: the thread context switch, and the entry of a new thread.

Under the `zkvm` tag, geth also skips its own goroutines on the keeper path: the digest pipeline and the work groups of `StateDB.IntermediateRoot`, `StateDB.Commit` and the trie all run inline. The runtime still creates its own goroutines (sweeper, scavenger, forced GC helper, finalizers). They are scheduled cooperatively.

## Running

The input is the RLP-encoded payload. ZisK maps it in memory (at `0x10000010`, after 8 reserved bytes and its 8-byte length), and keeper gets it from the zkVM's `read_input`, without copying it. Pass it as a legacy input file, which adds the length prefix:

```bash
ziskemu -e keeper-zisk.elf --legacy-inputs payload.rlp
```

Keeper prints nothing on success. On failure it prints the reason to the UART and exits with a nonzero code, which `ziskemu` reports and exits with. Exit code 3 comes from the libc of a `ZISK_LIBC=guarded` build: the runtime wrote to one of the guard pages, that is beyond the part of a table that is backed by memory. Keeper doesn't commit public outputs yet.

### Floating point

ZisK executes the RISC-V F and D instructions through its float library, but only when built with the `float` feature, which is off by default; without it, an ELF that holds a single one, executed or not, is refused. The Go compiler emits them, in the runtime as well as in regular code: a hard-float build of the keeper has 1,159 of them in 224 functions, and runs 3,296 on a mainnet block, all but 92 of them one comparison in `runtime.deductSweepCredit`.

The build above has none, and runs on a ZisK built either way:

- `-gcflags=all=-d=softfloat` makes the compiler call the runtime's soft-float routines, and pass floating-point values as it does integers.
- That leaves the assembly of the Go tree, which `-overlay` replaces, each file with a whole file made from the one of Go 1.27.4:
  - `internal/abi/abi_riscv64.go`: no argument is passed in a floating-point register. `reflect` and the runtime lay out the registers of a call from it, and must agree with the compiler.
  - `runtime/asm_riscv64.s`, `runtime/preempt_riscv64.s`, `runtime/sys_openbsd_riscv64.s`: the same files without the instructions that save and restore the floating-point registers (`spillArgs`, `unspillArgs`, `asyncPreempt`, `mstart_stub`, `sigtramp`).
  - `reflect/float32reg_riscv64.s`: the two conversions, on integers.
  - `math/floor_asm.go`, `dim_asm.go`, `exp_asm.go`, `exp2_asm.go`: `math` does not use its assembly.
- `ZISK_FLOAT=soft` makes `extld.sh` drop the `fsd` and `fld` of `switch.S`, which save the callee-saved floating-point registers across a thread switch. The file is generated from the Lean model, which saves them: the instructions are removed from a copy at build time, and that copy is not what the model proves. The C of the libc has no floating-point instruction, though it is compiled for RV64IMAFD, the ABI of the Go object.

These go together: `softfloat` without the replacement of `abi_riscv64.go` passes floating-point arguments one way and has `reflect` pass them another. The soft-float build is also the smaller one in steps, as a floating-point instruction is a trap into the float library. Without `softfloat`, without the nine replacements and with `ZISK_FLOAT` unset, the build is the hard-float one, for a ZisK built with `float`:

```bash
cargo build --release -p ziskemu --features float
```

go-ethereum's own code has floating-point arithmetic in what the keeper links of `metrics`, `triedb/pathdb`, `triedb`, `core/rawdb`, `common` (`StorageSize.String`) and `core/types`, 24 functions in all. A block runs 8 such instructions of it, at start-up: 6 in `metrics.newMeter` and 2 in the initialization of `core/types`.

### Example run

`ziskemu` 1.4.0-alpha built with `float`, running the build above (Go 1.27.4) on the example Hoodi block (`1192c3_payload.rlp`):

| Input | Result | Steps |
|---|---|---|
| valid payload | exit 0 | 1,718,180 |
| header state root replaced | `stateless self-validation root mismatch`, exit 11 | 1,724,024 |

`internal/precompilecheck` built the same way passes its 59,029 checks: the precompile test vectors of `core/vm`, those of MODEXP included, the secp256k1 group law, ADD, DIV, MOD, SDIV, SMOD, MUL, EXP, ADDMOD and MULMOD run in the EVM against `uint256` on 6,432 sets of operands, the SHA-256 of the standard library on messages of every length up to 300 bytes, at every alignment, and Keccak-256 on those up to 700 bytes.

### Where the steps go

The ELF keeps its symbol table, so `ziskemu` can attribute the steps to functions:

```bash
ziskemu -e keeper-zisk.elf --legacy-inputs payload.rlp -X -S --disasm steps.txt
```

`steps.txt` lists every instruction with the number of times it ran, under the name of its function. `-X` alone prints the totals by opcode and by kind of memory access. The call-stack reports of `-S` (`-D`, `--top-functions`) are not available: `ziskemu` 1.4.0-alpha gives up tracking calls at the first floating-point instruction, whose trap into ZisK's float library it does not see as one.

## With TinyGo instead

[tinygo/](tinygo/README.md) is an experiment that builds the same keeper with TinyGo for a bare-metal riscv64 target: no OpenBSD, libc shim or zig, and no floating-point instruction. It needs a patched TinyGo; that directory lists what and holds the patches.
