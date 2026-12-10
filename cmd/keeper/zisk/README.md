# Keeper on the ZisK zkVM, as a RISC-V program

[ZisK](https://github.com/0xPolygonHermez/zisk) runs RISC-V (RV64GC) programs with no operating system. Keeper targets it by compiling for `GOOS=openbsd GOARCH=riscv64`: on OpenBSD, the Go runtime and the `syscall` package never issue system calls themselves and call libc instead. The files in this directory replace libc with an implementation for the zkvm, so the resulting program makes no system calls.

This is the `zisk-riscv64` target of `build/ci.go`: the same `zisk,zkvm` build as the `zisk` target (see [the keeper's README](../README.md)), which is a wasm module. The ZisK accelerators are reached through the same Go bindings, `github.com/0xPolygonHermez/zisk/ziskasm/lang/go`, whose riscv64 backend issues the ZisK instructions from assembly.

## Building

[zig](https://ziglang.org) is required as the C compiler and linker (tested with 0.16.0). It cross-compiles to bare-metal RISC-V without a dedicated toolchain. Set `ZIG` to use a zig binary that isn't on the `PATH`. The scripts only need a POSIX shell.

From `cmd/keeper` (Go 1.27.4, the release `build/checksums.txt` pins):

```bash
printf '{"Replace":{"%s/src/runtime/memmove_riscv64.s":"%s/zisk/memmove_riscv64.s","%s/src/internal/bytealg/equal_riscv64.s":"%s/_overlay/equal_riscv64.s","%s/src/internal/runtime/maps/runtime_alg.go":"%s/_overlay/runtime_alg.go"}}' \
    "$(go env GOROOT)" "$PWD" "$(go env GOROOT)" "$PWD" "$(go env GOROOT)" "$PWD" > /tmp/keeper-zisk-overlay.json
GOOS=openbsd GOARCH=riscv64 GORISCV64=rva22u64 CGO_ENABLED=0 go build -tags zisk,zkvm \
    -gcflags=all=-d=compressinstructions=0 -asmflags=all=-d=compressinstructions=0 \
    -overlay /tmp/keeper-zisk-overlay.json \
    -toolexec "$PWD/zisk/toolexec.sh" -o keeper-zisk.elf .
```

The ELF contains no compressed (RVC) instructions: ZisK only decodes them when built with its `compressed` feature, which is off by default. `extld.sh` builds the shim for RV64IMAFD, and the flags above stop the Go compiler and assembler from emitting RVC, which they do by default since Go 1.26.

Three settings are there for the step count only, and the build works without any of them. What each saves is given for 10 mainnet blocks (3,552,383,426 steps) and for the example block (1,718,180), as measured on `ziskemu` 1.4.0-alpha, before the layout of ZisK 1.5:

- `GORISCV64=rva22u64` lets the compiler use the Zba, Zbb and Zbs extensions, which ZisK decodes: 1.6%, 57,856 steps. `rva23u64` does not run.
- `-overlay` replaces three files of the Go tree, each with a whole file made from the one of Go 1.27.4. With another release, leave out a replacement whose original has changed (`build/ci.go` compares their SHA-256 and does so).
  - `runtime/memmove_riscv64.s` with `memmove_riscv64.s`, which is ZisK's instruction for copying memory: 8.4%, 149,423 steps. The runtime's own copies a word per instruction, and a byte when the source and the destination are not aligned alike.
  - `internal/bytealg/equal_riscv64.s` and `internal/runtime/maps/runtime_alg.go` with the files of `../_overlay`: `memequal` and the hash of a byte key read words whatever the alignment, where the runtime's read bytes (an address, which is 20 bytes, is compared a byte at a time). Together 3.7%, 34,542 steps. They are to this target what `../_overlay/gen.go` sets up for the wasm one.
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

The input is the RLP-encoded payload. ZisK maps it in memory (at `0x20000010`, after 8 reserved bytes and its 8-byte length), and keeper gets it from the zkVM's `read_input`, without copying it. Pass it as a legacy input file, which adds the length prefix:

```bash
ziskemu -e keeper-zisk.elf --legacy-inputs payload.rlp
```

Keeper prints nothing on success. On failure it prints the reason to the UART and exits with a nonzero code, which `ziskemu` reports and exits with. Exit code 3 comes from the libc of a `ZISK_LIBC=guarded` build: the runtime wrote to one of the guard pages, that is beyond the part of a table that is backed by memory. Keeper doesn't commit public outputs yet.

### Floating point

The Go compiler emits RISC-V F and D instructions, in the runtime as well as in regular code, and `-gcflags=all=-d=softfloat` does not work on riscv64. ZisK executes them through its float library, but only when built with the `float` feature, which is off by default:

```bash
cargo build --release -p ziskemu --features float
```

### Example run

`ziskemu` 1.5.0-alpha (`pre-develop-1.5.0-alpha`) built with `float`, running the build above (Go 1.27.4) on the example Hoodi block (`1192c3_payload.rlp`):

| Input | Result | Steps |
|---|---|---|
| valid payload | exit 0 | 1,588,394 |
| header state root replaced | `stateless self-validation root mismatch`, exit 11 | 1,593,936 |

`internal/precompilecheck` built the same way passes its 1,000 checks (the precompile test vectors of `core/vm` and the secp256k1 group law) in 1,757,356,911 steps.

### Where the steps go

The ELF keeps its symbol table, so `ziskemu` can attribute the steps to functions:

```bash
ziskemu -e keeper-zisk.elf --legacy-inputs payload.rlp -X -S --disasm steps.txt
```

`steps.txt` lists every instruction with the number of times it ran, under the name of its function. `-X` alone prints the totals by opcode and by kind of memory access. The call-stack reports of `-S` (`-D`, `--top-functions`) are not available: `ziskemu` 1.4.0-alpha gives up tracking calls at the first floating-point instruction, whose trap into ZisK's float library it does not see as one.

## With TinyGo instead

[tinygo/](tinygo/README.md) is an experiment that builds the same keeper with TinyGo for a bare-metal riscv64 target: no OpenBSD, libc shim or zig, and no floating-point instruction. It needs a patched TinyGo; that directory lists what and holds the patches.
