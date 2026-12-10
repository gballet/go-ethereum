# Keeper on ZisK with TinyGo (experiment)

The keeper as a RISC-V program for ZisK, built by [TinyGo](https://tinygo.org) instead of the Go toolchain: no OpenBSD target, no libc shim, no zig. TinyGo 0.44.0 does not do it out of the box; this directory holds what it lacks, as an overlay on its release image.

## What TinyGo needs

| | Problem in TinyGo 0.44.0 | Here |
|---|---|---|
| 1 | With the Go 1.27 it ships with, `hash/maphash` does not build (`internal/runtime/maps`), and `core` imports it. | Go 1.26 in the image. |
| 2 | No bare-metal riscv64 target without a board: the runtime needs `main`, `putchar`, a clock and `exit`. | `overlay/targets/zisk.json`, `zisk.ld` (the ZisK memory map), `overlay/src/runtime/runtime_zisk.go`. |
| 3 | The goroutine switch for RISC-V saves registers with `sw`/`lw` in 4-byte slots: on RV64 the first switch returns to a truncated address. `-scheduler=none` is not a way out, go-ethereum starts goroutines (errgroup, trie prefetcher and hasher, pathdb). | `overlay/src/internal/task/task_stack_tinygoriscv.S`, with slots sized by XLEN. |
| 4 | compiler-rt and picolibc are built for every riscv64 target with `-march=rv64gc` and the medlow code model, whatever the target says: compressed instructions, which ZisK does not decode by default, and with soft float, relocations that cannot reach `0xa8000000`. | `rebuild-libs.sh` rebuilds both with TinyGo's clang for `rv64ima_zicsr`, medany. |
| 5 | `crypto/rand` has no reader on a board without an RNG and panics (`no rng`); `hash/maphash` seeds itself from it. | `overlay/src/crypto/rand/rand_zisk.go`: a fixed-seed stream, as in `../libc.c`. |
| 6 | A bare-metal target is `GOOS=linux GOARCH=arm` to the Go code, so `github.com/gofrs/flock` (the chain freezer's lock) pulls `golang.org/x/sys/unix`, whose system calls TinyGo rejects. | `mocks/flock`, through a `replace`. |
| 7 | `-gc=leaking` zeroes every allocation on bare metal, with picolibc's byte loop. ZisK's RAM starts zeroed. | The `Containerfile` retags `zero_new_alloc*.go`. |
| 8 | (Optional) picolibc's `memcpy`/`memset` are byte loops. | `overlay/src/runtime/zisk_mem.S`: the DMA precompiles, one step each. |

The accelerators need nothing from TinyGo: the ZisK Go bindings reach them through cgo on RISC-V (the C headers and thunks), as they do on wasm.

## Building and running

```bash
podman build --network none -t keeper-zisk-tinygo cmd/keeper/zisk/tinygo

# in the image, from cmd/keeper, with go.mod carrying
#   replace github.com/gofrs/flock => ./zisk/tinygo/mocks/flock
cp -a /opt/zisk-tinygo-cache/. ~/.cache/tinygo/
tinygo build -target=zisk -tags zkvm -o keeper-zisk.elf .

ziskemu -e keeper-zisk.elf --legacy-inputs payload.rlp
```

The target sets the `zisk` tag, the leaking allocator (the keeper never collects), the `tasks` scheduler and 2 MiB goroutine stacks. The ELF is RV64IMA with soft float (`Tag_RISCV_arch: rv64i2p1_m2p0_a2p1_zicsr2p0...`, no F, D or C), so unlike the Go toolchain's it has no instruction that needs ZisK's `float` feature.

## Results

ziskemu 1.4.0-alpha, TinyGo 0.44.0 with Go 1.26.6, the example Hoodi block:

| Build | Result | Steps | Code and read-only data |
|---|---|---|---|
| TinyGo, riscv64 | exit 0 | 2,733,424 | 2.2 MB |
| TinyGo, riscv64, without item 8 | exit 0 | 3,897,243 | |
| TinyGo, riscv64, header state root replaced | `stateless self-validation root mismatch`, exit 11 | | |
| Go, `openbsd/riscv64` and the libc shim | exit 0 | 3,447,702 | 10.7 MB |
| Go, wasm | exit 0 | 28,707,136 | |

`internal/precompilecheck` built the same way passes its 1,000 checks.

## Not covered

- One block and the precompile vectors are all that ran. TinyGo's reflection, maps and scheduler are its own; nothing else was compared with the Go toolchain's.
- A goroutine's stack has a fixed size and no guard: a deep enough EVM call chain overflows it silently, where Go grows the stack.
- The TinyGo wasm build (`-target=wasip1`) of the keeper compiles but rejects the first transaction (`invalid transaction v, r, s values`): `crypto/curve_zisk.go` builds its constants from 64-bit limbs as `big.Word`s, which are 32 bits there.
- The ELF was not run on a ZisK built without `float`.
