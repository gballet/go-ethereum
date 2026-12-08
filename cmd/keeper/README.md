# Keeper - geth as a zkvm guest

Keeper command is a specialized tool for validating stateless execution of Ethereum blocks. It's designed to run as a zkvm guest.

## Overview

The keeper reads an RLP-encoded payload containing:
- A block to execute
- A witness with the necessary state data
- A chainID

It then executes the block statelessly and validates that the computed state root and receipt root match the values in the block header.

## Building Keeper

The keeper uses build tags to compile platform-specific input methods and chain configurations:

### Example Implementation

See `getpayload_example.go` for a complete example with embedded Hoodi block data:

```bash
# Build example with different chain configurations
go build -tags "example" ./cmd/keeper
```

### ZisK, as a RISC-V program

The `zisk-riscv64` target is the `zisk` build (see below) as a RISC-V ELF instead of a wasm module:
same tags, same accelerators, through the riscv64 backend of the same Go bindings. ZisK has no
operating system, so keeper is built as an OpenBSD program with a replacement libc, see
[zisk/README.md](zisk/README.md). The payload is the zkVM's input, mapped in memory.

### ZisK, in its own instruction set

ZisK executes its own instruction set; RISC-V and wasm are translated to it. A Go toolchain with
the `zisk` port (`GOOS=zisk GOARCH=zisk`, not part of the Go release) compiles to that instruction
set directly, with its own runtime: no libc, no linker script, no floating-point library. The port
sets the `zisk` build tag itself, as any `GOOS` and `GOARCH` is one, so this is the `zisk` build
again, same accelerators, through the backend of the Go bindings for that target:

```bash
GOOS=zisk GOARCH=zisk go build -tags zkvm,math_big_pure_go -o keeper.zisk .
zisk-run -elf keeper-zisk.elf keeper.zisk
ziskemu -e keeper-zisk.elf -i payload.bin
```

- `math_big_pure_go` is for `go-bigmodexpfix`, whose `math/big` declares assembly routines for
  every architecture it is not told otherwise about.
- The linker writes the program alone. `zisk-run`, from `misc/zisk` of that toolchain, adds ZisK's
  boot code and library to it, and points the calls of the bindings at the library's routines; it
  also runs the program itself, without `-elf`.
- The payload is the zkVM's input, mapped in memory and read in place, as for the RISC-V program:
  `payload.bin` is the RLP payload after its length as a little-endian `uint64`, padded with zeros
  to a multiple of 8, which is what `ziskemu -i` takes (`zisk-run -raw-input payload.bin`
  likewise).
- The bindings need their backend for this target, which no published version of
  `github.com/0xPolygonHermez/zisk/ziskasm/lang/go` has yet: build with a `go.work` that replaces
  the module with a checkout that does.
- `default.pgo` applies, as to any build of this directory. The `_overlay` files do not: they
  make up for what the wasm and riscv64 runtimes do a byte at a time, and this runtime compares
  and copies memory with ZisK's instructions for that and reads the words of a key unaligned.
- A nil pointer dereference is checked for, and panics. With `GOZISK=nilfault` in the environment
  of the build it is not, and ends the execution instead, as it does in the RISC-V program: 2%
  fewer steps on mainnet blocks.

`build/ci.go` has no target for it, as it builds with the Go release it downloads.

### Ziren zkVM Implementation

Build for the Ziren zkVM platform, which is a MIPS ISA-based zkvm:

```bash
GOOS=linux GOARCH=mipsle GOMIPS=softfloat go build -tags "ziren" ./cmd/keeper
```

As an example runner, refer to https://gist.github.com/gballet/7b669a99eb3ab2b593324e3a76abd23d

### ZisK zkVM Implementation

Build for [ZisK](https://github.com/0xPolygonHermez/zisk)'s wasm machine, with the `zisk` tag for its accelerators and the `zkvm` tag for what suits any zkVM guest:

```bash
GOOS=wasip1 GOARCH=wasm go build -tags "zisk,zkvm" -gcflags=all=-d=softfloat -overlay "$(go run ./_overlay/gen.go)" .
```

The guest reads the payload from stdin, as `cmd/fetchpayload` writes it.

The module has no floating-point instruction. ZisK runs one only when built with its float library (`--features float`), which it is not by default, and otherwise refuses a module that holds any, executed or not: built without `softfloat`, this one has 1,364 in 140 functions. `-gcflags=all=-d=softfloat` makes the compiler call the runtime's soft-float routines instead, and the overlay below keeps `math` off the one assembly file it has for wasm (`math_floor_asm.go`).

In a guest every instruction executed is proven, and a function call costs sixty of them or more. Two things in this directory are there for that:

- `default.pgo` is the profile that the go command applies to the build without being asked (`-pgo=off` builds without it). It is not a measurement: it lists the call sites that are worth inlining. It goes stale as the sources move, one call site at a time and without a word. To make it again, profile the execution of blocks of the chain to prove, with the `zkvm` tag of the guest, and reduce the profile to its call sites:

  ```bash
  KEEPER_PAYLOADS=/path/to/payloads go test -tags "example,zkvm" -run '^$' -bench Payloads -benchtime 60x -cpuprofile cpu.pprof .
  (cd ../.. && go run build/keeper-pgo.go -o cmd/keeper/default.pgo -min 2 -all cmd/geth/default.pgo cmd/keeper/cpu.pprof)
  ```

  Inlining makes functions larger. A transpiler that lowers wasm's `br_table` to a chain of comparisons, as ZisK's did before its `feat/wasm-perf-steps` branch, pays for that at every jump of a Go function, and runs more steps with the profile than without.

- `_overlay` replaces two files of the Go runtime in a wasm guest: the comparison of memory, which the stock runtime does a byte at a time, and the hash of byte keys. Maps keyed by addresses and hashes go through both on every access. `_overlay/gen.go` leaves out a file that the toolchain in use has in another version. Without `-overlay` the keeper builds and runs the same, in more steps, and needs a ZisK with the float library (see above).

## Creating a Custom Platform Implementation

To add support for a new platform (e.g., "myplatform"), create a new file with the appropriate build tag:

### 1. Create `getinput_myplatform.go`

```go
//go:build myplatform

package main

import (
    "github.com/ethereum/go-ethereum/params"
    // ... other imports as needed
)

// getInput returns the RLP-encoded payload
func getInput() []byte {
    // Your platform-specific code to retrieve the RLP-encoded payload
    // This might read from:
    // - Memory-mapped I/O
    // - Hardware registers
    // - Serial port
    // - Network interface
    // - File system

    // The payload must be RLP-encoded and contain:
    // - Block with transactions
    // - Witness with parent headers and state data

    return encodedPayload
}
```
