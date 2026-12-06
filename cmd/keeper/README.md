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

### Ziren zkVM Implementation

Build for the Ziren zkVM platform, which is a MIPS ISA-based zkvm:

```bash
GOOS=linux GOARCH=mipsle GOMIPS=softfloat go build -tags "ziren" ./cmd/keeper
```

As an example runner, refer to https://gist.github.com/gballet/7b669a99eb3ab2b593324e3a76abd23d

### ZisK zkVM Implementation

Build for [ZisK](https://github.com/0xPolygonHermez/zisk)'s wasm machine, with the `zisk` tag for its accelerators and the `zkvm` tag for what suits any zkVM guest:

```bash
GOOS=wasip1 GOARCH=wasm go build -tags "zisk,zkvm" -overlay "$(go run ./_overlay/gen.go)" .
```

The guest reads the payload from stdin, as `cmd/fetchpayload` writes it.

In a guest every instruction executed is proven, and a function call costs sixty of them or more. Two things in this directory are there for that:

- `default.pgo` is the profile that the go command applies to the build without being asked (`-pgo=off` builds without it). It is not a measurement: it lists the call sites that are worth inlining. It goes stale as the sources move, one call site at a time and without a word. To make it again, profile the execution of blocks of the chain to prove, with the `zkvm` tag of the guest, and reduce the profile to its call sites:

  ```bash
  KEEPER_PAYLOADS=/path/to/payloads go test -tags "example,zkvm" -run '^$' -bench Payloads -benchtime 60x -cpuprofile cpu.pprof .
  (cd ../.. && go run build/keeper-pgo.go -o cmd/keeper/default.pgo -min 2 -all cmd/geth/default.pgo cmd/keeper/cpu.pprof)
  ```

  Inlining makes functions larger. A transpiler that lowers wasm's `br_table` to a chain of comparisons, as ZisK's did before its `feat/wasm-perf-steps` branch, pays for that at every jump of a Go function, and runs more steps with the profile than without.

- `_overlay` replaces two files of the Go runtime in a wasm guest: the comparison of memory, which the stock runtime does a byte at a time, and the hash of byte keys. Maps keyed by addresses and hashes go through both on every access. `_overlay/gen.go` leaves out a file that the toolchain in use has in another version. Without `-overlay` the keeper builds and runs the same, in more steps.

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
