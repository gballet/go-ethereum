# Keeper - geth as a zkvm guest

Keeper command is a specialized tool for validating stateless execution of Ethereum blocks. It's designed to run as a zkvm guest.

## Overview

The keeper takes one of two inputs, and tells them apart by their first byte.

### An RLP-encoded payload

The input of the keeper since it exists, as `cmd/fetchpayload` writes it. It contains:
- A block to execute
- A witness with the necessary state data
- A chainID

The keeper executes the block statelessly and validates that the computed state root and receipt root match the values in the block header. It has no output: the execution ends with exit code 0 when they match, and with another when anything fails. The chain configuration is that of the chain the chainID names, one of those the build knows.

### The stateless input of the execution specifications (EIP-8025)

The input that the zkEVM tests of [ethereum/execution-specs](https://github.com/ethereum/execution-specs) give a guest, and the provers that follow them: the identifier of a schema in 2 bytes, then the SSZ encoding of a `StatelessInput`, which is the request of an `engine_newPayload` call (the execution payload, the versioned hashes, the parent beacon block root, the execution requests), the witness (state trie nodes, codes, ancestor headers) and the chain identifier. The identifier is the number of a fork and the revision of its schema, `0x1501` for Amsterdam: the block is validated under the rules of that fork, active from the first block on, for whatever chain identifier the input holds. The first byte of an RLP payload is that of a list, `0xc0` or more.

The specifications have the schema of Amsterdam and no other. The guests of the other execution clients ([eth-act/ere-guests](https://github.com/eth-act/ere-guests)) also take a block of an earlier fork, under the number of that fork and with the payload and the requests that `engine_newPayload` has for it. The keeper takes those of the forks from Prague on, which is what a block of mainnet is of today:

| Schema | Fork | Payload and requests |
|---|---|---|
| `0x1101`, `0x1201`, `0x1301`, `0x1401` | Prague, Osaka, BPO1, BPO2 | the payload of Deneb, the three lists of requests of Electra |
| `0x1501` | Amsterdam | with the block access list and the slot number, and the two lists of requests of the builders |

`internal/payload2stateless` makes that input out of the RLP payloads that `cmd/fetchpayload` writes, so that the keeper and the other guests can be given the same block and the same witness (`-zisk` for the file that ZisK takes, see below):

```bash
go run ./internal/payload2stateless -zisk payload.rlp   # writes payload.bin
```

The keeper validates the whole request, as a node does that is given it by its consensus client, with the witness for a chain and a state. The witness is not trusted: what the block reads must be in it, and the trie nodes on the way must be those of a state trie. The output is the 43 bytes of a `StatelessValidationResult`, written where the zkVM has its public output:

| Bytes | Field |
|---|---|
| 32 | `new_payload_request_root`, the SSZ root of the request |
| 1 | `successful_validation`, 1 for a valid block |
| 8 | `chain_id`, little endian |
| 2 | `schema_id`, little endian |

They are all zeros for an input that is not the encoding of a `StatelessInput` of that schema. The execution ends with exit code 0 in every case: a proof of it is a proof of the output, and says of an invalid block that it is.

The fixtures of a `tests-zkevm` release have that input and the output to expect for every block, as `statelessInputBytes` and `statelessOutputBytes`. To run the keeper on them as an ordinary program:

```bash
curl -L https://github.com/ethereum/execution-specs/releases/download/tests-zkevm%40v21.0.7/fixtures_zkevm.tar.gz | tar xz
KEEPER_STATELESS_FIXTURES=$PWD/fixtures/blockchain_tests go test -run TestStatelessFixtures .                # as a node executes
KEEPER_STATELESS_FIXTURES=$PWD/fixtures/blockchain_tests go test -tags zkvm -run TestStatelessFixtures .     # as a guest executes
```

Six blocks of that release, in three files, have another output than expected: they are valid and the keeper says they are not. Their block access list is that of a block whose withdrawals and system calls undo one another's changes, which geth does not net yet: its own run of the execution specification tests skips two of the files for it (`bal_withdrawals_and_dequeues_net_balance_at_last_index`, `bal_post_execution_calls_net_storage_at_last_index`) and fails on the third (`withdrawals_credited_before_request_system_call`).

As a guest, give the zkVM an input of those bytes and compare its public output: for ZisK, the input file is the bytes after their length as a little-endian `uint64`, padded with zeros to a multiple of 8, and the output is the first 43 bytes of the public values.

Built without a tag, the keeper is a program for the machine it is built on: it reads either input from stdin and writes the output to stdout.

```bash
go build . && ./keeper < input.ssz | xxd
```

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
GOZISK=nogc GOEXPERIMENT=nosizespecializedmalloc GOOS=zisk GOARCH=zisk go build -tags zkvm,math_big_pure_go -o keeper.zisk .
zisk-run -elf keeper-zisk.elf keeper.zisk
ziskemu -e keeper-zisk.elf -i payload.bin
```

- `math_big_pure_go` is for `go-bigmodexpfix`, whose `math/big` declares assembly routines for
  every architecture it is not told otherwise about.
- `GOZISK=nogc` builds a program without a collector: no write barriers, and the allocator that
  never frees which the overlay gives the other two guests (`GOEXPERIMENT=nosizespecializedmalloc`
  goes with it there too). The keeper turns the collector off anyway. Without the two settings the
  build is the port's default, with a collector that is off until asked for, in 8% more steps.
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
- `default.pgo` applies, as to any build of this directory. The `_overlay` files do not: this
  runtime compares and copies memory with ZisK's instructions for that, reads the words of a key
  unaligned, has no floating-point instruction to begin with, and has the allocator built in.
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
GOEXPERIMENT=nosizespecializedmalloc GOOS=wasip1 GOARCH=wasm go build -tags "zisk,zkvm" \
    -gcflags=all=-d=softfloat -overlay "$(go run ./_overlay/gen.go)" .
```

The guest reads the payload from stdin, as `cmd/fetchpayload` writes it.

The module has no floating-point instruction. ZisK runs one only when built with its float library (`--features float`), which it is not by default, and otherwise refuses a module that holds any, executed or not: built without `softfloat`, this one has 1,364 in 140 functions. `-gcflags=all=-d=softfloat` makes the compiler call the runtime's soft-float routines instead, and the overlay below keeps `math` off the one assembly file it has for wasm (`math_floor_asm.go`).

In a guest every instruction executed is proven, and a function call costs sixty of them or more. Three things in this directory are there for that:

- `default.pgo` is the profile that the go command applies to the build without being asked (`-pgo=off` builds without it). It is not a measurement: it lists the call sites that are worth inlining. It goes stale as the sources move, one call site at a time and without a word. To make it again, profile the execution of blocks of the chain to prove, with the `zkvm` tag of the guest, and reduce the profile to its call sites:

  ```bash
  KEEPER_PAYLOADS=/path/to/payloads go test -tags "example,zkvm" -run '^$' -bench Payloads -benchtime 60x -cpuprofile cpu.pprof .
  (cd ../.. && go run build/keeper-pgo.go -o cmd/keeper/default.pgo -min 2 -all cmd/geth/default.pgo cmd/keeper/cpu.pprof)
  ```

  Inlining makes functions larger. A transpiler that lowers wasm's `br_table` to a chain of comparisons, as ZisK's did before its `feat/wasm-perf-steps` branch, pays for that at every jump of a Go function, and runs more steps with the profile than without.

- `_overlay` replaces two files of the Go runtime in a wasm guest: the comparison of memory, which the stock runtime does a byte at a time, and the hash of byte keys. Maps keyed by addresses and hashes go through both on every access. `_overlay/gen.go` leaves out a file that the toolchain in use has in another version. Without `-overlay` the keeper builds and runs the same, in more steps, and needs a ZisK with the float library (see above).

- `_overlay` also takes out of the runtime what a guest has no use for, having one thread and a collector that is off (see `_overlay/gen.go` for each file):
  - The allocator. An object is the next bytes of a chunk of fresh memory and is never freed, where the stock allocator spends some 600 instructions an object on the size classes, spans and bitmaps of a collector that never runs. This is the runtime's own `sbrk` debug mode with a shorter path to it, and the rest of the runtime knows it: memory is not collected and finalizers do not run. `GOEXPERIMENT=nosizespecializedmalloc` goes with it, so that the compiler calls the one allocator. It is worth 8% of the steps of a mainnet block.
  - Atomic operations. wasm has one thread and the runtime does them with plain loads and stores, but out of line: a call from the runtime, and two from `sync/atomic`. They are inlined, and with them the fast paths of `Mutex` and `Pool`: 1%.
  - `memmove` takes its arguments from the stack: 0.2%.
  - `encoding/binary` and `internal/byteorder` read and write a big-endian word with one load or store and a reversal in registers, where the compiler, having no instruction that reverses, takes its bytes one at a time: 0.8%. The riscv64 guest has the same two files, for both byte orders (2%): there the compiler does not load a word that may be unaligned.

  The scheduler, the stack switches and the rest of what is specific to wasm in the runtime are 0.1% of the steps of a block. What is left of the runtime is the maps (a tenth of the steps), which are ordinary Go compiled to wasm like the rest: five instructions of the zkVM where the RISC-V build has one.

- `_overlay` gives the SHA-256 of the standard library ZisK's precompile for its block function, one instruction a block, in the wasm guest and in the riscv64 one. Every digest of the program takes it, as it does in a guest built with ZisK's own Go: the SHA-256 precompile of the EVM, the hash of a block's requests, the versioned hash of a blob. The root of a stateless input's payload request, which is nearly all the SHA-256 of a block, calls the precompile itself (`sha256_zisk.go`).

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

// getInput returns the input: an RLP-encoded payload or a stateless input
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

// writeOutput makes the result of a stateless input the public output of
// the execution
func writeOutput(output []byte) {
    // Your platform-specific code to commit to the output
}
```
