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

### Ziren zkVM Implementation

Build for the Ziren zkVM platform, which is a MIPS ISA-based zkvm:

```bash
GOOS=linux GOARCH=mipsle GOMIPS=softfloat go build -tags "ziren" ./cmd/keeper
```

As an example runner, refer to https://gist.github.com/gballet/7b669a99eb3ab2b593324e3a76abd23d

### ZisK zkVM Implementation

Build for [ZisK](https://github.com/0xPolygonHermez/zisk)'s wasm machine, with the `zisk` tag for its accelerators and the `zkvm` tag for what suits any zkVM guest:

```bash
GOOS=wasip1 GOARCH=wasm go build -tags "zisk,zkvm" .
```

The guest reads the payload from stdin, as `cmd/fetchpayload` writes it.

In a guest every instruction executed is proven, and a function call costs sixty of them or more. One thing in this directory is there for that:

- `default.pgo` is the profile that the go command applies to the build without being asked (`-pgo=off` builds without it). It is not a measurement: it lists the call sites that are worth inlining. It goes stale as the sources move, one call site at a time and without a word. To make it again, profile the execution of blocks of the chain to prove, with the `zkvm` tag of the guest, and reduce the profile to its call sites:

  ```bash
  KEEPER_PAYLOADS=/path/to/payloads go test -tags "example,zkvm" -run '^$' -bench Payloads -benchtime 60x -cpuprofile cpu.pprof .
  (cd ../.. && go run build/keeper-pgo.go -o cmd/keeper/default.pgo -min 2 -all cmd/geth/default.pgo cmd/keeper/cpu.pprof)
  ```

  Inlining makes functions larger. A transpiler that lowers wasm's `br_table` to a chain of comparisons, as ZisK's did before its `feat/wasm-perf-steps` branch, pays for that at every jump of a Go function, and runs more steps with the profile than without.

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
