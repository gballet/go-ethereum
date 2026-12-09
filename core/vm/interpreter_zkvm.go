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

//go:build zkvm

package vm

import (
	"encoding/binary"
	"math/bits"
	"runtime"
	"unsafe"

	"github.com/ethereum/go-ethereum/params"
	"github.com/holiman/uint256"
)

// In a zkVM guest every instruction executed is proven, and what the guest
// executes is not what a CPU would: a function call costs it sixty
// instructions or more, a value kept in memory four or five per access, and
// the opcode switch, which compiles to a binary search where there are no
// jump tables, another forty. The generated dispatch (interpreter_gen.go),
// with its handlers inlined, spends 120 instructions on a JUMPDEST and 280 on
// a PUSH1.
//
// execLocal is the dispatch for such guests. The opcodes that make up nine
// tenths of what contracts execute have their bodies here, working on the
// frame's state held in local variables: the program counter, the gas left,
// and the top of the stack as a pointer into the stack arena. Everything else
// goes through the per-fork table, as in the default case of the generated
// dispatch, after the locals have been written back to where the handlers
// expect them.
//
// The bodies restate what the handlers in instructions.go do, and the stack
// bounds and gas they are entered with restate the instruction tables;
// TestLocalOps checks the latter against every fork, and the differential
// tests of the generated dispatch run this one against the table loop.

const (
	wordBytes       = 32
	stackLimitBytes = int(params.StackLimit) * wordBytes
)

// loadsUnaligned tells the architectures on which a big-endian word is best
// read as a little-endian one, reversed: wasm has no instruction that reads
// big-endian, and the others reverse in one. That includes riscv64 with the
// Zbb extension (GORISCV64=rva22u64), for which the compiler reads a
// big-endian word a byte at a time, 22 instructions, as it assumes that no
// load may be unaligned: a zkVM, which this file is for, has no such limit.
const loadsUnaligned = runtime.GOARCH == "wasm" || runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64" || runtime.GOARCH == "riscv64"

// be64 returns the 8 bytes at p as a big-endian integer.
func be64(p unsafe.Pointer) uint64 {
	if loadsUnaligned {
		return bits.ReverseBytes64(*(*uint64)(p))
	}
	return binary.BigEndian.Uint64((*[8]byte)(p)[:])
}

// putBE64 writes v at p, big-endian.
func putBE64(p unsafe.Pointer, v uint64) {
	if loadsUnaligned {
		*(*uint64)(p) = bits.ReverseBytes64(v)
		return
	}
	binary.BigEndian.PutUint64((*[8]byte)(p)[:], v)
}

// What an opcode of execLocal leaves to the code that calls.
const (
	slowTable   = iota // its handler, through the table
	slowAnalyse        // the jump destination analysis
	slowArith          // its arithmetic, in uint256
)

// How execLocal ends, when it is not a handler that ends it.
const (
	exitStop = iota // the end of the code, or an abort: no error
	exitUnderflow
	exitOverflow
	exitOutOfGas
	exitInvalidJump
)

// execLocal is the interpreter's untraced loop in zkVM guests.
//
// The loop keeps pc, gas and top in registers only as long as it calls
// nothing: a value that is live across a call is written to the stack where
// it is defined, which for these is every iteration. So whatever calls (a
// handler, the jump destination analysis, the allocation of an error) first
// writes them where they belong (the contract's gas, the stack's size, at),
// and reads them back afterwards if it comes back.
func (evm *EVM) execLocal(scope *ScopeContext) ([]byte, error) {
	var (
		contract = scope.Contract
		stack    = scope.Stack
		mem      = scope.Memory
		code     = contract.Code
		codeLen  = uint64(len(code))
		pc       uint64
		at       = new(uint64) // pc where the handlers and the calls find it
		exit     int
		need     int // the items the opcode needs, on exitUnderflow

		// The gas left and the stack of this frame: lo is its first item,
		// top the slot after its last, hi where top is when it is full.
		gas = contract.Gas.ExecutionGas
		lo  = unsafe.Pointer(&stack.inner.data[stack.bottom])
		top = unsafe.Add(lo, stack.size*wordBytes)
		hi  = unsafe.Add(lo, stackLimitBytes)
	)
mainLoop:
	for {
		if pc >= codeLen {
			break // STOP
		}
		op := OpCode(code[pc])
		slow := slowTable
		// The opcodes are told apart by comparisons, and a switch over all of
		// them makes six for each, whichever it is: there is no jump through a
		// table in wasm, in riscv64 or in ZisK's own instruction set. So the
		// ranges that contracts execute most come first. Of 100 opcodes executed
		// on mainnet, 51 are a PUSH, a DUP or a SWAP (PUSH1 and PUSH2 are 21,
		// the DUPs 17, the SWAPs 10) and 28 are from POP to PUSH0, the jumps
		// among them: a DUP is three comparisons from here, PUSH1 three, a jump
		// five.
		switch {
		case op >= PUSH1:
			switch {
			case op >= DUP1:
				switch {
				case op <= DUP16:
					n := uintptr(op-DUP1) + 1
					if uintptr(top)-uintptr(lo) < n*wordBytes {
						exit, need = exitUnderflow, int(n)
						break mainLoop
					}
					if top == hi {
						exit = exitOverflow
						break mainLoop
					}
					if gas < GasFastestStep {
						exit = exitOutOfGas
						break mainLoop
					}
					gas -= GasFastestStep
					src, dst := (*uint256.Int)(unsafe.Add(top, -int(n*wordBytes))), (*uint256.Int)(top)
					dst[0], dst[1], dst[2], dst[3] = src[0], src[1], src[2], src[3]
					top = unsafe.Add(top, wordBytes)
					pc++
					continue

				case op <= SWAP16:
					n := uintptr(op-SWAP1) + 2
					if uintptr(top)-uintptr(lo) < n*wordBytes {
						exit, need = exitUnderflow, int(n)
						break mainLoop
					}
					if gas < GasFastestStep {
						exit = exitOutOfGas
						break mainLoop
					}
					gas -= GasFastestStep
					a, b := (*uint256.Int)(unsafe.Add(top, -wordBytes)), (*uint256.Int)(unsafe.Add(top, -int(n*wordBytes)))
					a0, a1, a2, a3 := a[0], a[1], a[2], a[3]
					a[0], a[1], a[2], a[3] = b[0], b[1], b[2], b[3]
					b[0], b[1], b[2], b[3] = a0, a1, a2, a3
					pc++
					continue
				}

			case op == PUSH1:
				if top == hi {
					exit = exitOverflow
					break mainLoop
				}
				if gas < GasFastestStep {
					exit = exitOutOfGas
					break mainLoop
				}
				gas -= GasFastestStep
				w := (*uint256.Int)(top)
				w[0], w[1], w[2], w[3] = 0, 0, 0, 0
				if pc+1 < codeLen {
					w[0] = uint64(code[pc+1])
				}
				top = unsafe.Add(top, wordBytes)
				pc += 2
				continue

			case op == PUSH2:
				if top == hi {
					exit = exitOverflow
					break mainLoop
				}
				if gas < GasFastestStep {
					exit = exitOutOfGas
					break mainLoop
				}
				gas -= GasFastestStep
				w := (*uint256.Int)(top)
				w[0], w[1], w[2], w[3] = 0, 0, 0, 0
				if pc+2 < codeLen {
					w[0] = uint64(code[pc+1])<<8 | uint64(code[pc+2])
				} else if pc+1 < codeLen {
					w[0] = uint64(code[pc+1]) << 8
				}
				top = unsafe.Add(top, wordBytes)
				pc += 3
				continue

			default:
				switch op {
				case PUSH3, PUSH4, PUSH5, PUSH6, PUSH7, PUSH8:
					// The data are the low bytes of the 8 that end with them, as
					// long as the code has that many before their end and all of
					// them: at either end of the code the handler sorts it out.
					n := uint64(op-PUSH1) + 1
					end := pc + 1 + n
					if end > codeLen || end < 8 {
						break
					}
					if top == hi {
						exit = exitOverflow
						break mainLoop
					}
					if gas < GasFastestStep {
						exit = exitOutOfGas
						break mainLoop
					}
					gas -= GasFastestStep
					w := (*uint256.Int)(top)
					w[0] = be64(unsafe.Pointer(&code[end-8])) & (1<<(8*n) - 1)
					w[1], w[2], w[3] = 0, 0, 0
					top = unsafe.Add(top, wordBytes)
					pc = end
					continue

				case PUSH20:
					end := pc + 21
					if end > codeLen || end < 24 {
						break
					}
					if top == hi {
						exit = exitOverflow
						break mainLoop
					}
					if gas < GasFastestStep {
						exit = exitOutOfGas
						break mainLoop
					}
					gas -= GasFastestStep
					w := (*uint256.Int)(top)
					w[0] = be64(unsafe.Pointer(&code[end-8]))
					w[1] = be64(unsafe.Pointer(&code[end-16]))
					w[2] = be64(unsafe.Pointer(&code[end-24])) & 0xffffffff
					w[3] = 0
					top = unsafe.Add(top, wordBytes)
					pc = end
					continue

				case PUSH32:
					end := pc + 33
					if end > codeLen {
						break
					}
					if top == hi {
						exit = exitOverflow
						break mainLoop
					}
					if gas < GasFastestStep {
						exit = exitOutOfGas
						break mainLoop
					}
					gas -= GasFastestStep
					w := (*uint256.Int)(top)
					w[0] = be64(unsafe.Pointer(&code[end-8]))
					w[1] = be64(unsafe.Pointer(&code[end-16]))
					w[2] = be64(unsafe.Pointer(&code[end-24]))
					w[3] = be64(unsafe.Pointer(&code[end-32]))
					top = unsafe.Add(top, wordBytes)
					pc = end
					continue

				case PUSH9, PUSH10, PUSH11, PUSH12, PUSH13, PUSH14, PUSH15, PUSH16, PUSH17, PUSH18, PUSH19,
					PUSH21, PUSH22, PUSH23, PUSH24, PUSH25, PUSH26, PUSH27, PUSH28, PUSH29, PUSH30, PUSH31:
					// As for the short ones, with the 32 bytes that end with the data.
					n := uint64(op-PUSH1) + 1
					end := pc + 1 + n
					if end > codeLen || end < 32 {
						break
					}
					if top == hi {
						exit = exitOverflow
						break mainLoop
					}
					if gas < GasFastestStep {
						exit = exitOutOfGas
						break mainLoop
					}
					gas -= GasFastestStep
					w := (*uint256.Int)(top)
					w[0] = be64(unsafe.Pointer(&code[end-8]))
					w[1] = be64(unsafe.Pointer(&code[end-16]))
					w[2] = be64(unsafe.Pointer(&code[end-24]))
					w[3] = be64(unsafe.Pointer(&code[end-32]))
					switch {
					case n <= 16:
						w[1] &= 1<<(8*(n-8)) - 1
						w[2], w[3] = 0, 0
					case n <= 24:
						w[2] &= 1<<(8*(n-16)) - 1
						w[3] = 0
					default:
						w[3] &= 1<<(8*(n-24)) - 1
					}
					top = unsafe.Add(top, wordBytes)
					pc = end
					continue
				}
			}

		case op >= POP:
			switch op {
			case PUSH0:
				if !evm.chainRules.IsShanghai {
					break
				}
				if top == hi {
					exit = exitOverflow
					break mainLoop
				}
				if gas < GasQuickStep {
					exit = exitOutOfGas
					break mainLoop
				}
				gas -= GasQuickStep
				w := (*uint256.Int)(top)
				w[0], w[1], w[2], w[3] = 0, 0, 0, 0
				top = unsafe.Add(top, wordBytes)
				pc++
				continue

			case POP:
				if top == lo {
					exit, need = exitUnderflow, 1
					break mainLoop
				}
				if gas < GasQuickStep {
					exit = exitOutOfGas
					break mainLoop
				}
				gas -= GasQuickStep
				top = unsafe.Add(top, -wordBytes)
				pc++
				continue

			case JUMPDEST:
				if gas < params.JumpdestGas {
					exit = exitOutOfGas
					break mainLoop
				}
				gas -= params.JumpdestGas
				pc++
				continue

			case JUMP:
				if contract.analysis == nil {
					slow = slowAnalyse
					break
				}
				if top == lo {
					exit, need = exitUnderflow, 1
					break mainLoop
				}
				if gas < GasMidStep {
					exit = exitOutOfGas
					break mainLoop
				}
				gas -= GasMidStep
				if evm.abort.Load() {
					break mainLoop
				}
				top = unsafe.Add(top, -wordBytes)
				dest := (*uint256.Int)(top)
				if dest[1]|dest[2]|dest[3] != 0 || dest[0] >= codeLen || !contract.analysis.jumpdest(dest[0]) {
					exit = exitInvalidJump
					break mainLoop
				}
				pc = dest[0]
				continue

			case JUMPI:
				if contract.analysis == nil {
					slow = slowAnalyse
					break
				}
				if uintptr(top)-uintptr(lo) < 2*wordBytes {
					exit, need = exitUnderflow, 2
					break mainLoop
				}
				if gas < GasSlowStep {
					exit = exitOutOfGas
					break mainLoop
				}
				gas -= GasSlowStep
				if evm.abort.Load() {
					break mainLoop
				}
				top = unsafe.Add(top, -2*wordBytes)
				q := (*[8]uint64)(top) // the condition, then the destination
				if q[0]|q[1]|q[2]|q[3] == 0 {
					pc++
					continue
				}
				if q[5]|q[6]|q[7] != 0 || q[4] >= codeLen || !contract.analysis.jumpdest(q[4]) {
					exit = exitInvalidJump
					break mainLoop
				}
				pc = q[4]
				continue

			case MLOAD:
				if top == lo {
					exit, need = exitUnderflow, 1
					break mainLoop
				}
				// Within the memory there is: no expansion to pay for.
				w := (*uint256.Int)(unsafe.Add(top, -wordBytes))
				store := mem.store
				if w[1]|w[2]|w[3] != 0 || w[0] > uint64(len(store)) || uint64(len(store))-w[0] < 32 {
					break
				}
				if gas < GasFastestStep {
					exit = exitOutOfGas
					break mainLoop
				}
				gas -= GasFastestStep
				b := unsafe.Pointer(&store[w[0]])
				w[0], w[1], w[2], w[3] = be64(unsafe.Add(b, 24)), be64(unsafe.Add(b, 16)), be64(unsafe.Add(b, 8)), be64(b)
				pc++
				continue

			case MSTORE:
				if uintptr(top)-uintptr(lo) < 2*wordBytes {
					exit, need = exitUnderflow, 2
					break mainLoop
				}
				q := (*[8]uint64)(unsafe.Add(top, -2*wordBytes)) // the value, then the offset
				store := mem.store
				if q[5]|q[6]|q[7] != 0 || q[4] > uint64(len(store)) || uint64(len(store))-q[4] < 32 {
					break
				}
				if gas < GasFastestStep {
					exit = exitOutOfGas
					break mainLoop
				}
				gas -= GasFastestStep
				b := unsafe.Pointer(&store[q[4]])
				putBE64(b, q[3])
				putBE64(unsafe.Add(b, 8), q[2])
				putBE64(unsafe.Add(b, 16), q[1])
				putBE64(unsafe.Add(b, 24), q[0])
				top = unsafe.Add(top, -2*wordBytes)
				pc++
				continue

			case GAS:
				if top == hi {
					exit = exitOverflow
					break mainLoop
				}
				if gas < GasQuickStep {
					exit = exitOutOfGas
					break mainLoop
				}
				gas -= GasQuickStep
				w := (*uint256.Int)(top)
				w[0], w[1], w[2], w[3] = gas, 0, 0, 0
				top = unsafe.Add(top, wordBytes)
				pc++
				continue
			}

		default:
			switch op {
			case ADD:
				if uintptr(top)-uintptr(lo) < 2*wordBytes {
					exit, need = exitUnderflow, 2
					break mainLoop
				}
				if gas < GasFastestStep {
					exit = exitOutOfGas
					break mainLoop
				}
				gas -= GasFastestStep
				top = unsafe.Add(top, -wordBytes)
				q := (*[8]uint64)(unsafe.Add(top, -wordBytes)) // the second item, then the top one
				var c uint64
				q[0], c = bits.Add64(q[4], q[0], 0)
				q[1], c = bits.Add64(q[5], q[1], c)
				q[2], c = bits.Add64(q[6], q[2], c)
				q[3], _ = bits.Add64(q[7], q[3], c)
				pc++
				continue

			case SUB:
				if uintptr(top)-uintptr(lo) < 2*wordBytes {
					exit, need = exitUnderflow, 2
					break mainLoop
				}
				if gas < GasFastestStep {
					exit = exitOutOfGas
					break mainLoop
				}
				gas -= GasFastestStep
				top = unsafe.Add(top, -wordBytes)
				q := (*[8]uint64)(unsafe.Add(top, -wordBytes)) // the second item, then the top one
				var c uint64
				q[0], c = bits.Sub64(q[4], q[0], 0)
				q[1], c = bits.Sub64(q[5], q[1], c)
				q[2], c = bits.Sub64(q[6], q[2], c)
				q[3], _ = bits.Sub64(q[7], q[3], c)
				pc++
				continue

			case LT:
				if uintptr(top)-uintptr(lo) < 2*wordBytes {
					exit, need = exitUnderflow, 2
					break mainLoop
				}
				if gas < GasFastestStep {
					exit = exitOutOfGas
					break mainLoop
				}
				gas -= GasFastestStep
				top = unsafe.Add(top, -wordBytes)
				q := (*[8]uint64)(unsafe.Add(top, -wordBytes)) // the second item, then the top one
				// The borrow of top - second.
				_, c := bits.Sub64(q[4], q[0], 0)
				_, c = bits.Sub64(q[5], q[1], c)
				_, c = bits.Sub64(q[6], q[2], c)
				_, c = bits.Sub64(q[7], q[3], c)
				q[0], q[1], q[2], q[3] = c, 0, 0, 0
				pc++
				continue

			case GT:
				if uintptr(top)-uintptr(lo) < 2*wordBytes {
					exit, need = exitUnderflow, 2
					break mainLoop
				}
				if gas < GasFastestStep {
					exit = exitOutOfGas
					break mainLoop
				}
				gas -= GasFastestStep
				top = unsafe.Add(top, -wordBytes)
				q := (*[8]uint64)(unsafe.Add(top, -wordBytes)) // the second item, then the top one
				// The borrow of second - top.
				_, c := bits.Sub64(q[0], q[4], 0)
				_, c = bits.Sub64(q[1], q[5], c)
				_, c = bits.Sub64(q[2], q[6], c)
				_, c = bits.Sub64(q[3], q[7], c)
				q[0], q[1], q[2], q[3] = c, 0, 0, 0
				pc++
				continue

			case EQ:
				if uintptr(top)-uintptr(lo) < 2*wordBytes {
					exit, need = exitUnderflow, 2
					break mainLoop
				}
				if gas < GasFastestStep {
					exit = exitOutOfGas
					break mainLoop
				}
				gas -= GasFastestStep
				top = unsafe.Add(top, -wordBytes)
				q := (*[8]uint64)(unsafe.Add(top, -wordBytes)) // the second item, then the top one
				var eq uint64
				if (q[0]^q[4])|(q[1]^q[5])|(q[2]^q[6])|(q[3]^q[7]) == 0 {
					eq = 1
				}
				q[0], q[1], q[2], q[3] = eq, 0, 0, 0
				pc++
				continue

			case AND:
				if uintptr(top)-uintptr(lo) < 2*wordBytes {
					exit, need = exitUnderflow, 2
					break mainLoop
				}
				if gas < GasFastestStep {
					exit = exitOutOfGas
					break mainLoop
				}
				gas -= GasFastestStep
				top = unsafe.Add(top, -wordBytes)
				q := (*[8]uint64)(unsafe.Add(top, -wordBytes)) // the second item, then the top one
				q[0], q[1], q[2], q[3] = q[0]&q[4], q[1]&q[5], q[2]&q[6], q[3]&q[7]
				pc++
				continue

			case OR:
				if uintptr(top)-uintptr(lo) < 2*wordBytes {
					exit, need = exitUnderflow, 2
					break mainLoop
				}
				if gas < GasFastestStep {
					exit = exitOutOfGas
					break mainLoop
				}
				gas -= GasFastestStep
				top = unsafe.Add(top, -wordBytes)
				q := (*[8]uint64)(unsafe.Add(top, -wordBytes)) // the second item, then the top one
				q[0], q[1], q[2], q[3] = q[0]|q[4], q[1]|q[5], q[2]|q[6], q[3]|q[7]
				pc++
				continue

			case XOR:
				if uintptr(top)-uintptr(lo) < 2*wordBytes {
					exit, need = exitUnderflow, 2
					break mainLoop
				}
				if gas < GasFastestStep {
					exit = exitOutOfGas
					break mainLoop
				}
				gas -= GasFastestStep
				top = unsafe.Add(top, -wordBytes)
				q := (*[8]uint64)(unsafe.Add(top, -wordBytes)) // the second item, then the top one
				q[0], q[1], q[2], q[3] = q[0]^q[4], q[1]^q[5], q[2]^q[6], q[3]^q[7]
				pc++
				continue

			case MUL, DIV, SDIV, MOD, SMOD, SIGNEXTEND:
				// These and the next two call into uint256: see below.
				if uintptr(top)-uintptr(lo) < 2*wordBytes {
					exit, need = exitUnderflow, 2
					break mainLoop
				}
				if gas < GasFastStep {
					exit = exitOutOfGas
					break mainLoop
				}
				gas -= GasFastStep
				slow = slowArith

			case SLT, SGT, BYTE:
				if uintptr(top)-uintptr(lo) < 2*wordBytes {
					exit, need = exitUnderflow, 2
					break mainLoop
				}
				if gas < GasFastestStep {
					exit = exitOutOfGas
					break mainLoop
				}
				gas -= GasFastestStep
				slow = slowArith

			case SHL, SHR, SAR:
				if !evm.chainRules.IsConstantinople {
					break
				}
				if uintptr(top)-uintptr(lo) < 2*wordBytes {
					exit, need = exitUnderflow, 2
					break mainLoop
				}
				if gas < GasFastestStep {
					exit = exitOutOfGas
					break mainLoop
				}
				gas -= GasFastestStep
				slow = slowArith

			case ISZERO:
				if top == lo {
					exit, need = exitUnderflow, 1
					break mainLoop
				}
				if gas < GasFastestStep {
					exit = exitOutOfGas
					break mainLoop
				}
				gas -= GasFastestStep
				w := (*uint256.Int)(unsafe.Add(top, -wordBytes))
				var zero uint64
				if w[0]|w[1]|w[2]|w[3] == 0 {
					zero = 1
				}
				w[0], w[1], w[2], w[3] = zero, 0, 0, 0
				pc++
				continue

			case NOT:
				if top == lo {
					exit, need = exitUnderflow, 1
					break mainLoop
				}
				if gas < GasFastestStep {
					exit = exitOutOfGas
					break mainLoop
				}
				gas -= GasFastestStep
				w := (*uint256.Int)(unsafe.Add(top, -wordBytes))
				w[0], w[1], w[2], w[3] = ^w[0], ^w[1], ^w[2], ^w[3]
				pc++
				continue

			case CALLDATALOAD:
				if top == lo {
					exit, need = exitUnderflow, 1
					break mainLoop
				}
				w := (*uint256.Int)(unsafe.Add(top, -wordBytes))
				input := contract.Input
				if w[1]|w[2]|w[3] != 0 || w[0] > uint64(len(input)) || uint64(len(input))-w[0] < 32 {
					break // short of 32 bytes: the handler pads
				}
				if gas < GasFastestStep {
					exit = exitOutOfGas
					break mainLoop
				}
				gas -= GasFastestStep
				b := unsafe.Pointer(&input[w[0]])
				w[0], w[1], w[2], w[3] = be64(unsafe.Add(b, 24)), be64(unsafe.Add(b, 16)), be64(unsafe.Add(b, 8)), be64(b)
				pc++
				continue

			case RETURNDATASIZE:
				if !evm.chainRules.IsByzantium {
					break
				}
				if top == hi {
					exit = exitOverflow
					break mainLoop
				}
				if gas < GasQuickStep {
					exit = exitOutOfGas
					break mainLoop
				}
				gas -= GasQuickStep
				w := (*uint256.Int)(top)
				w[0], w[1], w[2], w[3] = uint64(len(evm.returnData)), 0, 0, 0
				top = unsafe.Add(top, wordBytes)
				pc++
				continue

			case CALLDATASIZE:
				if top == hi {
					exit = exitOverflow
					break mainLoop
				}
				if gas < GasQuickStep {
					exit = exitOutOfGas
					break mainLoop
				}
				gas -= GasQuickStep
				w := (*uint256.Int)(top)
				w[0], w[1], w[2], w[3] = uint64(len(contract.Input)), 0, 0, 0
				top = unsafe.Add(top, wordBytes)
				pc++
				continue
			}
		}

		// What follows calls: the locals go where the callees find them.
		spent := contract.Gas.ExecutionGas - gas
		contract.Gas.ExecutionGas = gas
		contract.Gas.UsedExecutionGas += spent
		sp := int((uintptr(top) - uintptr(lo)) / wordBytes)

		switch slow {
		case slowAnalyse:
			// The first jump of the contract: have its code analysed, and
			// come back to the opcode.
			stack.size, stack.inner.top = sp, stack.bottom+sp
			*at = pc
			contract.isJumpdest(0)

		case slowArith:
			// The arithmetic that uint256 does in a function of its own,
			// as the handlers call it. The opcode has checked that there
			// are two items and has charged its gas.
			x, y := (*uint256.Int)(unsafe.Add(top, -wordBytes)), (*uint256.Int)(unsafe.Add(top, -2*wordBytes))
			stack.size, stack.inner.top = sp-1, stack.bottom+sp-1
			*at = pc + 1
			switch op {
			case MUL:
				y.Mul(x, y)
			case DIV:
				wordDiv(y, x, y)
			case SDIV:
				y.SDiv(x, y)
			case MOD:
				wordMod(y, x, y)
			case SMOD:
				y.SMod(x, y)
			case SIGNEXTEND:
				y.ExtendSign(y, x)
			case SLT:
				if x.Slt(y) {
					y.SetOne()
				} else {
					y.Clear()
				}
			case SGT:
				if x.Sgt(y) {
					y.SetOne()
				} else {
					y.Clear()
				}
			case BYTE:
				y.Byte(x)
			case SHL:
				if x.LtUint64(256) {
					y.Lsh(y, uint(x.Uint64()))
				} else {
					y.Clear()
				}
			case SHR:
				if x.LtUint64(256) {
					y.Rsh(y, uint(x.Uint64()))
				} else {
					y.Clear()
				}
			case SAR:
				if x.GtUint64(256) {
					if y.Sign() >= 0 {
						y.Clear()
					} else {
						y.SetAllOne()
					}
				} else {
					y.SRsh(y, uint(x.Uint64()))
				}
			}

		default:
			// Any other opcode, and those above in the cases they leave to
			// their handlers, through the table.
			stack.size, stack.inner.top = sp, stack.bottom+sp
			*at = pc
			operation := evm.table[op]
			if sp < operation.minStack {
				return nil, &ErrStackUnderflow{stackLen: sp, required: operation.minStack}
			} else if sp > operation.maxStack {
				return nil, &ErrStackOverflow{stackLen: sp, limit: operation.maxStack}
			}
			if !contract.Gas.ChargeExecutionOnly(operation.constantGas) {
				return nil, ErrOutOfGas
			}
			if operation.dynamicGas != nil {
				memorySize, _, err := contract.meterDynamicGas(operation, evm, stack, mem)
				if err != nil {
					return nil, err
				}
				if memorySize > 0 {
					mem.Resize(memorySize)
				}
			}
			res, err := operation.execute(at, evm, scope)
			if err != nil {
				if err == errStopToken {
					err = nil
				}
				return res, err
			}
			*at++
		}

		// A call made by a handler may have moved the stack arena.
		pc = *at
		gas = contract.Gas.ExecutionGas
		lo = unsafe.Pointer(&stack.inner.data[stack.bottom])
		top = unsafe.Add(lo, stack.size*wordBytes)
		hi = unsafe.Add(lo, stackLimitBytes)
	}
	// The loop ended on one of its own opcodes.
	spent := contract.Gas.ExecutionGas - gas
	contract.Gas.ExecutionGas = gas
	contract.Gas.UsedExecutionGas += spent
	sp := int((uintptr(top) - uintptr(lo)) / wordBytes)
	switch exit {
	case exitUnderflow:
		return nil, &ErrStackUnderflow{stackLen: sp, required: need}
	case exitOverflow:
		return nil, &ErrStackOverflow{stackLen: sp, limit: int(params.StackLimit) - 1}
	case exitOutOfGas:
		return nil, ErrOutOfGas
	case exitInvalidJump:
		return nil, ErrInvalidJump
	}
	return nil, nil
}

// execFast is the loop Run takes when nothing observes the execution.
func (evm *EVM) execFast(scope *ScopeContext) ([]byte, error) {
	return evm.execLocal(scope)
}
