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
// frame's state held in local variables: the program counter as a pointer
// into the code, the gas left, and the top of the stack as a pointer into
// the stack arena. Everything else goes through the per-fork table, as in
// the default case of the generated dispatch, after the locals have been
// written back to where the handlers expect them.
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
//
// The compiler makes the same two instructions of encoding/binary on some of
// these, where it inlines it, which it does not in a function as long as
// execLocal: a call for every word, and every local of the loop in memory
// around it.
const loadsUnaligned = runtime.GOARCH == "wasm" || runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64" || runtime.GOARCH == "riscv64" || runtime.GOARCH == "zisk"

// be64 returns the 8 bytes at p as a big-endian integer.
func be64(p unsafe.Pointer) uint64 {
	if loadsUnaligned {
		return bits.ReverseBytes64(*(*uint64)(p))
	}
	return binary.BigEndian.Uint64((*[8]byte)(p)[:])
}

// copiesItems is whether to copy a stack item as a whole rather than as its
// four words. In ZisK's own instruction set a copy of any length is one
// instruction, so a DUP is one where it was eight and a SWAP three where it
// was sixteen. The compilers of the other guests make it a loop over the
// words, which is longer than the loads and stores written out.
const copiesItems = runtime.GOARCH == "zisk"

// le64 returns the 8 bytes at p as a little-endian integer.
func le64(p unsafe.Pointer) uint64 {
	if loadsUnaligned {
		return *(*uint64)(p)
	}
	return binary.LittleEndian.Uint64((*[8]byte)(p)[:])
}

// be16 returns the 2 bytes at p as a big-endian integer.
func be16(p unsafe.Pointer) uint64 {
	if loadsUnaligned {
		return uint64(bits.ReverseBytes16(*(*uint16)(p)))
	}
	return uint64(binary.BigEndian.Uint16((*[2]byte)(p)[:]))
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
	slowArith3         // the same, of three operands
	slowJump           // the check of its destination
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
// The loop keeps ip, gas and top in registers only as long as it calls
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
		at       = new(uint64) // pc where the handlers and the calls find it
		exit     int
		need     int    // the items the opcode needs, on exitUnderflow
		target   uint64 // where the jump goes, on slowJump

		// The gas left and the stack of this frame: lo is its first item,
		// top the slot after its last, hi where top is when it is full.
		gas = contract.Gas.ExecutionGas
		lo  = unsafe.Pointer(&stack.inner.data[stack.bottom])
		top = unsafe.Add(lo, stack.size*wordBytes)
		hi  = unsafe.Add(lo, stackLimitBytes)
	)
	if codeLen == 0 {
		return nil, nil // STOP
	}
	var (
		// The pc as the address of its opcode, which is then a load rather
		// than an addition and a load, with the data of a PUSH at a fixed
		// distance from it: base is where the code starts and limit where it
		// ends, last and lastPC where its last byte is.
		//
		// ip is always the address of a byte of the code. Past its end it
		// would be a pointer to whatever is there, which the checks of
		// pointer arithmetic (-race, -d=checkptr) refuse and the garbage
		// collector may take for a reference. So no body here advances it
		// to the end: the last byte of the code is the handlers', whatever
		// it is, as is a PUSH whose data ends the code, and the handlers
		// leave their pc in at.
		base   = unsafe.Pointer(&code[0])
		limit  = uintptr(base) + uintptr(codeLen)
		last   = limit - 1
		lastPC = codeLen - 1
		ip     = base
	)
mainLoop:
	for {
		op := OpCode(*(*byte)(ip))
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
		case uintptr(ip) >= last:
			// The last byte of the code: the handlers', whatever it is.
		case op >= PUSH1:
			switch {
			case op >= DUP1:
				switch {
				case op <= DUP16:
					// The item's distance from the top, in a machine word:
					// arithmetic on an opcode is on a byte, and is brought
					// back to one after every operation.
					n := uintptr(op) - uintptr(DUP1) + 1
					depth := n * wordBytes
					have := uintptr(top) - uintptr(lo)
					if have < depth {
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
					// The item from the bottom of the stack: its distance from
					// there is what has just been compared.
					src, dst := (*uint256.Int)(unsafe.Add(lo, have-depth)), (*uint256.Int)(top)
					if copiesItems {
						*dst = *src
					} else {
						dst[0], dst[1], dst[2], dst[3] = src[0], src[1], src[2], src[3]
					}
					top = unsafe.Add(top, wordBytes)
					ip = unsafe.Add(ip, 1)
					continue

				case op <= SWAP16:
					n := uintptr(op) - uintptr(SWAP1) + 2
					depth := n * wordBytes
					have := uintptr(top) - uintptr(lo)
					if have < depth {
						exit, need = exitUnderflow, int(n)
						break mainLoop
					}
					if gas < GasFastestStep {
						exit = exitOutOfGas
						break mainLoop
					}
					gas -= GasFastestStep
					a, b := (*uint256.Int)(unsafe.Add(top, -wordBytes)), (*uint256.Int)(unsafe.Add(lo, have-depth))
					if copiesItems {
						*a, *b = *b, *a
					} else {
						a0, a1, a2, a3 := a[0], a[1], a[2], a[3]
						a[0], a[1], a[2], a[3] = b[0], b[1], b[2], b[3]
						b[0], b[1], b[2], b[3] = a0, a1, a2, a3
					}
					ip = unsafe.Add(ip, 1)
					continue
				}

			case op == PUSH1:
				if uintptr(ip)+2 >= limit {
					break // no data, or nothing after it: the handler's case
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
				w[0], w[1], w[2], w[3] = uint64(*(*byte)(unsafe.Add(ip, 1))), 0, 0, 0
				top = unsafe.Add(top, wordBytes)
				ip = unsafe.Add(ip, 2)
				continue

			case op == PUSH2:
				if uintptr(ip)+4 >= limit {
					break // not all its data, or not two bytes after it: the handler's case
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
				data := be16(unsafe.Add(ip, 1))
				// A jump takes its destination from a PUSH2 in nearly all the
				// code there is, and the destination is a JUMPDEST, so the
				// three are one opcode to fetch and to tell apart rather than
				// three, when all three succeed: what is left of them is
				// their gas, the condition to pop and the pc. If one of them
				// may fail it is left to fail by itself, after the push below.
				if next := OpCode(*(*byte)(unsafe.Add(ip, 3))); next == JUMP || next == JUMPI {
					if a := contract.analysis; a != nil && gas >= GasSlowStep+params.JumpdestGas && !evm.abort.Load() {
						if next == JUMP {
							if data < lastPC && a.jumpdest(data) {
								gas -= GasMidStep + params.JumpdestGas
								ip = unsafe.Add(base, data+1)
								continue
							}
						} else if top != lo {
							cond := (*uint256.Int)(unsafe.Add(top, -wordBytes))
							if cond[0]|cond[1]|cond[2]|cond[3] == 0 {
								gas -= GasSlowStep
								top = unsafe.Pointer(cond)
								ip = unsafe.Add(ip, 4)
								continue
							}
							if data < lastPC && a.jumpdest(data) {
								gas -= GasSlowStep + params.JumpdestGas
								top = unsafe.Pointer(cond)
								ip = unsafe.Add(base, data+1)
								continue
							}
						}
					}
				}
				w := (*uint256.Int)(top)
				w[0], w[1], w[2], w[3] = data, 0, 0, 0
				top = unsafe.Add(top, wordBytes)
				ip = unsafe.Add(ip, 3)
				continue

			default:
				switch op {
				case PUSH3, PUSH4, PUSH5, PUSH6, PUSH7, PUSH8:
					// The data are the low bytes of the 8 that end with them, as
					// long as the code has that many before their end and all of
					// them: at either end of the code the handler sorts it out.
					n := uintptr(op-PUSH1) + 1
					end := uintptr(ip) + 1 + n
					if end >= limit || end-uintptr(base) < 8 {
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
					w[0] = be64(unsafe.Add(ip, int(n)-7)) & (1<<(8*n) - 1)
					w[1], w[2], w[3] = 0, 0, 0
					top = unsafe.Add(top, wordBytes)
					ip = unsafe.Add(ip, 1+n)
					continue

				case PUSH20:
					// The 24 bytes that end with the data start 3 before the opcode.
					if uintptr(ip)+21 >= limit || uintptr(ip)-uintptr(base) < 3 {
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
					w[0] = be64(unsafe.Add(ip, 13))
					w[1] = be64(unsafe.Add(ip, 5))
					w[2] = be64(unsafe.Add(ip, -3)) & 0xffffffff
					w[3] = 0
					top = unsafe.Add(top, wordBytes)
					ip = unsafe.Add(ip, 21)
					continue

				case PUSH32:
					if uintptr(ip)+33 >= limit {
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
					w[0] = be64(unsafe.Add(ip, 25))
					w[1] = be64(unsafe.Add(ip, 17))
					w[2] = be64(unsafe.Add(ip, 9))
					w[3] = be64(unsafe.Add(ip, 1))
					top = unsafe.Add(top, wordBytes)
					ip = unsafe.Add(ip, 33)
					continue

				case PUSH9, PUSH10, PUSH11, PUSH12, PUSH13, PUSH14, PUSH15, PUSH16, PUSH17, PUSH18, PUSH19,
					PUSH21, PUSH22, PUSH23, PUSH24, PUSH25, PUSH26, PUSH27, PUSH28, PUSH29, PUSH30, PUSH31:
					// As for the short ones, with the 32 bytes that end with the data.
					n := uintptr(op-PUSH1) + 1
					end := uintptr(ip) + 1 + n
					if end >= limit || end-uintptr(base) < 32 {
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
					p := unsafe.Add(ip, int(n)-31) // the 32 bytes
					w[0] = be64(unsafe.Add(p, 24))
					w[1] = be64(unsafe.Add(p, 16))
					w[2] = be64(unsafe.Add(p, 8))
					w[3] = be64(p)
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
					ip = unsafe.Add(ip, 1+n)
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
				ip = unsafe.Add(ip, 1)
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
				ip = unsafe.Add(ip, 1)
				continue

			case JUMPDEST:
				if gas < params.JumpdestGas {
					exit = exitOutOfGas
					break mainLoop
				}
				gas -= params.JumpdestGas
				ip = unsafe.Add(ip, 1)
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
				if dest[1]|dest[2]|dest[3] != 0 {
					exit = exitInvalidJump
					break mainLoop
				}
				if dest[0] >= lastPC || !contract.analysis.jumpdest(dest[0]) {
					// Not a destination that the analysis has, and it does
					// not have them all (see newAnalysis), or one at the end
					// of the code, where no body goes.
					slow, target = slowJump, dest[0]
					break
				}
				// The destination is a JUMPDEST, which is nothing but its
				// gas: taken here, it is not an opcode to fetch.
				if gas < params.JumpdestGas {
					exit = exitOutOfGas
					break mainLoop
				}
				gas -= params.JumpdestGas
				ip = unsafe.Add(base, dest[0]+1)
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
					ip = unsafe.Add(ip, 1)
					continue
				}
				if q[5]|q[6]|q[7] != 0 {
					exit = exitInvalidJump
					break mainLoop
				}
				if q[4] >= lastPC || !contract.analysis.jumpdest(q[4]) {
					slow, target = slowJump, q[4]
					break
				}
				if gas < params.JumpdestGas {
					exit = exitOutOfGas
					break mainLoop
				}
				gas -= params.JumpdestGas
				ip = unsafe.Add(base, q[4]+1)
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
				ip = unsafe.Add(ip, 1)
				continue

			case MSTORE:
				if uintptr(top)-uintptr(lo) < 2*wordBytes {
					exit, need = exitUnderflow, 2
					break mainLoop
				}
				q := (*[8]uint64)(unsafe.Add(top, -2*wordBytes)) // the value, then the offset
				store := mem.store
				if q[5]|q[6]|q[7] != 0 || q[4] > uint64(len(store)) || uint64(len(store))-q[4] < 32 {
					// The memory grows, as it does a word at a time under
					// the writes of a contract that fills it. Within what it
					// has room for, Resize only sets its length, and the gas
					// is that of its size in words (memoryGasCost): there is
					// nothing to call.
					words := (q[4] + 63) / 32
					if q[5]|q[6]|q[7] != 0 || q[4] > uint64(cap(store)) || words*32 > uint64(cap(store)) {
						break
					}
					fee := words*params.MemoryGas + words*words/params.QuadCoeffDiv
					grown := fee - mem.lastGasCost
					if gas < GasFastestStep+grown {
						exit = exitOutOfGas
						break mainLoop
					}
					gas -= grown
					mem.lastGasCost = fee
					store = store[:words*32]
					mem.store = store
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
				ip = unsafe.Add(ip, 1)
				continue

			case MSTORE8:
				if uintptr(top)-uintptr(lo) < 2*wordBytes {
					exit, need = exitUnderflow, 2
					break mainLoop
				}
				q := (*[8]uint64)(unsafe.Add(top, -2*wordBytes)) // the value, then the offset
				store := mem.store
				if q[5]|q[6]|q[7] != 0 || q[4] >= uint64(len(store)) {
					break // the memory grows: the handler's
				}
				if gas < GasFastestStep {
					exit = exitOutOfGas
					break mainLoop
				}
				gas -= GasFastestStep
				store[q[4]] = byte(q[0])
				top = unsafe.Add(top, -2*wordBytes)
				ip = unsafe.Add(ip, 1)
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
				ip = unsafe.Add(ip, 1)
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
				ip = unsafe.Add(ip, 1)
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
				ip = unsafe.Add(ip, 1)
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
				ip = unsafe.Add(ip, 1)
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
				ip = unsafe.Add(ip, 1)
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
				ip = unsafe.Add(ip, 1)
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
				ip = unsafe.Add(ip, 1)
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
				ip = unsafe.Add(ip, 1)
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
				ip = unsafe.Add(ip, 1)
				continue

			case MUL, DIV:
				if uintptr(top)-uintptr(lo) < 2*wordBytes {
					exit, need = exitUnderflow, 2
					break mainLoop
				}
				if gas < GasFastStep {
					exit = exitOutOfGas
					break mainLoop
				}
				gas -= GasFastStep
				q := (*[8]uint64)(unsafe.Add(top, -2*wordBytes)) // the second item, then the top one
				if q[1]|q[2]|q[3]|q[5]|q[6]|q[7] != 0 {
					slow = slowArith // in uint256: see below
					break
				}
				// Sizes, offsets and counts: operands of one machine word,
				// whose product is two and whose quotient is an instruction.
				if op == MUL {
					q[1], q[0] = bits.Mul64(q[4], q[0])
				} else if q[0] != 0 {
					q[0] = q[4] / q[0]
				}
				top = unsafe.Add(top, -wordBytes)
				ip = unsafe.Add(ip, 1)
				continue

			case SIGNEXTEND:
				if uintptr(top)-uintptr(lo) < 2*wordBytes {
					exit, need = exitUnderflow, 2
					break mainLoop
				}
				if gas < GasFastStep {
					exit = exitOutOfGas
					break mainLoop
				}
				gas -= GasFastStep
				top = unsafe.Add(top, -wordBytes)
				q := (*[8]uint64)(unsafe.Add(top, -wordBytes)) // the value, then the index of its top byte
				if q[5]|q[6]|q[7] == 0 && q[4] < 31 {
					// The sign is the top bit of that byte: the word that has
					// it is extended from there, and the words above are the
					// sign all over.
					bit := q[4]*8 + 7
					up := 63 - bit%64
					switch bit / 64 {
					case 0:
						v := int64(q[0]<<up) >> up
						q[0], q[1], q[2], q[3] = uint64(v), uint64(v>>63), uint64(v>>63), uint64(v>>63)
					case 1:
						v := int64(q[1]<<up) >> up
						q[1], q[2], q[3] = uint64(v), uint64(v>>63), uint64(v>>63)
					case 2:
						v := int64(q[2]<<up) >> up
						q[2], q[3] = uint64(v), uint64(v>>63)
					default:
						q[3] = uint64(int64(q[3]<<up) >> up)
					}
				}
				ip = unsafe.Add(ip, 1)
				continue

			case SDIV, MOD, SMOD:
				// These and BYTE call into uint256: see below.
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

			case ADDMOD, MULMOD:
				if uintptr(top)-uintptr(lo) < 3*wordBytes {
					exit, need = exitUnderflow, 3
					break mainLoop
				}
				if gas < GasMidStep {
					exit = exitOutOfGas
					break mainLoop
				}
				gas -= GasMidStep
				slow = slowArith3

			case SLT, SGT:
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
				// The order of signed words is that of unsigned ones with
				// the sign bits flipped: the borrow of top - second for SLT,
				// of second - top for SGT, as LT and GT have it.
				a, b := (*[4]uint64)(q[4:]), (*[4]uint64)(q[:4])
				if op == SGT {
					a, b = b, a
				}
				_, c := bits.Sub64(a[0], b[0], 0)
				_, c = bits.Sub64(a[1], b[1], c)
				_, c = bits.Sub64(a[2], b[2], c)
				_, c = bits.Sub64(a[3]^(1<<63), b[3]^(1<<63), c)
				q[0], q[1], q[2], q[3] = c, 0, 0, 0
				ip = unsafe.Add(ip, 1)
				continue

			case BYTE:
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

			case ADDRESS, CALLER, CALLVALUE:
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
				if op == CALLVALUE {
					*w = *contract.value
				} else {
					a := &contract.caller
					if op == ADDRESS {
						a = &contract.address
					}
					// 20 bytes, the most significant first.
					w[0], w[1], w[2], w[3] = be64(unsafe.Pointer(&a[12])), be64(unsafe.Pointer(&a[4])), be64(unsafe.Pointer(a))>>32, 0
				}
				top = unsafe.Add(top, wordBytes)
				ip = unsafe.Add(ip, 1)
				continue

			case SHL, SHR:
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
				// The shifts of masks and of selectors, by a count that
				// PUSH1 has just pushed nine times in ten: by whole words
				// first, which moves them, then by what is left of the count,
				// each word with the bits of its neighbour. The count of the
				// second shift of a word is kept under 64, the word having
				// lost a bit already, for the compiler to have nothing to
				// guard against.
				top = unsafe.Add(top, -wordBytes)
				q := (*[8]uint64)(unsafe.Add(top, -wordBytes)) // the value, then the count
				v0, v1, v2, v3 := q[0], q[1], q[2], q[3]
				if q[5]|q[6]|q[7] != 0 || q[4] >= 256 {
					v0, v1, v2, v3 = 0, 0, 0, 0
				} else if bits, rest := q[4]&63, (63-q[4])&63; op == SHL {
					switch q[4] >> 6 {
					case 1:
						v0, v1, v2, v3 = 0, v0, v1, v2
					case 2:
						v0, v1, v2, v3 = 0, 0, v0, v1
					case 3:
						v0, v1, v2, v3 = 0, 0, 0, v0
					}
					v3 = v3<<bits | v2>>1>>rest
					v2 = v2<<bits | v1>>1>>rest
					v1 = v1<<bits | v0>>1>>rest
					v0 <<= bits
				} else {
					switch q[4] >> 6 {
					case 1:
						v0, v1, v2, v3 = v1, v2, v3, 0
					case 2:
						v0, v1, v2, v3 = v2, v3, 0, 0
					case 3:
						v0, v1, v2, v3 = v3, 0, 0, 0
					}
					v0 = v0>>bits | v1<<1<<rest
					v1 = v1>>bits | v2<<1<<rest
					v2 = v2>>bits | v3<<1<<rest
					v3 >>= bits
				}
				q[0], q[1], q[2], q[3] = v0, v1, v2, v3
				ip = unsafe.Add(ip, 1)
				continue

			case SAR:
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
				ip = unsafe.Add(ip, 1)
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
				ip = unsafe.Add(ip, 1)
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
				ip = unsafe.Add(ip, 1)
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
				ip = unsafe.Add(ip, 1)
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
				ip = unsafe.Add(ip, 1)
				continue
			}
		}

		if slow == slowJump && target >= 32 && target < lastPC && OpCode(*(*byte)(unsafe.Add(base, target))) == JUMPDEST {
			// A jump to a destination that the analysis does not have yet.
			// Three in four are seen to be one from the 32 bytes before
			// them, none of which can be a PUSH that reaches it (see
			// pushReach, which this is without its call: the loop calls
			// nothing). The jump is paid for and its operands are popped: it
			// is taken to the JUMPDEST, the opcode to execute next.
			p := unsafe.Add(base, target-32)
			w3, w2, w1, w0 := le64(p), le64(unsafe.Add(p, 8)), le64(unsafe.Add(p, 16)), le64(unsafe.Add(p, 24))
			if ((w3&reachLow7+reach32)&^w3|(w2&reachLow7+reach24)&^w2|(w1&reachLow7+reach16)&^w1|(w0&reachLow7+reach8)&^w0)&reachHigh == 0 {
				contract.analysis[target/8] |= 1 << (target % 8)
				ip = unsafe.Add(base, target)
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
			// The first jump of the contract: have it find its analysis, or
			// make one, and come back to the opcode.
			stack.size, stack.inner.top = sp, stack.bottom+sp
			*at = uint64(uintptr(ip) - uintptr(base))
			contract.isJumpdest(0)

		case slowJump:
			// A jump that is paid for, with its operands popped: the JUMPDEST
			// it goes to, if it is one, is the opcode to execute next.
			stack.size, stack.inner.top = sp, stack.bottom+sp
			if target >= codeLen || !contract.isJumpdest(target) {
				return nil, ErrInvalidJump
			}
			*at = target

		case slowArith:
			// The arithmetic that uint256 does in a function of its own,
			// as the handlers call it. The opcode has checked that there
			// are two items and has charged its gas.
			x, y := (*uint256.Int)(unsafe.Add(top, -wordBytes)), (*uint256.Int)(unsafe.Add(top, -2*wordBytes))
			stack.size, stack.inner.top = sp-1, stack.bottom+sp-1
			*at = uint64(uintptr(ip)-uintptr(base)) + 1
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
			case BYTE:
				y.Byte(x)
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

		case slowArith3:
			// ADDMOD and MULMOD, which a zkVM may have a precompile for. The
			// opcode has checked that there are three items and has charged
			// its gas.
			x, y, z := (*uint256.Int)(unsafe.Add(top, -wordBytes)), (*uint256.Int)(unsafe.Add(top, -2*wordBytes)), (*uint256.Int)(unsafe.Add(top, -3*wordBytes))
			stack.size, stack.inner.top = sp-2, stack.bottom+sp-2
			*at = uint64(uintptr(ip)-uintptr(base)) + 1
			if op == ADDMOD {
				wordAddMod(z, x, y, z)
			} else {
				wordMulMod(z, x, y, z)
			}

		default:
			// Any other opcode, and those above in the cases they leave to
			// their handlers, through the table.
			stack.size, stack.inner.top = sp, stack.bottom+sp
			*at = uint64(uintptr(ip) - uintptr(base))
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
		gas = contract.Gas.ExecutionGas
		lo = unsafe.Pointer(&stack.inner.data[stack.bottom])
		top = unsafe.Add(lo, stack.size*wordBytes)
		hi = unsafe.Add(lo, stackLimitBytes)
		// The handlers may leave the pc at the end of the code, or past it
		// after a PUSH that the code cuts short: STOP.
		pc := *at
		if pc >= codeLen {
			break
		}
		ip = unsafe.Add(base, pc)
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
