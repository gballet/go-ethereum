// Copyright 2014 The go-ethereum Authors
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

package vm

import (
	"runtime"
	"unsafe"
)

// BitVec is a bit vector which maps bytes in a program.
// A set bit means the byte is a JUMPDEST opcode, and not the
// argument of a PUSHxx: a destination that JUMP and JUMPI accept.
type BitVec []byte

// jumpdest checks if the position is a valid jump destination. The position
// must be within the code.
func (bits BitVec) jumpdest(pos uint64) bool {
	return (bits[pos/8]>>(pos%8))&1 != 0
}

// codeBitmap collects the JUMPDEST locations in code.
func codeBitmap(code []byte) BitVec {
	bits := make(BitVec, len(code)/8+1)
	return codeBitmapInternal(code, bits)
}

// analysisStep is how far the analysis goes from an opcode to the next one:
// over the opcode, and over its argument if it is a PUSH. The step of a
// JUMPDEST is zero, which is how the analysis tells it.
var analysisStep = func() (steps [256]uint8) {
	for op := range steps {
		steps[op] = 1
	}
	for op := PUSH1; op <= PUSH32; op++ {
		steps[op] = uint8(op-PUSH1) + 2
	}
	steps[JUMPDEST] = 0
	return
}()

// analysisStepPtr is the address of analysisStep for the architectures that
// have registers: the address of a variable is a constant to the compiler,
// which loads it again at every use, and a pointer read from a variable is
// held in a register across the loop. In wasm a constant is part of the
// instruction, and a local a load from memory.
var analysisStepPtr = &analysisStep

// codeBitmapInternal is the internal implementation of codeBitmap.
// It exists for the purpose of being able to run benchmark tests
// without dynamic allocations affecting the results.
//
// The analysis is the cost of a contract's first jump, and a zkVM proves each
// of its instructions: marking the JUMPDESTs, of which there are few, rather
// than the arguments of every PUSH, and reading how far to go in a table,
// leaves an opcode with two loads, a comparison and an addition.
func codeBitmapInternal(code, bits BitVec) BitVec {
	steps := &analysisStep
	if runtime.GOARCH != "wasm" {
		steps = analysisStepPtr
		_ = *steps // the nil check, once
	}
	pc := uint64(0)
	if runtime.GOARCH == "zisk" {
		// All the code but its end, without the table.
		pc = codeBitmapWalk(code, bits)
	}
	for pc < uint64(len(code)) {
		step := uint64(steps[code[pc]])
		if step == 0 {
			bits[pc/8] |= 1 << (pc % 8)
			step = 1
		}
		pc += step
	}
	return bits
}

// codeBitmapWalk is the analysis of the code that is more than 33 bytes from
// its end, a PUSH32 and its argument: a pointer that steps over an opcode
// there, and over its argument, is still that of a byte of the code. It
// returns the position where it stops.
//
// It is for ZisK's own instruction set, which compares with a constant and
// branches in one instruction: four instructions there for an opcode that is
// neither a PUSH nor a JUMPDEST, two in three of those of a contract (a load,
// a comparison, an addition and the comparison that ends the loop, which each
// branch makes for itself rather than jump to where it is made), where the
// table makes seven. As compiled for riscv64 it is thirteen, and the table's
// loop ten. As signed bytes the opcodes above PUSH32 are negative, and so
// below JUMPDEST with all those that are.
func codeBitmapWalk(code, bits BitVec) uint64 {
	if len(code) <= 33 {
		return 0
	}
	var (
		// The address of an element is not nil, which the pointer of a
		// slice may be: the loads below do not check.
		base  = unsafe.Pointer(&code[0])
		limit = unsafe.Add(base, len(code)-33)
		p     = base
	)
	for {
		op := *(*int8)(p)
		if op < int8(JUMPDEST) {
			p = unsafe.Add(p, 1)
			if uintptr(p) < uintptr(limit) {
				continue
			}
			break
		}
		if op >= int8(PUSH1) {
			p = unsafe.Add(p, int(op)-int(PUSH1)+2)
			if uintptr(p) < uintptr(limit) {
				continue
			}
			break
		}
		if op == int8(JUMPDEST) {
			pc := uintptr(p) - uintptr(base)
			bits[pc/8] |= 1 << (pc % 8)
		}
		p = unsafe.Add(p, 1)
		if uintptr(p) >= uintptr(limit) {
			break
		}
	}
	return uint64(uintptr(p) - uintptr(base))
}
