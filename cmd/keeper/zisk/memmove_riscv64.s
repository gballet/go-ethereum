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

// The Go runtime's memmove for keeper on ZisK. It is not part of any package
// of this module: the build replaces runtime/memmove_riscv64.s with this file
// through go build -overlay (see README.md).
//
// ZisK has an instruction that copies memory (the DMA memcpy precompile). The
// runtime's own memmove copies a word per instruction, and a byte when the
// source and the destination are not aligned alike. The instruction copies
// overlapping ranges correctly and does nothing for a length of zero.

#include "textflag.h"

// func memmove(to, from unsafe.Pointer, n uintptr)
TEXT runtime·memmove<ABIInternal>(SB),NOSPLIT,$-0-24
	// X10 = to
	// X11 = from
	// X12 = n
	//
	// Go's assembler has no CSR instructions. The transpiler folds the two
	// into one: the add is never executed.
	WORD	$0x8135A073	// csrs 0x813, a1: copy from a1
	WORD	$0x00C50033	// add x0, a0, a2: to a0, a2 bytes
	RET
