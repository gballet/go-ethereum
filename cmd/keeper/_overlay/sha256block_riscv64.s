// Copyright 2023 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build !purego

#include "textflag.h"

// The block function of a ZisK guest built for riscv64: every SHA-256 of the
// program, whatever package asks for it, is compressed by ZisK's precompile,
// one instruction a block, as it is in a guest built with ZisK's own Go.
//
// The state operand of the precompile is the eight hash words in native
// order, which is dig.h: the first field of Digest, which is 8-byte aligned.
// The block operand is the message bytes in order, and must be 8-byte aligned
// as well: a block that is not goes through the frame.
//
// Go's assembler has no CSR instructions. The transpiler folds the two into
// one: the add is never executed.
#define SHA256F \
	WORD	$0x80552073 \	// csrs 0x805, a0: the state at a0
	WORD	$0x00058033	// add x0, a1, x0: the block at a1

// func block(dig *Digest, p []byte)
TEXT ·block(SB), NOSPLIT, $64-32
	MOV	dig+0(FP), A0
	MOV	p_base+8(FP), A1
	MOV	p_len+16(FP), A2
	SRL	$6, A2			// whole blocks
	BEQZ	A2, done
	AND	$7, A1, A3
	BNEZ	A3, unaligned

aligned:
	SHA256F
	ADD	$64, A1
	SUB	$1, A2
	BNEZ	A2, aligned
done:
	RET

unaligned:
	MOV	A1, A3
	MOV	$buf-64(SP), A1
copy:
	MOV	0(A3), A4
	MOV	8(A3), A5
	MOV	A4, 0(A1)
	MOV	A5, 8(A1)
	MOV	16(A3), A4
	MOV	24(A3), A5
	MOV	A4, 16(A1)
	MOV	A5, 24(A1)
	MOV	32(A3), A4
	MOV	40(A3), A5
	MOV	A4, 32(A1)
	MOV	A5, 40(A1)
	MOV	48(A3), A4
	MOV	56(A3), A5
	MOV	A4, 48(A1)
	MOV	A5, 56(A1)
	SHA256F
	ADD	$64, A3
	SUB	$1, A2
	BNEZ	A2, copy
	RET
