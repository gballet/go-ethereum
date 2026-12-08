// Copyright 2019 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// This is internal/bytealg/equal_riscv64.s of go1.27.4 for keeper on ZisK as
// a RISC-V program (cmd/keeper/zisk), which replaces the original through
// go build -overlay. ZisK has no alignment requirement: the word loops take
// operands of any alignment, there is no vector path, and what is left after
// them is compared 8 and 4 bytes at a time before the byte loop. The stock
// routine compares anything under 32 bytes, an address among them, a byte at
// a time.

#include "go_asm.h"
#include "textflag.h"

#define	CTXT	S10

// func memequal_varlen(a, b unsafe.Pointer) bool
TEXT runtime·memequal_varlen<ABIInternal>(SB),NOSPLIT|NOFRAME,$0-17
	// X10 = a_base
	// X11 = b_base
	MOV	8(CTXT), X12    // compiler stores size at offset 8 in the closure
	JMP	runtime·memequal<ABIInternal>(SB)

// func memequal(a, b unsafe.Pointer, size uintptr) bool
TEXT runtime·memequal<ABIInternal>(SB),NOSPLIT|NOFRAME,$0-25
	// X10 = a_base
	// X11 = b_base
	// X12 = size
	BNE	X10, X11, length_check
	MOV	$0, X12

length_check:
	BEQZ	X12, done

loop32_check:
	MOV	$32, X9
	BLT	X12, X9, loop16_check
loop32:
	MOV	0(X10), X19
	MOV	0(X11), X20
	MOV	8(X10), X21
	MOV	8(X11), X22
	BNE	X19, X20, done
	BNE	X21, X22, done
	MOV	16(X10), X14
	MOV	16(X11), X15
	MOV	24(X10), X16
	MOV	24(X11), X17
	BNE	X14, X15, done
	BNE	X16, X17, done
	ADD	$32, X10
	ADD	$32, X11
	SUB	$32, X12
	BGE	X12, X9, loop32
	BEQZ	X12, done

loop16_check:
	MOV	$16, X23
	BLT	X12, X23, loop8_check
loop16:
	MOV	0(X10), X19
	MOV	0(X11), X20
	MOV	8(X10), X21
	MOV	8(X11), X22
	BNE	X19, X20, done
	BNE	X21, X22, done
	ADD	$16, X10
	ADD	$16, X11
	SUB	$16, X12
	BGE	X12, X23, loop16
	BEQZ	X12, done

loop8_check:
	MOV	$8, X23
	BLT	X12, X23, loop4_check
	MOV	0(X10), X19
	MOV	0(X11), X20
	BNE	X19, X20, done
	ADD	$8, X10
	ADD	$8, X11
	SUB	$8, X12
	BEQZ	X12, done

loop4_check:
	MOV	$4, X23
	BLT	X12, X23, loop1
	MOVWU	0(X10), X19
	MOVWU	0(X11), X20
	BNE	X19, X20, done
	ADD	$4, X10
	ADD	$4, X11
	SUB	$4, X12

loop1:
	BEQZ	X12, done
	MOVBU	0(X10), X19
	MOVBU	0(X11), X20
	BNE	X19, X20, done
	ADD	$1, X10
	ADD	$1, X11
	SUB	$1, X12
	JMP	loop1

done:
	// If X12 is zero then memory is equivalent.
	SEQZ	X12, X10
	RET
