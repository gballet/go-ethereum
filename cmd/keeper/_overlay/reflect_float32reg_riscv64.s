// Copyright 2022 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "textflag.h"

// This file replaces reflect/float32reg_riscv64.s of the Go tree in a soft-
// float build of the keeper (-gcflags=all=-d=softfloat), which must not hold a
// floating-point instruction: the two conversions are done on integers.
// Nothing calls them when no argument is passed in a floating-point register
// (see abi_riscv64.go).

// riscv64 allows 32-bit floats to live in the bottom
// part of the register, it expects them to be NaN-boxed.
// These functions are needed to ensure correct conversions
// on riscv64.

// Convert float32->uint64: the 32 bits, NaN-boxed.
TEXT ·archFloat32ToReg(SB),NOSPLIT,$0-16
	MOVWU	val+0(FP), T0
	MOV	$0xffffffff00000000, T1
	OR	T1, T0
	MOV	T0, ret+8(FP)
	RET

// Convert uint64->float32: the low 32 bits.
TEXT ·archFloat32FromReg(SB),NOSPLIT,$0-12
	MOVW	reg+0(FP), T0
	MOVW	T0, ret+8(FP)
	RET
