// Copyright 2022 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// This file replaces internal/abi/abi_riscv64.go of the Go tree in a soft-
// float build of the keeper (-gcflags=all=-d=softfloat), which must not hold a
// floating-point instruction: floating-point arguments are not passed in
// registers.
package abi

const (
	// See abi_generic.go.

	// X8 - X23
	IntArgRegs = 16

	// None: the compiler passes floating-point values as integers in a
	// soft-float build, and reflect and the runtime must agree with it.
	FloatArgRegs = 0

	EffectiveFloatRegSize = 8
)
