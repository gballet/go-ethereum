// Copyright 2021 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build arm64 || loong64 || riscv64

// This file replaces math/exp2_asm.go of the Go tree in a soft-float build of
// the keeper (-gcflags=all=-d=softfloat), which must not hold a floating-point
// instruction: Exp2 are the portable ones, not the assembly.
package math

const haveArchExp2 = false

func archExp2(x float64) float64
