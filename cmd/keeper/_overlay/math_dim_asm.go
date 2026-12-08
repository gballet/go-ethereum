// Copyright 2021 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build amd64 || arm64 || loong64 || riscv64 || s390x

// This file replaces math/dim_asm.go of the Go tree in a soft-float build of
// the keeper (-gcflags=all=-d=softfloat), which must not hold a floating-point
// instruction: Max and Min are the portable ones, not the assembly.
package math

const haveArchMax = false

func archMax(x, y float64) float64

const haveArchMin = false

func archMin(x, y float64) float64
