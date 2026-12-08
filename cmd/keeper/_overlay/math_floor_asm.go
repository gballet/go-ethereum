// Copyright 2021 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build 386 || amd64 || arm64 || loong64 || ppc64 || ppc64le || riscv64 || s390x || wasm

// This file replaces math/floor_asm.go of the Go tree in a soft-float build of
// the keeper (-gcflags=all=-d=softfloat), which must not hold a floating-point
// instruction: Floor, Ceil and Trunc are the portable ones, not the assembly.
package math

const haveArchFloor = false

func archFloor(x float64) float64

const haveArchCeil = false

func archCeil(x float64) float64

const haveArchTrunc = false

func archTrunc(x float64) float64
