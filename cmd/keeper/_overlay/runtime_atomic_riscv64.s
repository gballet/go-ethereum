// Copyright 2015 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// This is runtime/atomic_riscv64.s of go1.27.4 for keeper on ZisK as a
// RISC-V program (cmd/keeper/zisk), which replaces the original through
// go build -overlay: a guest has one thread, and no other to order its
// stores for. The original is a FENCE.

#include "textflag.h"

// func publicationBarrier()
TEXT ·publicationBarrier(SB),NOSPLIT|NOFRAME,$0-0
	RET
