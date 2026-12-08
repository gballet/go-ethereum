// Copyright 2018 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "textflag.h"

// This file replaces runtime/memmove_wasm.s of the Go tree in a build of the
// keeper for a zkVM: memmove does not go through three locals, which costs a
// zkVM six instructions a call.

// See memmove Go doc for important implementation constraints.

// func memmove(to, from unsafe.Pointer, n uintptr)
TEXT runtime·memmove(SB), NOSPLIT, $0-24
	// The low halves of the arguments, straight from the stack to the
	// instruction: an address and a size are below 4 GB.
	I32Load to+0(FP)
	I32Load from+8(FP)
	I32Load n+16(FP)
	MemoryCopy
	RET
