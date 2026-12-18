// Copyright 2016 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build wasm

package sha256

import "unsafe"

// The block function of a ZisK guest built for wasm: every SHA-256 of the
// program, whatever package asks for it, is compressed by ZisK's precompile,
// one instruction a block, as it is in a guest built with ZisK's own Go.
//
// The state operand of the precompile is the eight hash words in native
// order, which is dig.h: the first field of Digest, whose alignment is 8
// (checked below), so dig.h is 8-byte aligned. The block operand is the
// message bytes in order, and must be 8-byte aligned as well.
var _ [0]struct{} = [unsafe.Offsetof(Digest{}.h) + unsafe.Alignof(Digest{})%8]struct{}{}

// sha256F is the precompile: the wasm machine lowers the import to its
// instruction.
//
//go:wasmimport env sha256_f
//go:noescape
func sha256F(state, block unsafe.Pointer)

func block(dig *Digest, p []byte) {
	state := unsafe.Pointer(&dig.h)
	if len(p) >= chunk && uintptr(unsafe.Pointer(&p[0]))%8 == 0 {
		for ; len(p) >= chunk; p = p[chunk:] {
			sha256F(state, unsafe.Pointer(&p[0]))
		}
		return
	}
	// Unaligned input: each block goes through an aligned buffer.
	var buf [chunk / 8]uint64
	for ; len(p) >= chunk; p = p[chunk:] {
		copy((*[chunk]byte)(unsafe.Pointer(&buf))[:], p)
		sha256F(state, unsafe.Pointer(&buf))
	}
}
