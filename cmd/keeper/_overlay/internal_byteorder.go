// Copyright 2024 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// This file replaces internal/byteorder/byteorder.go of the Go tree in a build
// of the keeper for a zkVM: a word is read with one load and written with one
// store, reversed when it is big-endian, wherever it is. The compiler does
// that itself on the architectures it knows to load unaligned words; on
// riscv64 it does not, and reads a word a byte at a time, 22 instructions, and
// on wasm it does not when the word is big-endian. A zkVM loads an unaligned
// word like any other.

// Package byteorder provides functions for decoding and encoding
// little and big endian integer types from/to byte slices.
package byteorder

import (
	"math/bits"
	"unsafe"
)

func LEUint16(b []byte) uint16 {
	_ = b[1] // bounds check
	return *(*uint16)(unsafe.Pointer(unsafe.SliceData(b)))
}

func LEPutUint16(b []byte, v uint16) {
	_ = b[1] // bounds check
	*(*uint16)(unsafe.Pointer(unsafe.SliceData(b))) = v
}

func LEAppendUint16(b []byte, v uint16) []byte {
	return append(b,
		byte(v),
		byte(v>>8),
	)
}

func LEUint32(b []byte) uint32 {
	_ = b[3] // bounds check
	return *(*uint32)(unsafe.Pointer(unsafe.SliceData(b)))
}

func LEPutUint32(b []byte, v uint32) {
	_ = b[3] // bounds check
	*(*uint32)(unsafe.Pointer(unsafe.SliceData(b))) = v
}

func LEAppendUint32(b []byte, v uint32) []byte {
	return append(b,
		byte(v),
		byte(v>>8),
		byte(v>>16),
		byte(v>>24),
	)
}

func LEUint64(b []byte) uint64 {
	_ = b[7] // bounds check
	return *(*uint64)(unsafe.Pointer(unsafe.SliceData(b)))
}

func LEPutUint64(b []byte, v uint64) {
	_ = b[7] // bounds check
	*(*uint64)(unsafe.Pointer(unsafe.SliceData(b))) = v
}

func LEAppendUint64(b []byte, v uint64) []byte {
	return append(b,
		byte(v),
		byte(v>>8),
		byte(v>>16),
		byte(v>>24),
		byte(v>>32),
		byte(v>>40),
		byte(v>>48),
		byte(v>>56),
	)
}

func BEUint16(b []byte) uint16 {
	_ = b[1] // bounds check
	return bits.ReverseBytes16(*(*uint16)(unsafe.Pointer(unsafe.SliceData(b))))
}

func BEPutUint16(b []byte, v uint16) {
	_ = b[1] // bounds check
	*(*uint16)(unsafe.Pointer(unsafe.SliceData(b))) = bits.ReverseBytes16(v)
}

func BEAppendUint16(b []byte, v uint16) []byte {
	return append(b,
		byte(v>>8),
		byte(v),
	)
}

func BEUint32(b []byte) uint32 {
	_ = b[3] // bounds check
	return bits.ReverseBytes32(*(*uint32)(unsafe.Pointer(unsafe.SliceData(b))))
}

func BEPutUint32(b []byte, v uint32) {
	_ = b[3] // bounds check
	*(*uint32)(unsafe.Pointer(unsafe.SliceData(b))) = bits.ReverseBytes32(v)
}

func BEAppendUint32(b []byte, v uint32) []byte {
	return append(b,
		byte(v>>24),
		byte(v>>16),
		byte(v>>8),
		byte(v),
	)
}

func BEUint64(b []byte) uint64 {
	_ = b[7] // bounds check
	return bits.ReverseBytes64(*(*uint64)(unsafe.Pointer(unsafe.SliceData(b))))
}

func BEPutUint64(b []byte, v uint64) {
	_ = b[7] // bounds check
	*(*uint64)(unsafe.Pointer(unsafe.SliceData(b))) = bits.ReverseBytes64(v)
}

func BEAppendUint64(b []byte, v uint64) []byte {
	return append(b,
		byte(v>>56),
		byte(v>>48),
		byte(v>>40),
		byte(v>>32),
		byte(v>>24),
		byte(v>>16),
		byte(v>>8),
		byte(v),
	)
}
