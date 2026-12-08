// Copyright 2018 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// TODO(neelance): implement with actual atomic operations as soon as threads are available
// See https://github.com/WebAssembly/design/issues/1073

// This file replaces internal/runtime/atomic/atomic_wasm.go of the Go tree in
// a build of the keeper for a zkVM: the functions are not marked noinline, so
// that an atomic operation, which is a plain one on wasm, is not a function
// call as well. Casp1 stays as it was: inlined, its store of a pointer would
// get the write barrier of the caller.
package atomic

import "unsafe"

//go:nosplit
func Load(ptr *uint32) uint32 {
	return *ptr
}

//go:nosplit
func Loadp(ptr unsafe.Pointer) unsafe.Pointer {
	return *(*unsafe.Pointer)(ptr)
}

//go:nosplit
func LoadAcq(ptr *uint32) uint32 {
	return *ptr
}

//go:nosplit
func LoadAcq64(ptr *uint64) uint64 {
	return *ptr
}

//go:nosplit
func LoadAcquintptr(ptr *uintptr) uintptr {
	return *ptr
}

//go:nosplit
func Load8(ptr *uint8) uint8 {
	return *ptr
}

//go:nosplit
func Load64(ptr *uint64) uint64 {
	return *ptr
}

//go:nosplit
func Xadd(ptr *uint32, delta int32) uint32 {
	new := *ptr + uint32(delta)
	*ptr = new
	return new
}

//go:nosplit
func Xadd64(ptr *uint64, delta int64) uint64 {
	new := *ptr + uint64(delta)
	*ptr = new
	return new
}

//go:nosplit
func Xadduintptr(ptr *uintptr, delta uintptr) uintptr {
	new := *ptr + delta
	*ptr = new
	return new
}

//go:nosplit
func Xchg(ptr *uint32, new uint32) uint32 {
	old := *ptr
	*ptr = new
	return old
}

//go:nosplit
func Xchg8(addr *uint8, v uint8) uint8 {
	return goXchg8(addr, v)
}

//go:nosplit
func Xchg64(ptr *uint64, new uint64) uint64 {
	old := *ptr
	*ptr = new
	return old
}

//go:nosplit
func Xchgint32(ptr *int32, new int32) int32 {
	old := *ptr
	*ptr = new
	return old
}

//go:nosplit
func Xchgint64(ptr *int64, new int64) int64 {
	old := *ptr
	*ptr = new
	return old
}

//go:nosplit
func Xchguintptr(ptr *uintptr, new uintptr) uintptr {
	old := *ptr
	*ptr = new
	return old
}

//go:nosplit
func And8(ptr *uint8, val uint8) {
	*ptr = *ptr & val
}

//go:nosplit
func Or8(ptr *uint8, val uint8) {
	*ptr = *ptr | val
}

// NOTE: Do not add atomicxor8 (XOR is not idempotent).

//go:nosplit
func And(ptr *uint32, val uint32) {
	*ptr = *ptr & val
}

//go:nosplit
func Or(ptr *uint32, val uint32) {
	*ptr = *ptr | val
}

//go:nosplit
func Cas64(ptr *uint64, old, new uint64) bool {
	if *ptr == old {
		*ptr = new
		return true
	}
	return false
}

//go:nosplit
func Store(ptr *uint32, val uint32) {
	*ptr = val
}

//go:nosplit
func StoreRel(ptr *uint32, val uint32) {
	*ptr = val
}

//go:nosplit
func StoreRel64(ptr *uint64, val uint64) {
	*ptr = val
}

//go:nosplit
func StoreReluintptr(ptr *uintptr, val uintptr) {
	*ptr = val
}

//go:nosplit
func Store8(ptr *uint8, val uint8) {
	*ptr = val
}

//go:nosplit
func Store64(ptr *uint64, val uint64) {
	*ptr = val
}

// StorepNoWB performs *ptr = val atomically and without a write
// barrier.
//
// NO go:noescape annotation; see atomic_pointer.go.
func StorepNoWB(ptr unsafe.Pointer, val unsafe.Pointer)

//go:nosplit
func Casint32(ptr *int32, old, new int32) bool {
	if *ptr == old {
		*ptr = new
		return true
	}
	return false
}

//go:nosplit
func Casint64(ptr *int64, old, new int64) bool {
	if *ptr == old {
		*ptr = new
		return true
	}
	return false
}

//go:nosplit
func Cas(ptr *uint32, old, new uint32) bool {
	if *ptr == old {
		*ptr = new
		return true
	}
	return false
}

//go:nosplit
//go:noinline
func Casp1(ptr *unsafe.Pointer, old, new unsafe.Pointer) bool {
	if *ptr == old {
		*ptr = new
		return true
	}
	return false
}

//go:nosplit
func Casuintptr(ptr *uintptr, old, new uintptr) bool {
	if *ptr == old {
		*ptr = new
		return true
	}
	return false
}

//go:nosplit
func CasRel(ptr *uint32, old, new uint32) bool {
	if *ptr == old {
		*ptr = new
		return true
	}
	return false
}

//go:nosplit
func Storeint32(ptr *int32, new int32) {
	*ptr = new
}

//go:nosplit
func Storeint64(ptr *int64, new int64) {
	*ptr = new
}

//go:nosplit
func Storeuintptr(ptr *uintptr, new uintptr) {
	*ptr = new
}

//go:nosplit
func Loaduintptr(ptr *uintptr) uintptr {
	return *ptr
}

//go:nosplit
func Loaduint(ptr *uint) uint {
	return *ptr
}

//go:nosplit
func Loadint32(ptr *int32) int32 {
	return *ptr
}

//go:nosplit
func Loadint64(ptr *int64) int64 {
	return *ptr
}

//go:nosplit
func Xaddint32(ptr *int32, delta int32) int32 {
	new := *ptr + delta
	*ptr = new
	return new
}

//go:nosplit
func Xaddint64(ptr *int64, delta int64) int64 {
	new := *ptr + delta
	*ptr = new
	return new
}
