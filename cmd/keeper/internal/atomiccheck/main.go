// Copyright 2026 The go-ethereum Authors
// This file is part of go-ethereum.
//
// go-ethereum is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// go-ethereum is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with go-ethereum. If not, see <http://www.gnu.org/licenses/>.

// atomiccheck checks the atomic operations of the toolchain that built it.
//
// The keeper as a RISC-V program for ZisK (cmd/keeper/zisk) is built with a
// compiler and a runtime that do an atomic operation with loads and stores,
// and no instruction of the A extension: this program, built the same way,
// tells whether they still do what the operation is to do. It runs anywhere,
// and says the same of any toolchain:
//
//	go run -ldflags=-checklinkname=0 ./internal/atomiccheck
//
// An operation of sync/atomic is one that the compiler generates in place of
// the call. The runtime's own, which are assembly on riscv64, are called here
// by their names (-checklinkname=0 lets the linker accept that).
package main

import (
	"fmt"
	"os"
	"sync/atomic"
	"unsafe"
)

var passed, failed int

func check(name string, ok bool) {
	if ok {
		passed++
		return
	}
	failed++
	fmt.Println("FAILED:", name)
}

// words is what the operations work on: a word between two that they must
// leave alone.
type words[T any] struct {
	before, v, after T
}

// bytes4 is a word of four bytes, of which an operation on one must leave
// the three others alone, wherever the one is in the word.
type bytes4 struct {
	b [4]uint8
}

func (w *bytes4) only(i int, want uint8) bool {
	for j, b := range w.b {
		if j != i && b != uint8(0x10+j) || j == i && b != want {
			return false
		}
	}
	return true
}

func newBytes4() *bytes4 { return &bytes4{[4]uint8{0x10, 0x11, 0x12, 0x13}} }

// opaque returns its argument, which the compiler then knows nothing of.
//
//go:noinline
func opaque[T any](v T) T { return v }

func main() {
	compiler()
	runtime()
	fmt.Printf("atomics: %d passed, %d failed\n", passed, failed)
	if failed != 0 {
		os.Exit(1)
	}
}

// compiler checks the operations that the compiler generates.
func compiler() {
	const (
		high32 = 0x80000001 // negative as an int32
		high64 = 0x8000000000000001
	)
	// 32 bits.
	w := &words[uint32]{0x11111111, opaque(uint32(high32)), 0x33333333}
	intact := func() bool { return w.before == 0x11111111 && w.after == 0x33333333 }
	check("LoadUint32", uint64(atomic.LoadUint32(&w.v)) == high32)
	atomic.StoreUint32(&w.v, opaque(uint32(0xfffffff0)))
	check("StoreUint32", w.v == 0xfffffff0 && intact())
	check("AddUint32", uint64(atomic.AddUint32(&w.v, opaque(uint32(0x20)))) == 0x10 && w.v == 0x10 && intact())
	check("AddUint32, negative", uint64(atomic.AddUint32(&w.v, ^uint32(0x10))) == 0xffffffff && w.v == 0xffffffff && intact())
	check("SwapUint32", uint64(atomic.SwapUint32(&w.v, opaque(uint32(high32)))) == 0xffffffff && w.v == high32 && intact())
	check("CompareAndSwapUint32", atomic.CompareAndSwapUint32(&w.v, opaque(uint32(high32)), 7) && w.v == 7 && intact())
	check("CompareAndSwapUint32, other value", !atomic.CompareAndSwapUint32(&w.v, opaque(uint32(8)), 9) && w.v == 7 && intact())
	w.v = high32
	check("CompareAndSwapUint32, to a negative", atomic.CompareAndSwapUint32(&w.v, high32, opaque(uint32(0xfffffffe))) && w.v == 0xfffffffe && intact())
	check("AndUint32", uint64(atomic.AndUint32(&w.v, opaque(uint32(0xf000000f)))) == 0xfffffffe && w.v == 0xf000000e && intact())
	check("OrUint32", uint64(atomic.OrUint32(&w.v, opaque(uint32(0x00000f01)))) == 0xf000000e && w.v == 0xf0000f0f && intact())

	i := &words[int32]{-1, opaque(int32(-5)), -3}
	check("AddInt32", atomic.AddInt32(&i.v, opaque(int32(3))) == -2 && atomic.LoadInt32(&i.v) == -2 && i.before == -1 && i.after == -3)
	check("CompareAndSwapInt32", atomic.CompareAndSwapInt32(&i.v, opaque(int32(-2)), -9) && int64(atomic.SwapInt32(&i.v, 4)) == -9 && i.v == 4)

	// 64 bits.
	q := &words[uint64]{0x1111111111111111, opaque(uint64(high64)), 0x3333333333333333}
	intact = func() bool { return q.before == 0x1111111111111111 && q.after == 0x3333333333333333 }
	check("LoadUint64", atomic.LoadUint64(&q.v) == high64)
	atomic.StoreUint64(&q.v, opaque(uint64(0xfffffffffffffff0)))
	check("StoreUint64", q.v == 0xfffffffffffffff0 && intact())
	check("AddUint64", atomic.AddUint64(&q.v, opaque(uint64(0x20))) == 0x10 && q.v == 0x10 && intact())
	check("AddUint64, across 32 bits", atomic.AddUint64(&q.v, opaque(uint64(0xfffffff0))) == 0x100000000 && q.v == 0x100000000 && intact())
	check("SwapUint64", atomic.SwapUint64(&q.v, opaque(uint64(high64))) == 0x100000000 && q.v == high64 && intact())
	check("CompareAndSwapUint64", atomic.CompareAndSwapUint64(&q.v, opaque(uint64(high64)), 7) && q.v == 7 && intact())
	check("CompareAndSwapUint64, other value", !atomic.CompareAndSwapUint64(&q.v, opaque(uint64(0x100000007)), 9) && q.v == 7 && intact())
	q.v = 0xffff0000ffff0000
	check("AndUint64", atomic.AndUint64(&q.v, opaque(uint64(0xf0f0f0f0f0f0f0f0))) == 0xffff0000ffff0000 && q.v == 0xf0f00000f0f00000 && intact())
	check("OrUint64", atomic.OrUint64(&q.v, opaque(uint64(0x0f0000000000000f))) == 0xf0f00000f0f00000 && q.v == 0xfff00000f0f0000f && intact())

	// Pointers, and the types that are made of the operations.
	a, b := new(int), new(int)
	p := &words[unsafe.Pointer]{nil, unsafe.Pointer(a), nil}
	check("LoadPointer", atomic.LoadPointer(&p.v) == unsafe.Pointer(a))
	check("CompareAndSwapPointer", atomic.CompareAndSwapPointer(&p.v, unsafe.Pointer(a), unsafe.Pointer(b)) && p.v == unsafe.Pointer(b) && p.before == nil && p.after == nil)
	check("CompareAndSwapPointer, other value", !atomic.CompareAndSwapPointer(&p.v, unsafe.Pointer(a), nil) && p.v == unsafe.Pointer(b))
	check("SwapPointer", atomic.SwapPointer(&p.v, unsafe.Pointer(a)) == unsafe.Pointer(b) && p.v == unsafe.Pointer(a))
	atomic.StorePointer(&p.v, nil)
	check("StorePointer", p.v == nil)

	var (
		flag  atomic.Bool
		count atomic.Int64
		value atomic.Pointer[int]
	)
	check("Bool", !flag.Swap(true) && flag.Load() && flag.CompareAndSwap(true, false) && !flag.Load() && !flag.CompareAndSwap(true, false))
	check("Int64", count.Add(-3) == -3 && count.Swap(1<<40) == -3 && count.Load() == 1<<40 && count.CompareAndSwap(1<<40, -1) && count.Load() == -1)
	value.Store(a)
	check("Pointer", value.Load() == a && value.CompareAndSwap(a, b) && value.Swap(nil) == b && value.Load() == nil)
}
