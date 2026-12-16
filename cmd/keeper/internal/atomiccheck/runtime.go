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

package main

import _ "unsafe" // for go:linkname

// The atomic operations of the runtime (internal/runtime/atomic), under the
// names they have there. A call to one of these is a call: the compiler
// generates the operation in place of the call for the runtime alone.

//go:linkname rtLoad internal/runtime/atomic.Load
func rtLoad(ptr *uint32) uint32

//go:linkname rtLoad8 internal/runtime/atomic.Load8
func rtLoad8(ptr *uint8) uint8

//go:linkname rtLoad64 internal/runtime/atomic.Load64
func rtLoad64(ptr *uint64) uint64

//go:linkname rtStore internal/runtime/atomic.Store
func rtStore(ptr *uint32, val uint32)

//go:linkname rtStore8 internal/runtime/atomic.Store8
func rtStore8(ptr *uint8, val uint8)

//go:linkname rtStore64 internal/runtime/atomic.Store64
func rtStore64(ptr *uint64, val uint64)

//go:linkname rtCas internal/runtime/atomic.Cas
func rtCas(ptr *uint32, old, new uint32) bool

//go:linkname rtCas64 internal/runtime/atomic.Cas64
func rtCas64(ptr *uint64, old, new uint64) bool

//go:linkname rtXadd internal/runtime/atomic.Xadd
func rtXadd(ptr *uint32, delta int32) uint32

//go:linkname rtXadd64 internal/runtime/atomic.Xadd64
func rtXadd64(ptr *uint64, delta int64) uint64

//go:linkname rtXaddint64 internal/runtime/atomic.Xaddint64
func rtXaddint64(ptr *int64, delta int64) int64

//go:linkname rtXchg internal/runtime/atomic.Xchg
func rtXchg(ptr *uint32, new uint32) uint32

//go:linkname rtXchg8 internal/runtime/atomic.Xchg8
func rtXchg8(ptr *uint8, new uint8) uint8

//go:linkname rtXchg64 internal/runtime/atomic.Xchg64
func rtXchg64(ptr *uint64, new uint64) uint64

//go:linkname rtAnd8 internal/runtime/atomic.And8
func rtAnd8(ptr *uint8, val uint8)

//go:linkname rtOr8 internal/runtime/atomic.Or8
func rtOr8(ptr *uint8, val uint8)

//go:linkname rtAnd internal/runtime/atomic.And
func rtAnd(ptr *uint32, val uint32)

//go:linkname rtOr internal/runtime/atomic.Or
func rtOr(ptr *uint32, val uint32)

//go:linkname rtAnd32 internal/runtime/atomic.And32
func rtAnd32(ptr *uint32, val uint32) uint32

//go:linkname rtOr32 internal/runtime/atomic.Or32
func rtOr32(ptr *uint32, val uint32) uint32

//go:linkname rtAnd64 internal/runtime/atomic.And64
func rtAnd64(ptr *uint64, val uint64) uint64

//go:linkname rtOr64 internal/runtime/atomic.Or64
func rtOr64(ptr *uint64, val uint64) uint64

// runtime checks the operations of the runtime.
func runtime() {
	const (
		high32 = 0x80000001 // negative as an int32
		high64 = 0x8000000000000001
	)
	// 32 bits.
	w := &words[uint32]{0x11111111, high32, 0x33333333}
	intact := func() bool { return w.before == 0x11111111 && w.after == 0x33333333 }
	check("runtime Load", uint64(rtLoad(&w.v)) == high32)
	rtStore(&w.v, 0xfffffff0)
	check("runtime Store", w.v == 0xfffffff0 && intact())
	check("runtime Xadd", uint64(rtXadd(&w.v, 0x20)) == 0x10 && w.v == 0x10 && intact())
	check("runtime Xadd, negative", uint64(rtXadd(&w.v, -0x11)) == 0xffffffff && w.v == 0xffffffff && intact())
	check("runtime Xchg", uint64(rtXchg(&w.v, high32)) == 0xffffffff && w.v == high32 && intact())
	check("runtime Cas", rtCas(&w.v, high32, 7) && w.v == 7 && intact())
	check("runtime Cas, other value", !rtCas(&w.v, 8, 9) && w.v == 7 && intact())
	w.v = 0xfffffffe
	check("runtime And32", uint64(rtAnd32(&w.v, 0xf000000f)) == 0xfffffffe && w.v == 0xf000000e && intact())
	check("runtime Or32", uint64(rtOr32(&w.v, 0x00000f01)) == 0xf000000e && w.v == 0xf0000f0f && intact())
	rtAnd(&w.v, 0xff0000ff)
	check("runtime And", w.v == 0xf000000f && intact())
	rtOr(&w.v, 0x0000aa00)
	check("runtime Or", w.v == 0xf000aa0f && intact())

	// 64 bits.
	q := &words[uint64]{0x1111111111111111, high64, 0x3333333333333333}
	intact = func() bool { return q.before == 0x1111111111111111 && q.after == 0x3333333333333333 }
	check("runtime Load64", rtLoad64(&q.v) == high64)
	rtStore64(&q.v, 0xfffffffffffffff0)
	check("runtime Store64", q.v == 0xfffffffffffffff0 && intact())
	check("runtime Xadd64", rtXadd64(&q.v, 0x20) == 0x10 && q.v == 0x10 && intact())
	check("runtime Xadd64, across 32 bits", rtXadd64(&q.v, 0xfffffff0) == 0x100000000 && q.v == 0x100000000 && intact())
	check("runtime Xchg64", rtXchg64(&q.v, high64) == 0x100000000 && q.v == high64 && intact())
	check("runtime Cas64", rtCas64(&q.v, high64, 7) && q.v == 7 && intact())
	check("runtime Cas64, other value", !rtCas64(&q.v, 0x100000007, 9) && q.v == 7 && intact())
	q.v = 0xffff0000ffff0000
	check("runtime And64", rtAnd64(&q.v, 0xf0f0f0f0f0f0f0f0) == 0xffff0000ffff0000 && q.v == 0xf0f00000f0f00000 && intact())
	check("runtime Or64", rtOr64(&q.v, 0x0f0000000000000f) == 0xf0f00000f0f00000 && q.v == 0xfff00000f0f0000f && intact())

	i := &words[int64]{-1, 1 << 40, -3}
	check("runtime Xaddint64", rtXaddint64(&i.v, -(1<<40)-5) == -5 && i.v == -5 && i.before == -1 && i.after == -3)

	// A byte, at each of its places in a word.
	for at := range 4 {
		b := newBytes4()
		check("runtime Load8", rtLoad8(&b.b[at]) == uint8(0x10+at))
		rtStore8(&b.b[at], 0xf5)
		check("runtime Store8", b.only(at, 0xf5))
		check("runtime Xchg8", rtXchg8(&b.b[at], 0x9c) == 0xf5 && b.only(at, 0x9c))
		rtAnd8(&b.b[at], 0xf0)
		check("runtime And8", b.only(at, 0x90))
		rtOr8(&b.b[at], 0x06)
		check("runtime Or8", b.only(at, 0x96))
	}
}
