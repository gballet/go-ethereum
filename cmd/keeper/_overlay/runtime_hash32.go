// Copyright 2014 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Hashing algorithm inspired by
// wyhash: https://github.com/wangyi-fudan/wyhash/blob/ceb019b530e2c1c14d70b79bfa2bc49de7d95bc1/Modern%20Non-Cryptographic%20Hash%20Function%20and%20Pseudorandom%20Number%20Generator.pdf

//go:build 386 || arm || mips || mipsle || wasm || (gccgo && (ppc || s390))

package maps

import (
	"internal/goarch"
	"unsafe"
)

func memHash32Fallback(k uint32, seed uintptr) uintptr {
	if goarch.IsWasm != 0 {
		// What memHashWords returns for these 4 bytes: the runtime hashes a
		// key through either, and expects the same.
		return finishWords(mixWords(startWords(seed, 4)^uint64(k), uint64(k)))
	}
	a, b := mix32(uint32(seed), uint32(4^hashkey[0]))
	a ^= k
	b ^= k
	a, b = mix32(a, b)
	a, b = mix32(a, b)
	return uintptr(a ^ b)
}

func memHash64Fallback(k uint64, seed uintptr) uintptr {
	if goarch.IsWasm != 0 {
		// As above, for 8 bytes.
		return finishWords(mixWords(startWords(seed, 8)^k, k))
	}
	a, b := mix32(uint32(seed), uint32(8^hashkey[0]))
	a ^= uint32(k)
	b ^= uint32(k >> 32)
	a, b = mix32(a, b)
	a, b = mix32(a, b)
	return uintptr(a ^ b)
}

func memHashFallback(p unsafe.Pointer, seed, s uintptr) uintptr {
	if goarch.IsWasm != 0 {
		return memHashWords(p, seed, s)
	}
	a, b := mix32(uint32(seed), uint32(s^hashkey[0]))
	if s == 0 {
		return uintptr(a ^ b)
	}
	for ; s > 8; s -= 8 {
		a ^= readUnaligned32(p)
		b ^= readUnaligned32(add(p, 4))
		a, b = mix32(a, b)
		p = add(p, 8)
	}
	if s >= 4 {
		a ^= readUnaligned32(p)
		b ^= readUnaligned32(add(p, s-4))
	} else {
		t := uint32(*(*byte)(p))
		t |= uint32(*(*byte)(add(p, s>>1))) << 8
		t |= uint32(*(*byte)(add(p, s-1))) << 16
		b ^= t
	}
	a, b = mix32(a, b)
	a, b = mix32(a, b)
	return uintptr(a ^ b)
}

func mix32(a, b uint32) (uint32, uint32) {
	c := uint64(a^uint32(hashkey[1])) * uint64(b^uint32(hashkey[2]))
	return uint32(c), uint32(c >> 32)
}

// memHashWords is memHashFallback for wasm, where it replaces the loop above:
// that one takes 8 bytes per iteration and two 32-bit halves through three
// rounds of mixing at the end, some 200 instructions for a key of 32 bytes.
// wasm has 64-bit arithmetic and unaligned loads: this takes 16 bytes per
// round, and keys of 32 and 20 bytes (hashes and addresses, the keys of most
// maps of an Ethereum client) without a loop.
//
// The result has 32 significant bits, as memHashFallback's on this
// architecture (Use64BitHash is false).
func memHashWords(p unsafe.Pointer, seed, s uintptr) uintptr {
	h := startWords(seed, s)
	switch {
	case s == 32:
		h = mixWords(h^readUnaligned64(p), readUnaligned64(add(p, 8)))
		h = mixWords(h^readUnaligned64(add(p, 16)), readUnaligned64(add(p, 24)))
	case s == 20:
		h = mixWords(h^readUnaligned64(p), readUnaligned64(add(p, 8)))
		h = mixWords(h, uint64(readUnaligned32(add(p, 16))))
	default:
		for ; s >= 16; s -= 16 {
			h = mixWords(h^readUnaligned64(p), readUnaligned64(add(p, 8)))
			p = add(p, 16)
		}
		switch {
		case s >= 8:
			h = mixWords(h^readUnaligned64(p), readUnaligned64(add(p, s-8)))
		case s >= 4:
			h = mixWords(h^uint64(readUnaligned32(p)), uint64(readUnaligned32(add(p, s-4))))
		case s > 0:
			t := uint64(*(*byte)(p))
			t |= uint64(*(*byte)(add(p, s>>1))) << 8
			t |= uint64(*(*byte)(add(p, s-1))) << 16
			h = mixWords(h, t)
		}
	}
	return finishWords(h)
}

// startWords is what the hash of s bytes starts from.
func startWords(seed, s uintptr) uint64 {
	return uint64(seed) ^ uint64(hashkey[0]) ^ uint64(s)*mixK1
}

// finishWords is the finalizer of murmur3, so that every bit of the last
// words reaches every bit of the result, of which the map takes 32.
func finishWords(h uint64) uintptr {
	h ^= h >> 33
	h *= 0xff51afd7ed558ccd
	h ^= h >> 33
	h *= 0xc4ceb9fe1a85ec53
	return uintptr(h >> 32)
}

const (
	mixK1 = 0x9e3779b97f4a7c15
	mixK2 = 0xc2b2ae3d27d4eb4f
	mixK3 = 0xbf58476d1ce4e5b9
)

// mixWords spreads a and b with a multiplication each, the halves of b's
// swapped so that its high bits reach the low ones, and what they combine to
// with a third.
func mixWords(a, b uint64) uint64 {
	b *= mixK2
	x := a*mixK1 ^ (b<<32 | b>>32)
	x ^= x >> 29
	return x * mixK3
}
