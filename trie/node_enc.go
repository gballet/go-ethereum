// Copyright 2022 The go-ethereum Authors
// This file is part of the go-ethereum library.
//
// The go-ethereum library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// The go-ethereum library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with the go-ethereum library. If not, see <http://www.gnu.org/licenses/>.

package trie

import (
	"slices"

	"github.com/ethereum/go-ethereum/rlp"
)

func nodeToBytes(n node) []byte {
	w := rlp.NewEncoderBuffer(nil)
	n.encode(w)
	result := w.ToBytes()
	w.Flush()
	return result
}

func (n *fullNode) encode(w rlp.EncoderBuffer) {
	offset := w.List()
	for _, c := range n.Children {
		if c != nil {
			c.encode(w)
		} else {
			w.Write(rlp.EmptyString)
		}
	}
	w.ListEnd(offset)
}

func (n *shortNode) encode(w rlp.EncoderBuffer) {
	offset := w.List()
	w.WriteBytes(n.Key)
	if n.Val != nil {
		n.Val.encode(w)
	} else {
		w.Write(rlp.EmptyString)
	}
	w.ListEnd(offset)
}

func (n hashNode) encode(w rlp.EncoderBuffer) {
	w.WriteBytes(n)
}

func (n valueNode) encode(w rlp.EncoderBuffer) {
	w.WriteBytes(n)
}

// The hasher encodes a node whose children are already bytes (hashes, raw
// embedded nodes, values): the three encoders below append such a node's RLP
// to a buffer directly, with none of the general encoder's bookkeeping, which
// per child is several calls and a copy. They write what the encode methods
// above write.

// appendTo appends the RLP encoding of the full node to b.
func (n *fullnodeEncoder) appendTo(b []byte) []byte {
	size := 0
	for i, c := range n.Children {
		switch {
		case len(c) == 0:
			size++
		case i == 16 || len(c) >= 32:
			size += stringSize(c)
		default:
			size += len(c) // rawNode
		}
	}
	b = appendListHeader(b, size)
	// The payload is written into room made once: an append per child would
	// check the capacity, and call, seventeen times over.
	start := len(b)
	b = slices.Grow(b, size)[:start+size]
	p := b[start:]
	for i, c := range n.Children {
		switch {
		case len(c) == 0:
			p[0] = 0x80
			p = p[1:]
		case i == 16 || len(c) >= 32:
			p = p[putString(p, c):]
		default:
			p = p[copy(p, c):]
		}
	}
	return b
}

// putString writes s as an RLP string at the start of p, which has room for
// it, and returns the number of bytes written.
func putString(p, s []byte) int {
	n := len(s)
	switch {
	case n == 1 && s[0] < 0x80:
		p[0] = s[0]
		return 1
	case n < 56:
		p[0] = 0x80 + byte(n)
		return 1 + copy(p[1:], s)
	default:
		l := intSize(uint64(n))
		p[0] = 0xb7 + byte(l)
		for i, v := 0, uint64(n); i < l; i++ {
			p[l-i] = byte(v)
			v >>= 8
		}
		return 1 + l + copy(p[1+l:], s)
	}
}

// appendTo appends the RLP encoding of the extension node to b.
func (n *extNodeEncoder) appendTo(b []byte) []byte {
	size := stringSize(n.Key)
	switch {
	case n.Val == nil:
		size++
	case len(n.Val) < 32:
		size += len(n.Val)
	default:
		size += stringSize(n.Val)
	}
	b = appendListHeader(b, size)
	b = appendString(b, n.Key)
	switch {
	case n.Val == nil:
		b = append(b, 0x80) // theoretically impossible to happen
	case len(n.Val) < 32:
		b = append(b, n.Val...) // rawNode
	default:
		b = appendString(b, n.Val) // hashNode
	}
	return b
}

// appendTo appends the RLP encoding of the leaf node to b.
func (n *leafNodeEncoder) appendTo(b []byte) []byte {
	b = appendListHeader(b, stringSize(n.Key)+stringSize(n.Val))
	b = appendString(b, n.Key)
	return appendString(b, n.Val)
}

// stringSize returns the encoded size of s as an RLP string.
func stringSize(s []byte) int {
	switch n := len(s); {
	case n == 1 && s[0] < 0x80:
		return 1
	case n < 56:
		return 1 + n
	default:
		return 1 + intSize(uint64(n)) + n
	}
}

// appendString appends s as an RLP string.
func appendString(b, s []byte) []byte {
	switch n := len(s); {
	case n == 1 && s[0] < 0x80:
		return append(b, s[0])
	case n < 56:
		b = append(b, 0x80+byte(n))
	default:
		b = append(b, 0xb7+byte(intSize(uint64(n))))
		b = appendInt(b, uint64(n))
	}
	return append(b, s...)
}

// listHeaderSize returns the size of the header of an RLP list of size
// payload bytes.
func listHeaderSize(size int) int {
	if size < 56 {
		return 1
	}
	return 1 + intSize(uint64(size))
}

// putListHeader writes the header of an RLP list of size payload bytes into
// p, which is listHeaderSize(size) long.
func putListHeader(p []byte, size int) {
	if size < 56 {
		p[0] = 0xc0 + byte(size)
		return
	}
	l := len(p) - 1
	p[0] = 0xf7 + byte(l)
	for i, v := 0, uint64(size); i < l; i++ {
		p[l-i] = byte(v)
		v >>= 8
	}
}

// appendListHeader appends the header of an RLP list of size payload bytes.
func appendListHeader(b []byte, size int) []byte {
	if size < 56 {
		return append(b, 0xc0+byte(size))
	}
	b = append(b, 0xf7+byte(intSize(uint64(size))))
	return appendInt(b, uint64(size))
}

// intSize returns the number of bytes of i's big-endian encoding.
func intSize(i uint64) int {
	n := 1
	for i >>= 8; i != 0; i >>= 8 {
		n++
	}
	return n
}

// appendInt appends i, big-endian, without leading zeros.
func appendInt(b []byte, i uint64) []byte {
	for s := 8 * (intSize(i) - 1); s >= 0; s -= 8 {
		b = append(b, byte(i>>s))
	}
	return b
}
