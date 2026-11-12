// Copyright 2026 The go-ethereum Authors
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
	"bytes"
	"testing"

	"github.com/ethereum/go-ethereum/internal/testrand"
	"github.com/ethereum/go-ethereum/rlp"
)

// The direct encoders of the hasher must write what the general RLP encoder
// writes for the same node, across the string and list header boundaries:
// single bytes below 0x80, strings and lists under and over 56 bytes.
func TestEncodersMatchRLP(t *testing.T) {
	rlpList := func(items ...[]byte) []byte {
		var raw []rlp.RawValue
		for _, it := range items {
			raw = append(raw, it)
		}
		enc, _ := rlp.EncodeToBytes(raw)
		return enc
	}
	str := func(b []byte) []byte { enc, _ := rlp.EncodeToBytes(b); return enc }
	for _, val := range [][]byte{nil, {0x7f}, {0x80}, testrand.Bytes(31), testrand.Bytes(55), testrand.Bytes(56), testrand.Bytes(300)} {
		// A leaf of every value size.
		ln := leafNodeEncoder{Key: hexToCompact(keybytesToHex(testrand.Bytes(10))), Val: val}
		if have, want := ln.appendTo(nil), rlpList(str(ln.Key), str(ln.Val)); !bytes.Equal(have, want) {
			t.Errorf("leaf with %d-byte value: have %x, want %x", len(val), have, want)
		}
		// A full node whose children are hashes, raw embedded nodes and empty
		// slots, with that value.
		var fn fullnodeEncoder
		var items [][]byte
		for i := 0; i < 16; i++ {
			switch i % 3 {
			case 0:
				fn.Children[i] = testrand.Bytes(32)
				items = append(items, str(fn.Children[i]))
			case 1:
				fn.Children[i] = rlpList(str([]byte{1}), str(testrand.Bytes(5))) // an embedded node, written raw
				items = append(items, fn.Children[i])
			default:
				items = append(items, []byte{0x80})
			}
		}
		fn.Children[16] = val
		items = append(items, str(val))
		if have, want := fn.appendTo(nil), rlpList(items...); !bytes.Equal(have, want) {
			t.Errorf("full node with %d-byte value: have %x, want %x", len(val), have, want)
		}
	}
	// An extension to a hash and to an embedded node.
	key := hexToCompact(keybytesToHex(testrand.Bytes(3)))
	hash := testrand.Bytes(32)
	if have, want := (&extNodeEncoder{Key: key, Val: hash}).appendTo(nil), rlpList(str(key), str(hash)); !bytes.Equal(have, want) {
		t.Errorf("extension to a hash: have %x, want %x", have, want)
	}
	raw := rlpList(str([]byte{1}), str([]byte{2}))
	if have, want := (&extNodeEncoder{Key: key, Val: raw}).appendTo(nil), rlpList(str(key), raw); !bytes.Equal(have, want) {
		t.Errorf("extension to an embedded node: have %x, want %x", have, want)
	}
}
