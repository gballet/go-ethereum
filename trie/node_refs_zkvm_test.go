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

//go:build zkvm

package trie

import (
	"bytes"
	"testing"
)

// The hand-built interface must behave as a boxed hashNode: the type switch
// recognises it, the bytes are the cell's, and the cells are independent.
func TestBoxedHashNode(t *testing.T) {
	var refs childRefs
	a := bytes.Repeat([]byte{0xaa}, 32)
	b := bytes.Repeat([]byte{0xbb}, 32)
	na, nb := refs.ref(3, a), refs.ref(7, b)
	for i, c := range []struct {
		n    node
		want []byte
	}{{na, a}, {nb, b}} {
		hn, ok := c.n.(hashNode)
		if !ok {
			t.Fatalf("ref %d: not a hashNode: %T", i, c.n)
		}
		if !bytes.Equal(hn, c.want) {
			t.Fatalf("ref %d: have %x, want %x", i, hn, c.want)
		}
	}
	if hash, dirty := na.cache(); hash != nil || !dirty {
		t.Fatal("a hashNode reports no cached hash and dirty")
	}
	if na == nil || nb == nil {
		t.Fatal("boxed references compare equal to nil")
	}
}
