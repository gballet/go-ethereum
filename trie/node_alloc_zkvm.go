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

// A zkVM guest decodes a few hundred nodes and keeps them (its garbage
// collector is off); each allocation costs it some 4,000 instructions of
// bookkeeping and zeroing. The decoder's nodes are handed out of slabs
// instead: one allocation per slab, an index per node. A slab stays alive
// as long as one of its nodes does, which in a guest is the whole run.
//
// The slabs are shared by every trie. Handing a node out is guarded by
// slabsLock (node_alloc_lock_*.go): a mutex where this build runs on threads,
// nothing on wasm, where Go runs one goroutine at a time and switches only
// at blocking operations, of which the hand-out has none.
const slabSize = 256

var (
	fullNodes  []fullNode
	shortNodes []shortNode
	childRefss [][16]hashNode
)

func newFullNode() *fullNode {
	slabsLock()
	if len(fullNodes) == 0 {
		fullNodes = make([]fullNode, slabSize)
	}
	n := &fullNodes[0]
	fullNodes = fullNodes[1:]
	slabsUnlock()
	return n
}

func newShortNode() *shortNode {
	slabsLock()
	if len(shortNodes) == 0 {
		shortNodes = make([]shortNode, slabSize)
	}
	n := &shortNodes[0]
	shortNodes = shortNodes[1:]
	slabsUnlock()
	return n
}

func newChildRefs() *[16]hashNode {
	slabsLock()
	if len(childRefss) == 0 {
		childRefss = make([][16]hashNode, slabSize)
	}
	r := &childRefss[0]
	childRefss = childRefss[1:]
	slabsUnlock()
	return r
}
