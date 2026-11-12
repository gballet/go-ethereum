// Copyright 2014 The go-ethereum Authors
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
	"sync"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/internal/hashtable"
)

// A zkVM guest executes one block from a witness, through tries that open the
// same state several times (the state reader and the state writer each open
// the account trie and every storage trie they touch), so the nodes along a
// path are decoded once per trie: in the keeper's example block 66 of 164
// node decodes were repeats, each some 90,000 instructions. A node's hash
// names its content, so the guest keeps every decoded node by hash for the
// life of the process.
//
// A trie owns the nodes it resolved and writes to them: it stores the nodes
// it resolves into their parent's child slots, insert and delete rewrite a
// full node in place, and the committer rewrites the key of a short node it
// stores. So the cache hands out a copy: the node struct itself (one
// allocation; its children are hash references, copied by value) and the few
// small nodes embedded in it, copied in full.
var (
	decodedNodes   = hashtable.New[node](256)
	decodedNodesMu sync.Mutex
)

// resolveNode decodes a node blob the reader returned for hash once, and
// returns a copy the trie may write to.
func resolveNode(hash hashNode, blob []byte) (node, error) {
	key := common.BytesToHash(hash)
	decodedNodesMu.Lock()
	n, ok := decodedNodes.Get(key)
	decodedNodesMu.Unlock()
	// A reader reports a missing node with an empty blob, which decoding
	// turns into the error; the cache must not hide it.
	if !ok || len(blob) == 0 {
		var err error
		if n, err = decodeNodeUnsafe(hash, blob); err != nil {
			return nil, err
		}
		decodedNodesMu.Lock()
		decodedNodes.Put(key, n)
		decodedNodesMu.Unlock()
	}
	return copyDecoded(n), nil
}

// copyDecoded copies a freshly decoded node: the struct, and the embedded
// nodes it points to; hash references stay shared, they are never written.
func copyDecoded(n node) node {
	switch n := n.(type) {
	case *fullNode:
		cpy := newFullNode()
		*cpy = *n
		for i, child := range &cpy.Children {
			if embedded(child) {
				cpy.Children[i] = copyNode(child)
			}
		}
		return cpy
	case *shortNode:
		cpy := newShortNode()
		*cpy = *n
		if embedded(cpy.Val) {
			cpy.Val = copyNode(cpy.Val)
		}
		return cpy
	default:
		return n
	}
}

// embedded reports whether a child is a node embedded in its parent rather
// than a hash reference or a value.
func embedded(n node) bool {
	switch n.(type) {
	case *fullNode, *shortNode:
		return true
	}
	return false
}
