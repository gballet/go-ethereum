// Copyright 2016 The go-ethereum Authors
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
	"fmt"
	"slices"
	"sync"

	"github.com/ethereum/go-ethereum/crypto"
)

// hasher is a type used for the trie Hash operation. A hasher has some
// internal preallocated temp space
type hasher struct {
	sha      crypto.KeccakState
	tmp      []byte   // the last node encoded, by the encoders of node_enc.go
	bufs     [][]byte // encodeFullNode's buffer at each recursion depth
	depth    int      // how many encodeFullNode calls are in progress
	hashes   []byte   // room for the hashes hashData returns, 32 bytes each
	parallel bool     // Whether to use parallel threads when hashing
}

// hasherPool holds pureHashers
var hasherPool = sync.Pool{
	New: func() any {
		return &hasher{
			tmp: make([]byte, 0, 550), // cap is as large as a full fullNode.
			sha: crypto.NewKeccakState(),
		}
	},
}

func newHasher(parallel bool) *hasher {
	h := hasherPool.Get().(*hasher)
	h.parallel = parallel
	return h
}

func returnHasherToPool(h *hasher) {
	hasherPool.Put(h)
}

// hash collapses a node down into a hash node.
func (h *hasher) hash(n node, force bool) []byte {
	// Return the cached hash if it's available
	if hash, _ := n.cache(); hash != nil {
		return hash
	}
	// Trie not processed yet, walk the children
	switch n := n.(type) {
	case *shortNode:
		enc := h.encodeShortNode(n)
		if len(enc) < 32 && !force {
			// Nodes smaller than 32 bytes are embedded directly in their parent.
			// In such cases, return the raw encoded blob instead of the node hash.
			// It's essential to deep-copy the node blob, as the underlying buffer
			// of enc will be reused later.
			buf := make([]byte, len(enc))
			copy(buf, enc)
			return buf
		}
		hash := h.hashData(enc)
		n.flags.hash = hash
		return hash

	case *fullNode:
		enc := h.encodeFullNode(n)
		if len(enc) < 32 && !force {
			// Nodes smaller than 32 bytes are embedded directly in their parent.
			// In such cases, return the raw encoded blob instead of the node hash.
			// It's essential to deep-copy the node blob, as the underlying buffer
			// of enc will be reused later.
			buf := make([]byte, len(enc))
			copy(buf, enc)
			return buf
		}
		hash := h.hashData(enc)
		n.flags.hash = hash
		return hash

	case hashNode:
		// hash nodes don't have children, so they're left as were
		return n

	default:
		panic(fmt.Errorf("unexpected node type, %T", n))
	}
}

// encodeShortNode encodes the provided shortNode into the bytes. Notably, the
// return slice must be deep-copied explicitly, otherwise the underlying slice
// will be reused later.
func (h *hasher) encodeShortNode(n *shortNode) []byte {
	// Encode leaf node
	if hasTerm(n.Key) {
		var ln leafNodeEncoder
		ln.Key = hexToCompact(n.Key)
		ln.Val = n.Val.(valueNode)
		h.tmp = ln.appendTo(h.tmp[:0])
		return h.tmp
	}
	// Encode extension node
	var en extNodeEncoder
	en.Key = hexToCompact(n.Key)
	en.Val = h.hash(n.Val, false)
	h.tmp = en.appendTo(h.tmp[:0])
	return h.tmp
}

// encodeFullNode encodes the provided fullNode into the bytes. Notably, the
// return slice must be deep-copied explicitly, otherwise the underlying slice
// will be reused later.
func (h *hasher) encodeFullNode(n *fullNode) []byte {
	if enc := h.patchFullNode(n); enc != nil {
		return enc
	}
	if h.parallel {
		return h.encodeFullNodeParallel(n)
	}
	// The encoding is written straight into a buffer: the payload first, at
	// an offset leaving room for the longest list header it could need, then
	// the header before it, once the payload's size is known. A child that is
	// a hash already, which most are, is copied without the call that would
	// find that out; one that is not is hashed on the way, which encodes it
	// through this same function, so each depth of the recursion writes a
	// buffer of its own.
	var value []byte
	if n.Children[16] != nil {
		value = n.Children[16].(valueNode)
	}
	most := 16*(1+hashLen) + stringSize(value) // the longest payload possible
	room := listHeaderSize(most)
	depth := h.depth
	if depth == len(h.bufs) {
		h.bufs = append(h.bufs, nil)
	}
	buf := slices.Grow(h.bufs[depth][:0], room+most)[:room+most]
	h.bufs[depth] = buf
	h.depth++
	p := room
	for i := 0; i < 16; i++ {
		switch child := n.Children[i].(type) {
		case nil:
			buf[p] = 0x80
			p++
		case hashNode:
			buf[p] = byte(0x80 + hashLen)
			p += 1 + copy(buf[p+1:], child)
		default:
			// A hash, or the encoding of a node small enough to embed.
			enc := h.hash(child, false)
			if len(enc) == hashLen {
				buf[p] = byte(0x80 + hashLen)
				p += 1 + copy(buf[p+1:], enc)
			} else {
				p += copy(buf[p:], enc)
			}
		}
	}
	p += putString(buf[p:], value)
	payload := p - room
	start := room - listHeaderSize(payload)
	putListHeader(buf[start:room], payload)
	h.depth--
	return buf[start:p]
}

// encodeFullNodeParallel is encodeFullNode with the children hashed on
// goroutines of their own.
func (h *hasher) encodeFullNodeParallel(n *fullNode) []byte {
	fn := new(fullnodeEncoder)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		if n.Children[i] == nil {
			continue
		}
		wg.Add(1)
		go func(i int) {
			defer wg.Done()

			h := newHasher(false)
			fn.Children[i] = h.hash(n.Children[i], false)
			returnHasherToPool(h)
		}(i)
	}
	wg.Wait()
	if n.Children[16] != nil {
		fn.Children[16] = n.Children[16].(valueNode)
	}
	h.tmp = fn.appendTo(h.tmp[:0])
	return h.tmp
}

// hashData hashes the provided data. It is safe to modify the returned slice after
// the function returns.
func (h *hasher) hashData(data []byte) []byte {
	// The hashes are cut from one allocation at a time: a node's hash
	// outlives the hasher, and each would otherwise be an allocation.
	if len(h.hashes) < 32 {
		h.hashes = make([]byte, 32*32)
	}
	n := h.hashes[:32:32]
	h.hashes = h.hashes[32:]
	crypto.HashDataTo(h.sha, n, data)
	return n
}

// hashDataTo hashes the provided data to the given destination buffer. The caller
// must ensure that the dst buffer is of appropriate size.
func (h *hasher) hashDataTo(dst, data []byte) {
	crypto.HashDataTo(h.sha, dst, data)
}

// proofHash is used to construct trie proofs, returning the rlp-encoded node blobs.
// Note, only resolved node (shortNode or fullNode) is expected for proofing.
//
// It is safe to modify the returned slice after the function returns.
func (h *hasher) proofHash(original node) []byte {
	switch n := original.(type) {
	case *shortNode:
		return bytes.Clone(h.encodeShortNode(n))
	case *fullNode:
		return bytes.Clone(h.encodeFullNode(n))
	default:
		panic(fmt.Errorf("unexpected node type, %T", original))
	}
}
