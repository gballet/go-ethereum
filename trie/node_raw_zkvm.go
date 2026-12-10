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

// rawNode is what a full node read from the database remembers of its
// encoding, so as not to make it again from nothing.
//
// A block changes one child of nearly every full node it touches: the hash
// of the subtree that an account or a storage slot is in. Encoding the node
// to hash it writes out the fifteen other references as well, 650
// instructions of a zkVM guest for sixteen children, which are the bytes the
// node was decoded from. With those kept, the encoding is a copy of them with
// the hashes of the children that changed written over the ones they had: a
// copy, a walk to the child and 32 bytes.
//
// That holds as long as a child that changed was a hash and is one, which
// patchFullNode checks, and as long as changed has every child that is not
// the one of blob any more. The flags of a node are what its hash is cached
// in, and are set anew wherever a node changes: flags that are not derived
// from the node's own by childChanged have no blob, and the node is encoded
// from its children.
type rawNode struct {
	blob    []byte // the node's encoding, as it was read
	changed uint32 // bit i: child i has been replaced since
}

func rawOf(blob []byte) rawNode { return rawNode{blob: blob} }

// childChanged returns the flags of a full node of which child i has just
// been replaced: dirty, with no hash, and what it knows of its encoding.
func (f nodeFlag) childChanged(i byte) nodeFlag {
	raw := f.raw
	raw.changed |= 1 << i
	return nodeFlag{dirty: true, raw: raw}
}

// patchFullNode returns the encoding of n as the encoding it was read with,
// patched (see rawNode), or nil if n has to be encoded from its children: it
// was not read, or a child that changed was not a hash or is not one now. The
// encoding is in the hasher's buffer of this depth, as encodeFullNode's.
func (h *hasher) patchFullNode(n *fullNode) []byte {
	var (
		blob    = n.flags.raw.blob
		changed = n.flags.raw.changed
	)
	if len(blob) == 0 || changed>>16 != 0 {
		return nil
	}
	depth := h.depth
	if depth == len(h.bufs) {
		h.bufs = append(h.bufs, nil)
	}
	buf := append(h.bufs[depth][:0], blob...)
	h.bufs[depth] = buf
	// The hash of a child is the encoding of what is below it, in the
	// buffers of the depths below this one.
	h.depth++
	ok := h.patchChildren(n, buf, changed)
	h.depth--
	if !ok {
		return nil
	}
	return buf
}

// patchChildren writes the hashes of the children of n that changed over
// those they had in buf, the encoding n was read with. It reports whether
// each of them was a hash and is one.
func (h *hasher) patchChildren(n *fullNode, buf []byte, changed uint32) bool {
	// The children are after the header of the list, which is one byte for
	// a payload of up to 55 and otherwise one more than its length takes:
	// the node was decoded from this encoding, so it has one.
	off := 1
	if buf[0] > 0xf7 {
		off += int(buf[0] - 0xf7)
	}
	for i := 0; changed != 0; i, changed = i+1, changed>>1 {
		if off >= len(buf) {
			return false
		}
		kind := buf[off]
		if changed&1 == 0 {
			// The children before the one that changed, which are hashes
			// for the most part, empty slots or small nodes.
			switch {
			case kind == byte(0x80+hashLen):
				off += 1 + hashLen
			case kind == 0x80:
				off++
			case kind >= 0xc0 && kind < 0xf8:
				off += 1 + int(kind-0xc0)
			default:
				return false
			}
			continue
		}
		if kind != byte(0x80+hashLen) || len(buf)-off <= hashLen {
			return false
		}
		var hash []byte
		switch child := n.Children[i].(type) {
		case nil:
			return false
		case hashNode:
			hash = child
		default:
			hash = h.hash(child, false)
		}
		if len(hash) != hashLen {
			return false
		}
		copy(buf[off+1:], hash)
		off += 1 + hashLen
	}
	return true
}

// hashesInParallel is whether a trie with many changes is hashed by a
// goroutine for each child of its root. A zkVM guest has one thread: a
// goroutine is some thousand instructions that hash nothing. And a hasher
// that patches the encoding of a node goes on to its children itself, where
// the one that makes goroutines hands them to others that make none: it
// would make sixteen more at every node below that it cannot patch.
const hashesInParallel = false
