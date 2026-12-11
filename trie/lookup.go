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
	"encoding/binary"
	"fmt"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/rlp"
)

// Lookup returns the value for key, as Get does, without resolving the nodes
// along the key's path into the trie: the nodes the trie has not resolved are
// read through its reader and walked as RLP, following the one child the key
// selects. Where Get decodes every node on the path and keeps it, which pays
// off when the path is walked again, Lookup leaves the trie as it found it;
// it serves a trie that is only read, each key once (a state reader), on a
// machine where decoding a node costs more than the lookups that would reuse
// it (a zkVM). The nodes read are tracked for the witness as Get's are.
//
// The value bytes must not be modified by the caller. A missing key is no
// error; a corrupted trie is a MissingNodeError or a decode error.
func (t *Trie) Lookup(key []byte) ([]byte, error) {
	if t.committed {
		return nil, ErrCommitted
	}
	return t.lookup(t.root, keybytesToHex(key), 0)
}

// lookup walks the resolved nodes from n, then the raw ones.
func (t *Trie) lookup(n node, key []byte, pos int) ([]byte, error) {
	extension := false // the node walked last is one
	for {
		switch cur := n.(type) {
		case nil:
			return nil, nil
		case valueNode:
			return cur, nil
		case *shortNode:
			if !bytes.HasPrefix(key[pos:], cur.Key) {
				return nil, nil
			}
			pos += len(cur.Key)
			n, extension = cur.Val, true
		case *fullNode:
			n, extension = cur.Children[key[pos]], false
			pos++
		case hashNode:
			blob, err := t.readRaw(cur, key[:pos])
			if err != nil {
				return nil, err
			}
			return t.lookupRaw(blob, key, pos, extension)
		default:
			panic(fmt.Sprintf("%T: invalid node: %v", n, n))
		}
	}
}

// readRaw reads the node blob of hash at path through the reader and tracks
// it, as resolveAndTrack does, without decoding it.
func (t *Trie) readRaw(hash hashNode, path []byte) ([]byte, error) {
	blob, err := t.reader.Node(path, common.BytesToHash(hash))
	if err != nil {
		return nil, err
	}
	t.prevalueTracer.Put(path, blob)
	return blob, nil
}

// lookupRaw walks the key from the node blob at key[:pos], through the blobs
// the reader returns and the nodes embedded in them. The blob was read by its
// hash, which extension tells to be the child of an extension node.
//
// The nodes of an untrusted database are checked as the walk comes to them,
// for what checkLoaded checks of a node that the trie resolves.
func (t *Trie) lookupRaw(blob []byte, key []byte, pos int, extension bool) ([]byte, error) {
	hashed := true // blob was read by its hash, and is not embedded in its parent
	for {
		if t.untrusted && hashed && pos > 0 && len(blob) < hashLen {
			return nil, errShortHashedNode
		}
		elems, _, err := rlp.SplitList(blob)
		if err != nil {
			return nil, fmt.Errorf("invalid node at path %x: %v", key[:pos], err)
		}
		// A short node is two elements, a full node seventeen: whether a
		// third follows the second tells them apart (see decodeNode).
		kind, first, rest, err := rlp.Split(elems)
		if err != nil {
			return nil, fmt.Errorf("invalid node at path %x: %v", key[:pos], err)
		}
		second, err := rlpItemLen(rest)
		if err != nil {
			return nil, fmt.Errorf("invalid node at path %x: %v", key[:pos], err)
		}
		var child []byte // the encoding of the child the key selects
		if second == len(rest) {
			// Short node: its compact key must be a prefix of what is left of
			// the key (for a leaf, including the terminator).
			if kind == rlp.List {
				return nil, fmt.Errorf("invalid short node key at path %x", key[:pos])
			}
			if t.untrusted {
				if extension {
					return nil, errExtensionChild
				}
				if err := checkRawShort(first, pos); err != nil {
					return nil, err
				}
			}
			extension = true
			n, leaf, ok := matchCompact(first, key[pos:])
			if !ok {
				return nil, nil
			}
			pos += n
			if leaf {
				value, _, err := rlp.SplitString(rest)
				if err != nil {
					return nil, fmt.Errorf("invalid value at path %x: %v", key[:pos], err)
				}
				return value, nil
			}
			child = rest
		} else {
			// Full node: the child at the key's next nibble, or the value at
			// the end of the key (slot 16).
			if t.untrusted {
				if err := checkRawFull(elems, pos); err != nil {
					return nil, err
				}
			}
			extension = false
			// The children before it are skipped by an offset, not by
			// slicing: three words to bring up to date for each otherwise.
			i := int(key[pos])
			off := 0
			for range i {
				// A child is a hash more often than not, where the trie
				// is dense: nothing to work out the length of.
				if len(elems)-off > hashLen && elems[off] == byte(0x80+hashLen) {
					off += 1 + hashLen
					continue
				}
				n, err := rlpItemLen(elems[off:])
				if err != nil {
					return nil, fmt.Errorf("invalid full node at path %x: %v", key[:pos], err)
				}
				off += n
			}
			child = elems[off:]
			pos++
			if i == 16 {
				value, _, err := rlp.SplitString(child)
				if err != nil {
					return nil, fmt.Errorf("invalid value at path %x: %v", key[:pos], err)
				}
				if len(value) == 0 {
					return nil, nil
				}
				return value, nil
			}
		}
		if len(child) > hashLen && child[0] == byte(0x80+hashLen) {
			// A hash, as most children are: Split would say as much.
			if blob, err = t.readRaw(hashNode(child[1:1+hashLen]), key[:pos]); err != nil {
				return nil, err
			}
			hashed = true
			continue
		}
		kind, content, after, err := rlp.Split(child)
		if err != nil {
			return nil, fmt.Errorf("invalid child at path %x: %v", key[:pos], err)
		}
		switch {
		case kind == rlp.List:
			// An embedded node: walked in place.
			blob, hashed = child[:len(child)-len(after)], false
		case len(content) == 0:
			return nil, nil
		case len(content) == hashLen:
			if blob, err = t.readRaw(hashNode(content), key[:pos]); err != nil {
				return nil, err
			}
			hashed = true
		default:
			return nil, fmt.Errorf("invalid child reference at path %x: %d bytes", key[:pos], len(content))
		}
	}
}

// matchCompact reports whether the compact-encoded key of a short node is a
// prefix of the hex key, with the number of hex nibbles it covers (a leaf's
// terminator included) and whether the node is a leaf. It is compactToHex and
// a prefix comparison without the conversion.
func matchCompact(compact, key []byte) (n int, leaf, ok bool) {
	if len(compact) == 0 {
		return 0, false, false
	}
	flag := compact[0] >> 4
	odd, leaf := flag&1 == 1, flag&2 == 2
	n = (len(compact) - 1) * 2
	if odd {
		n++
	}
	if leaf {
		n++ // the terminator
	}
	if len(key) < n {
		return 0, leaf, false
	}
	i := 0
	if odd {
		if key[0] != compact[0]&0x0f {
			return 0, leaf, false
		}
		i = 1
	}
	// Four bytes of the compact key against eight nibbles of the key at a
	// time, which is most of a leaf's: the two nibbles of each byte two bytes
	// apart, as the nibbles are, and the key's nibbles joined in pairs.
	rest := compact[1:]
	for ; len(rest) >= 4; rest, i = rest[4:], i+8 {
		const even = 0x00ff00ff00ff00ff
		nibbles := binary.LittleEndian.Uint64(key[i : i+8])
		if nibbles&0xf0f0f0f0f0f0f0f0 != 0 {
			return 0, leaf, false // the terminator, which is no nibble
		}
		c := uint64(binary.LittleEndian.Uint32(rest))
		c = (c | c<<16) & 0x0000ffff0000ffff
		c = (c | c<<8) & even
		if (nibbles<<4|nibbles>>8)&even != c {
			return 0, leaf, false
		}
	}
	for _, b := range rest {
		if key[i] != b>>4 || key[i+1] != b&0x0f {
			return 0, leaf, false
		}
		i += 2
	}
	if leaf && key[i] != 16 {
		return 0, leaf, false
	}
	return n, leaf, true
}

// rlpItemLen returns the encoded length of the RLP item at the start of b,
// from its header alone (rlp.Split validates an item as it does; the walk
// only skips the children before the one it follows, which Split would cost
// it a call and a switch each).
func rlpItemLen(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, rlp.ErrValueTooLarge
	}
	var n int
	switch c := b[0]; {
	case c < 0x80:
		n = 1
	case c < 0xb8:
		n = 1 + int(c-0x80)
	case c < 0xc0:
		n = 1 + lenOfLen(b, int(c-0xb7))
	case c < 0xf8:
		n = 1 + int(c-0xc0)
	default:
		n = 1 + lenOfLen(b, int(c-0xf7))
	}
	if n > len(b) {
		return 0, rlp.ErrValueTooLarge
	}
	return n, nil
}

// lenOfLen returns the length of an item whose header holds its length in ll
// bytes after the first, plus those bytes; too long for b, it is len(b)+1.
func lenOfLen(b []byte, ll int) int {
	if len(b) < 1+ll {
		return len(b) + 1
	}
	var l int
	for _, d := range b[1 : 1+ll] {
		if l > len(b) {
			return len(b) + 1 // beyond any item of b, before the shift could wrap
		}
		l = l<<8 | int(d)
	}
	return ll + l
}
