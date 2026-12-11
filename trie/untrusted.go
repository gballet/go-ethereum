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
	"errors"
	"fmt"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/ethereum/go-ethereum/triedb/database"
)

// A trie normally reads its nodes from a database that this node wrote, and
// trusts their shape. The nodes of a witness come from elsewhere: all that is
// known of one is that it hashes to what refers to it. Such a node is
// checked when it is read from its database, as the execution specifications
// do for a stateless validation (EIP-8025): a node that no lookup, update or
// deletion comes to is never looked at.
//
// The checks are those of a trie whose keys are hashes, as the state tries
// are: a path ends 64 nibbles from the root, at a leaf. They are made on the
// encoding of a node, whether the trie then decodes it or walks it as it is
// (see Trie.Lookup).

// untrustedReader is the reader of an untrusted database: it returns the
// nodes that are well-formed where they are, and no others. A trie knows
// from it that the nodes it is given are not to be trusted for what a reader
// cannot check, see checkExtension.
type untrustedReader struct {
	database.NodeReader
}

// NewUntrustedReader returns a reader of the nodes that reader returns, for
// a database that does not vouch for them.
func NewUntrustedReader(reader database.NodeReader) database.NodeReader {
	return untrustedReader{reader}
}

func (r untrustedReader) Node(owner common.Hash, path []byte, hash common.Hash) ([]byte, error) {
	blob, err := r.NodeReader.Node(owner, path, hash)
	if err != nil || len(blob) == 0 {
		return blob, err
	}
	if err := checkRaw(blob, len(path), false, true); err != nil {
		return nil, err
	}
	return blob, nil
}

// stateKeyNibbles is the length of the path to a leaf of a state trie.
const stateKeyNibbles = 2 * common.HashLength

var (
	errShortHashedNode  = errors.New("trie node shorter than a hash is referred to by hash")
	errExtensionChild   = errors.New("child of an extension node is not a branch")
	errBranchValue      = errors.New("branch node of a state trie has a value")
	errBranchChildren   = errors.New("branch node has fewer than two children")
	errEmptyExtension   = errors.New("extension node has an empty path")
	errPathBeyondLeaves = errors.New("trie node below the length of a key")
	errShortNodeKey     = errors.New("invalid short node key")
	errLeafValue        = errors.New("invalid leaf node value")
)

// checkExtension checks, before the child of a short node is descended into,
// that it is a branch if the node is an extension. path is the path of the
// child.
//
// A child that the extension embeds was checked with it. One that it refers
// to by hash is not known until it is read, and nothing tells the reader
// what refers to the node it reads: the child is read here as well, for the
// number of its items alone.
func (t *Trie) checkExtension(n *shortNode, path []byte) error {
	if hasTerm(n.Key) {
		return nil
	}
	hash, ok := n.Val.(hashNode)
	if !ok {
		return nil
	}
	return t.checkBranch(hash, path)
}

// checkExtensionRaw is checkExtension for an extension node as it is
// encoded: child is the encoding of what it refers to.
func (t *Trie) checkExtensionRaw(child []byte, path []byte) error {
	if len(child) != 1+hashLen || child[0] != byte(0x80+hashLen) {
		return nil
	}
	return t.checkBranch(child[1:], path)
}

// checkBranch checks that the node with the given hash at path is a branch.
func (t *Trie) checkBranch(hash []byte, path []byte) error {
	blob, err := t.reader.Node(path, common.BytesToHash(hash))
	if err != nil {
		return err
	}
	elems, _, err := rlp.SplitList(blob)
	if err != nil {
		return err
	}
	if count, _ := rlp.CountValues(elems); count != 17 {
		return errExtensionChild
	}
	return nil
}

// checkRaw checks the encoding of a node that is depth nibbles from the
// root, and of the nodes embedded in it. The nodes it refers to by hash are
// checked when they are read.
//
// hashed tells that the node was read by its hash, and is not embedded in
// its parent; extension that its parent is an extension node, where that is
// known.
func checkRaw(blob []byte, depth int, extension, hashed bool) error {
	// Only the root is referred to by hash whatever its size: elsewhere a
	// node that is shorter than a hash is embedded in its parent.
	if hashed && depth > 0 && len(blob) < hashLen {
		return errShortHashedNode
	}
	elems, _, err := rlp.SplitList(blob)
	if err != nil {
		return err
	}
	// A short node is two items, a full node seventeen: whether a third
	// follows the second tells them apart (see decodeNode).
	kind, compact, rest, err := rlp.Split(elems)
	if err != nil {
		return err
	}
	second, err := rlpItemLen(rest)
	if err != nil {
		return err
	}
	if second != len(rest) {
		return checkRawFull(elems, depth)
	}
	if extension {
		return errExtensionChild
	}
	if kind == rlp.List {
		return errShortNodeKey
	}
	if len(compact) == 0 {
		return errEmptyExtension
	}
	var (
		flag    = compact[0] >> 4
		nibbles = 2*(len(compact)-1) + int(flag&1)
		child   = rest[0] // the first byte of the value, or of the child
	)
	if flag&2 != 0 {
		if depth+nibbles != stateKeyNibbles {
			return fmt.Errorf("leaf node ends %d nibbles from the root", depth+nibbles)
		}
		if child >= 0xc0 {
			return errLeafValue
		}
		return nil
	}
	if nibbles == 0 {
		return errEmptyExtension
	}
	if depth+nibbles >= stateKeyNibbles {
		return errPathBeyondLeaves
	}
	switch {
	case child == byte(0x80+hashLen):
		return nil // read, and checked, when a walk comes to it
	case child >= 0xc0 && child < byte(0xc0+hashLen-1):
		return checkRaw(rest, depth+nibbles, true, false)
	default:
		return errExtensionChild
	}
}

// checkRawFull is checkRaw for a full node: elems is its seventeen items.
func checkRawFull(elems []byte, depth int) error {
	if depth >= stateKeyNibbles {
		return errPathBeyondLeaves
	}
	var children, off int
	for range 16 {
		if off >= len(elems) {
			return errBranchChildren
		}
		switch kind := elems[off]; {
		case kind == 0x80:
			off++
			continue
		case kind == byte(0x80+hashLen):
			off += 1 + hashLen
		case kind >= 0xc0 && kind < byte(0xc0+hashLen-1):
			// An embedded node, which is shorter than a hash with its
			// header.
			end := off + 1 + int(kind-0xc0)
			if end > len(elems) {
				return rlp.ErrValueTooLarge
			}
			if err := checkRaw(elems[off:end], depth+1, false, false); err != nil {
				return err
			}
			off = end
		default:
			return fmt.Errorf("invalid child reference in a branch node: %#x", kind)
		}
		children++
	}
	// The value, which a trie whose keys all have one length has none of,
	// is the last item.
	if off != len(elems)-1 || elems[off] != 0x80 {
		return errBranchValue
	}
	if children < 2 {
		return errBranchChildren
	}
	return nil
}
