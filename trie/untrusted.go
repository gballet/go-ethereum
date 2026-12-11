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
)

// A trie normally reads its nodes from a database that this node wrote, and
// trusts their shape. The nodes of a witness come from elsewhere: all that is
// known of one is that it hashes to what refers to it. A trie that is given
// such nodes checks each one when it reaches it, as the execution
// specifications do for a stateless validation (EIP-8025): a node that no
// lookup, update or deletion comes to is never looked at.
//
// The checks are those of a trie whose keys are hashes, as the state tries
// are: a path ends 64 nibbles from the root, at a leaf.

// untrustedStore is a node database whose nodes are to be checked.
type untrustedStore interface {
	Untrusted() bool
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
)

// checkLoaded checks a node that was loaded from an untrusted database for
// the given path: the node itself and the nodes embedded in it.
func checkLoaded(n node, blob []byte, path []byte) error {
	// Only the root is referred to by hash whatever its size: elsewhere a
	// node that is shorter than a hash is embedded in its parent.
	if len(path) > 0 && len(blob) < common.HashLength {
		return errShortHashedNode
	}
	return checkNode(n, len(path))
}

// checkNode checks a node that is depth nibbles from the root, and the nodes
// embedded in it. The nodes it refers to by hash are checked when they are
// loaded.
func checkNode(n node, depth int) error {
	switch n := n.(type) {
	case *fullNode:
		if depth >= stateKeyNibbles {
			return errPathBeyondLeaves
		}
		if n.Children[16] != nil {
			return errBranchValue
		}
		children := 0
		for _, child := range n.Children[:16] {
			if child == nil {
				continue
			}
			children++
			if _, ok := child.(hashNode); ok {
				continue
			}
			if err := checkNode(child, depth+1); err != nil {
				return err
			}
		}
		if children < 2 {
			return errBranchChildren
		}
		return nil

	case *shortNode:
		if hasTerm(n.Key) {
			if depth+len(n.Key)-1 != stateKeyNibbles {
				return fmt.Errorf("leaf node ends %d nibbles from the root", depth+len(n.Key)-1)
			}
			return nil
		}
		if len(n.Key) == 0 {
			return errEmptyExtension
		}
		if depth+len(n.Key) >= stateKeyNibbles {
			return errPathBeyondLeaves
		}
		switch child := n.Val.(type) {
		case hashNode:
			return nil // checked before it is descended into, see checkExtension
		case *fullNode:
			return checkNode(child, depth+len(n.Key))
		default:
			return errExtensionChild
		}

	default:
		return fmt.Errorf("unexpected trie node %T", n)
	}
}

// checkExtension checks, before the child of a short node is descended into,
// that it is a branch if the node is an extension. path is the path of the
// child.
//
// A child that the extension embeds was checked with it, and one that it
// refers to by hash is not known until it is loaded, where nothing tells what
// refers to it. It is read here, for the number of its items alone.
func (t *Trie) checkExtension(n *shortNode, path []byte) error {
	if hasTerm(n.Key) {
		return nil
	}
	hash, ok := n.Val.(hashNode)
	if !ok {
		return nil
	}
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

// checkRawShort is checkNode for a short node that is depth nibbles from the
// root, as it is encoded: from its compact key. Its child is for the walk
// that follows it to check.
func checkRawShort(compact []byte, depth int) error {
	if len(compact) == 0 {
		return errEmptyExtension
	}
	var (
		flag    = compact[0] >> 4
		nibbles = 2*(len(compact)-1) + int(flag&1)
	)
	if flag&2 != 0 {
		if depth+nibbles != stateKeyNibbles {
			return fmt.Errorf("leaf node ends %d nibbles from the root", depth+nibbles)
		}
		return nil
	}
	if nibbles == 0 {
		return errEmptyExtension
	}
	if depth+nibbles >= stateKeyNibbles {
		return errPathBeyondLeaves
	}
	return nil
}

// checkRawFull is checkNode for a full node that is depth nibbles from the
// root, as it is encoded: elems is its seventeen items. The nodes embedded in
// it are for the walk that comes to them to check, but for their size.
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
			off += 1 + int(kind-0xc0)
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
