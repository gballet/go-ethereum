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

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/ethereum/go-ethereum/trie/trienode"
	"github.com/ethereum/go-ethereum/triedb/database"
)

// The nodes below are what a witness could hold of a state trie. A hash
// stands for a child that is referred to by hash, whatever it is.
var (
	untrustedHash  = bytes.Repeat([]byte{0xaa}, common.HashLength)
	untrustedValue = bytes.Repeat([]byte{0xbb}, 40)
)

// untrustedShort encodes a short node whose path is the given number of
// nibbles: a leaf with a value, or an extension to child.
func untrustedShort(t *testing.T, nibbles int, leaf bool, child any) []byte {
	t.Helper()
	path := make([]byte, nibbles, nibbles+1)
	for i := range path {
		path[i] = byte(i % 16)
	}
	if leaf {
		path = append(path, 16)
	}
	blob, err := rlp.EncodeToBytes([]any{hexToCompact(path), child})
	if err != nil {
		t.Fatal(err)
	}
	return blob
}

// untrustedFull encodes a full node with the given children, at the nibbles
// that index them, and value.
func untrustedFull(t *testing.T, children map[int]any, value []byte) []byte {
	t.Helper()
	items := make([]any, 17)
	for i := range items {
		items[i] = []byte{}
	}
	for i, child := range children {
		items[i] = child
	}
	items[16] = value
	blob, err := rlp.EncodeToBytes(items)
	if err != nil {
		t.Fatal(err)
	}
	return blob
}

// TestUntrustedNodes checks what is accepted of a node of an untrusted
// database.
func TestUntrustedNodes(t *testing.T) {
	// A leaf to embed: a path of the given number of nibbles and a value of
	// the given size.
	embedded := func(nibbles, size int) rlp.RawValue {
		path := make([]byte, nibbles, nibbles+1)
		blob, err := rlp.EncodeToBytes([]any{hexToCompact(append(path, 16)), bytes.Repeat([]byte{1}, size)})
		if err != nil {
			t.Fatal(err)
		}
		return blob
	}
	var (
		twoHashes = map[int]any{3: untrustedHash, 9: untrustedHash}
		// A branch that is 61 nibbles from the root, to embed: two leaves.
		small = rlp.RawValue(untrustedFull(t, map[int]any{3: embedded(2, 2), 9: embedded(2, 2)}, nil))
	)
	tests := []struct {
		name      string
		blob      []byte
		depth     int
		extension bool  // the node is the child of an extension node
		ok        bool  // the node is valid
		err       error // what is wrong with it, where that is one of the errors
	}{
		{"leaf at the root", untrustedShort(t, 64, true, untrustedValue), 0, false, true, nil},
		{"leaf", untrustedShort(t, 60, true, untrustedValue), 4, false, true, nil},
		{"leaf short of the key", untrustedShort(t, 59, true, untrustedValue), 4, false, false, nil},
		{"leaf beyond the key", untrustedShort(t, 61, true, untrustedValue), 4, false, false, nil},
		{"leaf with a list for a value", untrustedShort(t, 60, true, []any{untrustedValue}), 4, false, false, errLeafValue},
		{"leaf under an extension", untrustedShort(t, 60, true, untrustedValue), 4, true, false, errExtensionChild},
		{"extension", untrustedShort(t, 3, false, untrustedHash), 4, false, true, nil},
		{"extension to the last nibble", untrustedShort(t, 59, false, untrustedHash), 4, false, true, nil},
		{"extension to the end of the key", untrustedShort(t, 60, false, untrustedHash), 4, false, false, errPathBeyondLeaves},
		{"extension without a path", untrustedShort(t, 0, false, untrustedHash), 4, false, false, errEmptyExtension},
		{"extension to nothing", untrustedShort(t, 59, false, []byte{}), 4, false, false, errExtensionChild},
		{"extension under an extension", untrustedShort(t, 3, false, untrustedHash), 4, true, false, errExtensionChild},
		{"extension to an embedded branch", untrustedShort(t, 5, false, small), 56, false, true, nil},
		{"extension to a misplaced embedded branch", untrustedShort(t, 5, false, small), 55, false, false, nil},
		{"extension to an embedded leaf", untrustedShort(t, 5, false, embedded(3, 24)), 56, false, false, errExtensionChild},
		{"branch", untrustedFull(t, twoHashes, nil), 4, false, true, nil},
		{"branch under an extension", untrustedFull(t, twoHashes, nil), 4, true, true, nil},
		{"branch at the last nibble", untrustedFull(t, twoHashes, nil), 63, false, true, nil},
		{"branch below the keys", untrustedFull(t, twoHashes, nil), 64, false, false, errPathBeyondLeaves},
		{"branch with a value", untrustedFull(t, twoHashes, []byte{1}), 4, false, false, errBranchValue},
		{"branch with one child", untrustedFull(t, map[int]any{3: untrustedHash}, nil), 4, false, false, errBranchChildren},
		{"branch without children", untrustedFull(t, nil, nil), 4, false, false, errBranchChildren},
		{"branch with an embedded leaf", untrustedFull(t, map[int]any{3: untrustedHash, 9: embedded(1, 1)}, nil), 62, false, true, nil},
		{"branch with a misplaced embedded leaf", untrustedFull(t, map[int]any{3: untrustedHash, 9: embedded(1, 1)}, nil), 61, false, false, nil},
		{"branch with an embedded extension", untrustedFull(t, map[int]any{3: untrustedHash, 9: rlp.RawValue(untrustedShort(t, 1, false, []byte{1}))}, nil), 4, false, false, errExtensionChild},
	}
	for _, tt := range tests {
		// The size of a node is not what these are about.
		err := checkRaw(tt.blob, tt.depth, tt.extension, len(tt.blob) >= common.HashLength)
		if (err == nil) != tt.ok || (tt.err != nil && err != tt.err) {
			t.Errorf("%s: error %v, valid %t, want error %v", tt.name, err, tt.ok, tt.err)
		}
		// What is valid is a node to the decoder as well.
		if _, err := decodeNode(crypto.Keccak256(tt.blob), tt.blob); tt.ok && err != nil {
			t.Errorf("%s: %v", tt.name, err)
		}
	}
	// A node that is shorter than a hash is embedded in its parent: only the
	// root, which nothing embeds, is referred to by hash whatever its size.
	if len(small) >= common.HashLength {
		t.Fatalf("node of %d bytes", len(small))
	}
	if err := checkRaw(small, 61, false, false); err != nil {
		t.Errorf("embedded node: %v", err)
	}
	if err := checkRaw(small, 61, false, true); err != errShortHashedNode {
		t.Errorf("short node referred to by hash: %v", err)
	}
	if err := checkRaw(small, 0, false, true); err == nil || err == errShortHashedNode {
		t.Errorf("short node as the root: %v", err)
	}
}

// untrustedDB is a node database that holds the nodes of a trie and does
// not vouch for them.
type untrustedDB struct {
	*testDb
}

func (db untrustedDB) NodeReader(root common.Hash) (database.NodeReader, error) {
	reader, err := db.testDb.NodeReader(root)
	if err != nil {
		return nil, err
	}
	return NewUntrustedReader(reader), nil
}

// TestUntrustedTrie checks that a trie on an untrusted database reads and
// writes a well-formed trie as any other does, and that it does not let an
// extension node lead to anything but a branch.
func TestUntrustedTrie(t *testing.T) {
	db := newTestDatabase(rawdb.NewMemoryDatabase(), rawdb.HashScheme)
	tr := NewEmpty(db)
	var keys [][]byte
	for i := range 300 {
		key := crypto.Keccak256([]byte{byte(i), byte(i >> 8)})
		keys = append(keys, key)
		tr.MustUpdate(key, bytes.Repeat([]byte{byte(i)}, 40))
	}
	root, nodes := tr.Commit(false)
	if err := db.Update(root, types.EmptyRootHash, trienode.NewWithNodeSet(nodes)); err != nil {
		t.Fatal(err)
	}
	open := func() *Trie {
		tr, err := New(TrieID(root), untrustedDB{db})
		if err != nil {
			t.Fatal(err)
		}
		if !tr.untrusted {
			t.Fatal("the trie trusts an untrusted database")
		}
		return tr
	}
	tr = open()
	for i, key := range keys {
		value, err := tr.Get(key)
		if err != nil || !bytes.Equal(value, bytes.Repeat([]byte{byte(i)}, 40)) {
			t.Fatalf("key %d: value %x, error %v", i, value, err)
		}
		if value, err = tr.Lookup(key); err != nil || !bytes.Equal(value, bytes.Repeat([]byte{byte(i)}, 40)) {
			t.Fatalf("key %d, raw: value %x, error %v", i, value, err)
		}
	}
	tr = open()
	for i, key := range keys {
		var err error
		if i%2 == 0 {
			err = tr.Delete(key)
		} else {
			err = tr.Update(key, []byte{1})
		}
		if err != nil {
			t.Fatalf("key %d: %v", i, err)
		}
	}
	// An extension node that leads to a leaf: the leaf is well-formed where
	// it is, and the trie must not go through.
	key := keybytesToHex(keys[0])
	leaf := nodeToBytes(&shortNode{Key: hexToCompact(key[8:]), Val: valueNode(untrustedValue)})
	leafHash := crypto.Keccak256(leaf)
	nodeset := trienode.NewNodeSet(common.Hash{})
	nodeset.AddNode(key[:8], trienode.NewNodeWithPrev(common.BytesToHash(leafHash), leaf, nil))
	extension := nodeToBytes(&shortNode{Key: hexToCompact(key[:8]), Val: hashNode(leafHash)})
	extHash := common.BytesToHash(crypto.Keccak256(extension))
	nodeset.AddNode(nil, trienode.NewNodeWithPrev(extHash, extension, nil))
	if err := db.Update(extHash, types.EmptyRootHash, trienode.NewWithNodeSet(nodeset)); err != nil {
		t.Fatal(err)
	}
	for name, read := range map[string]func(*Trie) ([]byte, error){
		"get":    func(tr *Trie) ([]byte, error) { return tr.Get(keys[0]) },
		"lookup": func(tr *Trie) ([]byte, error) { return tr.Lookup(keys[0]) },
		"update": func(tr *Trie) ([]byte, error) { return nil, tr.Update(keys[0], []byte{1}) },
		"delete": func(tr *Trie) ([]byte, error) { return nil, tr.Delete(keys[0]) },
	} {
		tr, err := New(TrieID(extHash), untrustedDB{db})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := read(tr); err != errExtensionChild {
			t.Errorf("%s through an extension to a leaf: error %v", name, err)
		}
		// A trie that trusts its nodes reads the value.
		if tr, err = New(TrieID(extHash), db); err != nil {
			t.Fatal(err)
		}
		if _, err := read(tr); err != nil {
			t.Errorf("%s through an extension to a leaf, trusted: error %v", name, err)
		}
	}
}
