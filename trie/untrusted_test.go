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
// database, and that the check of a node as it is decoded and that of its
// encoding, which the raw lookup of a zkVM guest makes, agree.
func TestUntrustedNodes(t *testing.T) {
	// An embedded leaf, at the end of a path of 62 nibbles and one more for
	// its place in a branch: a nibble and a short value.
	embedded := func(nibbles int) rlp.RawValue {
		path := make([]byte, nibbles, nibbles+1)
		blob, err := rlp.EncodeToBytes([]any{hexToCompact(append(path, 16)), []byte{1}})
		if err != nil {
			t.Fatal(err)
		}
		return blob
	}
	twoHashes := map[int]any{3: untrustedHash, 9: untrustedHash}
	tests := []struct {
		name  string
		blob  []byte
		depth int
		ok    bool
	}{
		{"leaf at the root", untrustedShort(t, 64, true, untrustedValue), 0, true},
		{"leaf", untrustedShort(t, 60, true, untrustedValue), 4, true},
		{"leaf short of the key", untrustedShort(t, 59, true, untrustedValue), 4, false},
		{"leaf beyond the key", untrustedShort(t, 61, true, untrustedValue), 4, false},
		{"extension", untrustedShort(t, 3, false, untrustedHash), 4, true},
		{"extension to the last nibble", untrustedShort(t, 59, false, untrustedHash), 4, true},
		{"extension to the end of the key", untrustedShort(t, 60, false, untrustedHash), 4, false},
		{"extension without a path", untrustedShort(t, 0, false, untrustedHash), 4, false},
		{"branch", untrustedFull(t, twoHashes, nil), 4, true},
		{"branch at the last nibble", untrustedFull(t, twoHashes, nil), 63, true},
		{"branch below the keys", untrustedFull(t, twoHashes, nil), 64, false},
		{"branch with a value", untrustedFull(t, twoHashes, []byte{1}), 4, false},
		{"branch with one child", untrustedFull(t, map[int]any{3: untrustedHash}, nil), 4, false},
		{"branch without children", untrustedFull(t, nil, nil), 4, false},
		{"branch with an embedded leaf", untrustedFull(t, map[int]any{3: untrustedHash, 9: embedded(1)}, nil), 62, true},
	}
	for _, tt := range tests {
		node, err := decodeNode(crypto.Keccak256(tt.blob), tt.blob)
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		path := make([]byte, tt.depth)
		if err := checkLoaded(node, tt.blob, path); (err == nil) != tt.ok {
			t.Errorf("%s: decoded node: error %v, valid %t", tt.name, err, tt.ok)
		}
		elems, _, _ := rlp.SplitList(tt.blob)
		if _, isFull := node.(*fullNode); isFull {
			err = checkRawFull(elems, tt.depth)
		} else {
			_, compact, _, _ := rlp.Split(elems)
			err = checkRawShort(compact, tt.depth)
		}
		if (err == nil) != tt.ok {
			t.Errorf("%s: encoded node: error %v, valid %t", tt.name, err, tt.ok)
		}
	}
	// A node that is shorter than a hash is embedded in its parent: only the
	// root, which nothing embeds, is referred to by hash whatever its size.
	short := untrustedFull(t, map[int]any{3: embedded(1), 9: embedded(1)}, nil)
	node, err := decodeNode(crypto.Keccak256(short), short)
	if err != nil {
		t.Fatal(err)
	}
	if len(short) >= common.HashLength {
		t.Fatalf("node of %d bytes", len(short))
	}
	if err := checkNode(node, 62); err != nil {
		t.Errorf("short node: %v", err)
	}
	if err := checkLoaded(node, short, make([]byte, 62)); err != errShortHashedNode {
		t.Errorf("short node referred to by hash: %v", err)
	}
	if err := checkLoaded(node, short, nil); err == nil || err == errShortHashedNode {
		t.Errorf("short node as the root: %v", err)
	}
}

// untrustedDB is a node database that holds the nodes of a trie and says
// that they are not to be trusted.
type untrustedDB struct {
	*testDb
}

func (untrustedDB) Untrusted() bool { return true }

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
