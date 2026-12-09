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
	"math/rand"
	"slices"
	"testing"

	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/trie/trienode"
)

// TestHashOfReopenedTrie checks the hash of a trie that was read from the
// database and then changed, against the hash of a trie with the same content
// built from nothing. A zkVM guest encodes the full nodes of the first from
// the encodings they were read with (see rawNode), and those of the second
// from their children: the tries here have children that are hashes, small
// nodes and empty slots, and the changes replace them, add to them and remove
// them, with a hash taken between the changes as between the transactions of
// a block.
func TestHashOfReopenedTrie(t *testing.T) {
	for _, scheme := range []string{rawdb.HashScheme, rawdb.PathScheme} {
		prng := rand.New(rand.NewSource(7))
		for round := range 60 {
			testHashOfReopenedTrie(t, scheme, prng, []int{2, 3, 32}[round%3])
		}
	}
}

func testHashOfReopenedTrie(t *testing.T, scheme string, prng *rand.Rand, keyLen int) {
	var (
		db      = newTestDatabase(rawdb.NewMemoryDatabase(), scheme)
		tr      = NewEmpty(db)
		content = make(map[string][]byte)
		keys    []string
	)
	newKey := func() []byte {
		key := make([]byte, keyLen)
		prng.Read(key)
		if keyLen < 32 {
			key[0] &= 0x3f // short keys that share their first nibbles
		}
		return key
	}
	newValue := func() []byte {
		val := make([]byte, 1+prng.Intn(60)) // under and over the 32 bytes that embed a leaf
		prng.Read(val)
		val[0] |= 1
		return val
	}
	set := func(tr *Trie, key, val []byte) {
		if _, ok := content[string(key)]; !ok {
			keys = append(keys, string(key))
		}
		content[string(key)] = val
		tr.MustUpdate(key, val)
	}
	for range 1 + prng.Intn(600) {
		set(tr, newKey(), newValue())
	}
	root, nodes := tr.Commit(false)
	if nodes != nil {
		db.Update(root, types.EmptyRootHash, trienode.NewWithNodeSet(nodes))
		db.Commit(root)
	}
	reopened, err := New(TrieID(root), db)
	if err != nil {
		t.Fatal(err)
	}
	for step := range 5 {
		for range 1 + prng.Intn(40) {
			switch op := prng.Intn(5); {
			case op == 0 || len(keys) == 0:
				set(reopened, newKey(), newValue())
			case op == 1:
				set(reopened, []byte(keys[prng.Intn(len(keys))]), newValue())
			case op == 2:
				i := prng.Intn(len(keys))
				reopened.MustDelete([]byte(keys[i]))
				delete(content, keys[i])
				keys = slices.Delete(keys, i, i+1)
			case op == 3:
				reopened.MustGet([]byte(keys[prng.Intn(len(keys))]))
			default:
				reopened.MustGet(newKey())
			}
		}
		scratch := NewEmpty(newTestDatabase(rawdb.NewMemoryDatabase(), scheme))
		for _, key := range keys {
			scratch.MustUpdate([]byte(key), content[key])
		}
		if have, want := reopened.Hash(), scratch.Hash(); have != want {
			t.Fatalf("%s, %d-byte keys, step %d: %d entries hash to %x, want %x", scheme, keyLen, step, len(keys), have, want)
		}
	}
}
