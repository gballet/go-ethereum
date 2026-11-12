// Copyright 2024 The go-ethereum Authors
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

package stateless

import (
	"errors"
	"unsafe"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethdb"
	"github.com/ethereum/go-ethereum/internal/hashtable"
)

// errNotFound is returned for a trie node the witness does not hold.
var errNotFound = errors.New("not found")

// MakeHashDB imports tries, codes and block hashes from a witness into a new
// hash-based memory db. We could eventually rewrite this into a pathdb, but
// simple is better for now.
//
// Note, this hashdb approach is quite strictly self-validating:
//   - Headers are persisted keyed by hash, so blockhash will error on junk
//   - Codes are persisted keyed by hash, so bytecode lookup will error on junk
//   - Trie nodes are persisted keyed by hash, so trie expansion will error on junk
//
// Acceleration structures built would need to explicitly validate the witness.
func (w *Witness) MakeHashDB() ethdb.Database {
	db := newHashDB(w.Headers, len(w.State))
	for code := range w.Codes {
		db.addCode(bytesOf(code))
	}
	for node := range w.State {
		db.addNode(bytesOf(node))
	}
	return db
}

// MakeHashDB imports the tries, codes and block hashes of the external witness
// into a new hash-based memory db, as Witness.MakeHashDB does, straight from
// the decoded slices: a verifier has no use for the sets a Witness keeps.
func (w *ExtWitness) MakeHashDB() ethdb.Database {
	db := newHashDB(w.Headers, len(w.State))
	for _, code := range w.Codes {
		db.addCode(code)
	}
	for _, node := range w.State {
		db.addNode(node)
	}
	return db
}

// Root returns the state root the witness starts from: that of its first
// header. The headers must be sorted, newest first (see FromExtWitness).
func (w *ExtWitness) Root() common.Hash {
	return w.Headers[0].Root
}

// newHashDB returns a hash db holding the headers, ready for the codes and
// nodes.
func newHashDB(headers []*types.Header, nodes int) *hashDB {
	db := &hashDB{
		Database: rawdb.NewMemoryDatabase(),
		nodes:    hashtable.New[[]byte](nodes),
		hasher:   crypto.NewKeccakState(),
	}
	// Inject all the "block hashes" (i.e. headers) into the ephemeral database
	for _, header := range headers {
		rawdb.WriteHeader(db, header)
	}
	return db
}

// addCode stores a bytecode under its hash.
func (db *hashDB) addCode(blob []byte) {
	rawdb.WriteCode(db, db.hash(blob), blob)
}

// addNode stores a trie node under its hash, without copying it.
func (db *hashDB) addNode(blob []byte) {
	db.nodes.Put(db.hash(blob), blob)
}

func (db *hashDB) hash(blob []byte) common.Hash {
	db.hasher.Reset()
	db.hasher.Write(blob)
	db.hasher.Read(db.digest[:])
	return db.digest
}

// bytesOf views a witness string as bytes without copying: the witness is
// immutable, and neither the hasher, the code store (which copies) nor the
// trie (which only reads a node blob) writes to them.
func bytesOf(s string) []byte {
	return unsafe.Slice(unsafe.StringData(s), len(s))
}

// hashDB is the database behind a stateless execution. The trie nodes, which
// the execution reads by hash many times over, live in a table keyed by hash
// and are handed out without copying (the witness is immutable, and the trie
// never writes to a node blob); everything else (headers, code) lives in the
// memory database it embeds. A trie-node key is a bare 32-byte hash, which
// no other key is.
type hashDB struct {
	ethdb.Database
	nodes  *hashtable.Table[[]byte]
	hasher crypto.KeccakState
	digest common.Hash // the hasher reads into it: a local would escape to the heap
}

// LegacyTrieNode implements rawdb.LegacyTrieNodeReader.
func (db *hashDB) LegacyTrieNode(hash common.Hash) []byte {
	blob, _ := db.nodes.Get(hash)
	return blob
}

func (db *hashDB) Has(key []byte) (bool, error) {
	if len(key) == common.HashLength {
		_, ok := db.nodes.Get(common.Hash(key))
		return ok, nil
	}
	return db.Database.Has(key)
}

func (db *hashDB) Get(key []byte) ([]byte, error) {
	if len(key) == common.HashLength {
		if blob, ok := db.nodes.Get(common.Hash(key)); ok {
			return blob, nil
		}
		return nil, errNotFound
	}
	return db.Database.Get(key)
}

func (db *hashDB) Put(key []byte, value []byte) error {
	if len(key) == common.HashLength {
		db.nodes.Put(common.Hash(key), common.CopyBytes(value))
		return nil
	}
	return db.Database.Put(key, value)
}

func (db *hashDB) Delete(key []byte) error {
	if len(key) == common.HashLength {
		db.nodes.Delete(common.Hash(key))
		return nil
	}
	return db.Database.Delete(key)
}
