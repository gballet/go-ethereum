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
	"fmt"
	"math/rand"
	"testing"

	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/ethereum/go-ethereum/trie/trienode"
)

// TestLookup checks Lookup against Get on random tries: keys that share long
// prefixes (so that the paths run through extension and branch nodes), short
// values (embedded leaves) and long ones (hashed), present keys and absent
// ones that diverge at every depth, on fresh tries and on tries that Get has
// partly resolved; and that Lookup leaves the trie unresolved.
func TestLookup(t *testing.T) {
	for _, scheme := range []string{rawdb.HashScheme, rawdb.PathScheme} {
		testLookup(t, scheme)
	}
}

func testLookup(t *testing.T, scheme string) {
	prng := rand.New(rand.NewSource(42))
	db := newTestDatabase(rawdb.NewMemoryDatabase(), scheme)
	tr := NewEmpty(db)
	var keys [][]byte
	for i := 0; i < 500; i++ {
		key := make([]byte, 4+prng.Intn(4))
		prng.Read(key)
		if i%3 == 0 && len(keys) > 0 {
			// Share a prefix with an earlier key.
			copy(key, keys[prng.Intn(len(keys))][:3])
		}
		val := make([]byte, 1+prng.Intn(60)) // under and over the 32 bytes that embed a leaf
		prng.Read(val)
		if val[0] == 0 {
			val[0] = 1
		}
		tr.MustUpdate(key, val)
		keys = append(keys, key)
	}
	root, nodes := tr.Commit(false)
	db.Update(root, types.EmptyRootHash, trienode.NewWithNodeSet(nodes))
	db.Commit(root)

	// Keys to look up: every inserted key, and absent keys that diverge from
	// inserted ones after 0..n bytes.
	var probes [][]byte
	for _, key := range keys {
		probes = append(probes, key)
		for cut := 0; cut <= len(key); cut++ {
			absent := append(append([]byte{}, key[:cut]...), byte(prng.Intn(256)))
			probes = append(probes, absent)
			probes = append(probes, key[:cut]) // a prefix: absent unless inserted
		}
	}
	reference, _ := New(TrieID(root), db)
	fresh, _ := New(TrieID(root), db)
	before := fmt.Sprintf("%v", fresh.root) // New resolves the root; its children must stay hashes
	for _, probe := range probes {
		want, err := reference.Get(probe)
		if err != nil {
			t.Fatalf("%s: Get(%x): %v", scheme, probe, err)
		}
		have, err := fresh.Lookup(probe)
		if err != nil {
			t.Fatalf("%s: Lookup(%x): %v", scheme, probe, err)
		}
		if !bytes.Equal(have, want) {
			t.Fatalf("%s: Lookup(%x) = %x, want %x", scheme, probe, have, want)
		}
	}
	if after := fmt.Sprintf("%v", fresh.root); after != before {
		t.Fatalf("%s: Lookup resolved nodes into the trie:\n%s\nwas\n%s", scheme, after, before)
	}
	// Lookup must agree with Get on a trie that Get has partly resolved too,
	// walking resolved nodes then raw ones.
	mixed, _ := New(TrieID(root), db)
	for i, probe := range probes {
		if i%2 == 0 {
			mixed.Get(probe)
		}
		want, _ := reference.Get(probe)
		have, err := mixed.Lookup(probe)
		if err != nil {
			t.Fatalf("%s: partly resolved Lookup(%x): %v", scheme, probe, err)
		}
		if !bytes.Equal(have, want) {
			t.Fatalf("%s: partly resolved Lookup(%x) = %x, want %x", scheme, probe, have, want)
		}
	}
	// A node missing from the database is reported, not taken as absence:
	// the first key's path is cut below the root.
	broken, _ := New(TrieID(root), db)
	broken.reader.banned = map[string]struct{}{string(keybytesToHex(keys[0])[:1]): {}}
	if _, err := broken.Lookup(keys[0]); err == nil {
		t.Fatalf("%s: Lookup past a missing node: no error", scheme)
	}
}

func TestMatchCompact(t *testing.T) {
	for _, hex := range [][]byte{{}, {1}, {1, 2}, {1, 2, 3}, {15, 0, 15, 0, 15}, {16}, {1, 16}, {1, 2, 16}, {1, 2, 3, 16}} {
		compact := hexToCompact(hex)
		for _, key := range [][]byte{
			append(append([]byte{}, hex...), 16),
			append(append([]byte{}, hex...), 7, 16),
			hex,
			append([]byte{9}, hex...),
		} {
			n, leaf, ok := matchCompact(compact, key)
			wantOK := bytes.HasPrefix(key, hex)
			if ok != wantOK || (ok && n != len(hex)) || leaf != hasTerm(hex) {
				t.Errorf("matchCompact(%x, %x) = %d, %v, %v; want %d, %v, %v", compact, key, n, leaf, ok, len(hex), hasTerm(hex), wantOK)
			}
		}
	}
}

// TestRLPItemLen checks the header-only length against rlp.Split over the
// header boundaries, and that a truncated item is rejected.
func TestRLPItemLen(t *testing.T) {
	var items [][]byte
	for _, n := range []int{0, 1, 55, 56, 255, 256, 65535, 65536} {
		s, _ := rlp.EncodeToBytes(make([]byte, n))
		items = append(items, s)
		l, _ := rlp.EncodeToBytes(make([]rlp.RawValue, n))
		items = append(items, l)
	}
	items = append(items, []byte{0x7f}, []byte{0x80})
	for _, item := range items {
		enc := append(append([]byte{}, item...), 0xff, 0xff) // followed by something
		_, _, rest, err := rlp.Split(enc)
		if err != nil {
			t.Fatal(err)
		}
		n, err := rlpItemLen(enc)
		if err != nil || n != len(enc)-len(rest) {
			t.Errorf("item %x...: length %d, %v; want %d", enc[:min(4, len(enc))], n, err, len(enc)-len(rest))
		}
		if len(item) > 1 {
			if _, err := rlpItemLen(item[:len(item)-1]); err == nil {
				t.Errorf("item %x... truncated: no error", item[:min(4, len(item))])
			}
		}
	}
	if _, err := rlpItemLen(nil); err == nil {
		t.Error("empty: no error")
	}
	if _, err := rlpItemLen([]byte{0xbf, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}); err == nil {
		t.Error("absurd length: no error")
	}
}
