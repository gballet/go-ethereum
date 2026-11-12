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

package hashtable

import (
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

func TestTable(t *testing.T) {
	// Entries whose leading bytes collide must still be told apart, and a
	// table must grow past its initial size.
	tab := New[int](4)
	var hashes []common.Hash
	for i := 0; i < 100; i++ {
		h := crypto.Keccak256Hash([]byte{byte(i)})
		if i > 0 && i%3 == 0 {
			copy(h[:8], hashes[0][:8]) // same first probe as the first entry
		}
		hashes = append(hashes, h)
		tab.Put(h, i)
	}
	if tab.Len() != 100 {
		t.Fatalf("have %d entries, want 100", tab.Len())
	}
	for i, h := range hashes {
		v, ok := tab.Get(h)
		if !ok || v != i {
			t.Fatalf("entry %d: have %d, %v", i, v, ok)
		}
	}
	if _, ok := tab.Get(crypto.Keccak256Hash([]byte("absent"))); ok {
		t.Fatal("absent hash found")
	}
	tab.Put(hashes[7], 700)
	if v, _ := tab.Get(hashes[7]); v != 700 || tab.Len() != 100 {
		t.Fatalf("replace: have %d, %d entries", v, tab.Len())
	}
	seen := 0
	tab.Range(func(common.Hash, int) bool { seen++; return true })
	if seen != 100 {
		t.Fatalf("ranged over %d entries", seen)
	}
	// Deleting an entry must leave every other one reachable, including those
	// that probed past it.
	for i := 0; i < 100; i += 3 {
		tab.Delete(hashes[i])
	}
	tab.Delete(crypto.Keccak256Hash([]byte("absent")))
	for i, h := range hashes {
		v, ok := tab.Get(h)
		if i%3 == 0 {
			if ok {
				t.Fatalf("entry %d still present after delete", i)
			}
			continue
		}
		if want := i; i == 7 {
			want = 700
		} else if !ok || v != want {
			t.Fatalf("entry %d after deletes: have %d, %v", i, v, ok)
		}
	}
	if tab.Len() != 66 {
		t.Fatalf("have %d entries after deletes, want 66", tab.Len())
	}
	var zero Table[int]
	if _, ok := zero.Get(hashes[0]); ok {
		t.Fatal("zero table found an entry")
	}
}

// TestTableAgainstMap drives a table and a map with the same random puts and
// deletes, clustered on a few leading bytes so that probe sequences overlap,
// and checks they agree throughout.
func TestTableAgainstMap(t *testing.T) {
	var (
		tab  = New[int](1)
		ref  = make(map[common.Hash]int)
		keys []common.Hash
		seed = uint64(0x9E3779B97F4A7C15)
	)
	next := func() uint64 {
		seed ^= seed << 13
		seed ^= seed >> 7
		seed ^= seed << 17
		return seed
	}
	for i := 0; i < 64; i++ {
		h := crypto.Keccak256Hash([]byte{byte(i)})
		h[0], h[1], h[2], h[3], h[4], h[5], h[6] = 0, 0, 0, 0, 0, 0, 0
		h[7] = byte(next() % 8) // eight first probes for 64 keys
		keys = append(keys, h)
	}
	for op := 0; op < 5000; op++ {
		k := keys[next()%uint64(len(keys))]
		if next()%3 == 0 {
			tab.Delete(k)
			delete(ref, k)
		} else {
			tab.Put(k, op)
			ref[k] = op
		}
		if tab.Len() != len(ref) {
			t.Fatalf("op %d: %d entries, want %d", op, tab.Len(), len(ref))
		}
		for _, k := range keys {
			v, ok := tab.Get(k)
			want, wok := ref[k]
			if ok != wok || v != want {
				t.Fatalf("op %d: key %x: have %d,%v want %d,%v", op, k[:8], v, ok, want, wok)
			}
		}
	}
}
