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

// Package hashtable is a table keyed by hashes. A Go map hashes its key to
// find a bucket; a key that is a cryptographic hash is uniform already, so
// the table indexes by its leading bytes and compares the whole hash on each
// probe: no hashing, which on a zkVM guest (where the runtime hashes in
// software) is most of a map access by a 32-byte key.
package hashtable

import (
	"encoding/binary"

	"github.com/ethereum/go-ethereum/common"
)

// Table maps hashes to values of type V. The zero Table is empty; New sizes
// one for a known number of entries.
type Table[V any] struct {
	slots []slot[V]
	n     int
}

type slot[V any] struct {
	key   key
	value V
	used  bool
}

// key is a hash as four words: comparing those is four instructions, where
// comparing the bytes is a call. They are fields rather than the elements of
// an array, and read through a pointer rather than from a copy of the hash:
// the compiler keeps the fields of a small struct in registers, and an array
// or a copy in memory.
type key struct {
	a, b, c, d uint64
}

func keyOf(hash *common.Hash) key {
	return key{
		binary.LittleEndian.Uint64(hash[0:8]),
		binary.LittleEndian.Uint64(hash[8:16]),
		binary.LittleEndian.Uint64(hash[16:24]),
		binary.LittleEndian.Uint64(hash[24:32]),
	}
}

func (k key) hash() (h common.Hash) {
	binary.LittleEndian.PutUint64(h[0:8], k.a)
	binary.LittleEndian.PutUint64(h[8:16], k.b)
	binary.LittleEndian.PutUint64(h[16:24], k.c)
	binary.LittleEndian.PutUint64(h[24:32], k.d)
	return h
}

// New returns a table with room for n entries before it grows.
func New[V any](n int) *Table[V] {
	t := new(Table[V])
	t.grow(n)
	return t
}

// Len returns the number of entries.
func (t *Table[V]) Len() int { return t.n }

// Get returns the value stored under hash.
func (t *Table[V]) Get(hash common.Hash) (V, bool) {
	if t.n == 0 {
		var zero V
		return zero, false
	}
	k := keyOf(&hash)
	mask := uint64(len(t.slots) - 1)
	for i := t.index(k); ; i = (i + 1) & mask {
		s := &t.slots[i]
		if !s.used {
			var zero V
			return zero, false
		}
		if s.key == k {
			return s.value, true
		}
	}
}

// Put stores value under hash, replacing an earlier value.
func (t *Table[V]) Put(hash common.Hash, value V) {
	t.put(keyOf(&hash), value)
}

func (t *Table[V]) put(k key, value V) {
	if 2*(t.n+1) > len(t.slots) {
		t.grow(2 * (t.n + 1))
	}
	mask := uint64(len(t.slots) - 1)
	for i := t.index(k); ; i = (i + 1) & mask {
		s := &t.slots[i]
		if !s.used {
			*s = slot[V]{key: k, value: value, used: true}
			t.n++
			return
		}
		if s.key == k {
			s.value = value
			return
		}
	}
}

// Delete removes the entry under hash, if any.
func (t *Table[V]) Delete(hash common.Hash) {
	if t.n == 0 {
		return
	}
	k := keyOf(&hash)
	mask := uint64(len(t.slots) - 1)
	i := t.index(k)
	for ; ; i = (i + 1) & mask {
		s := &t.slots[i]
		if !s.used {
			return
		}
		if s.key == k {
			break
		}
	}
	// Close the gap: an entry further along the probe sequence whose own
	// first probe is at or before the gap moves into it, so that a lookup
	// never stops at the gap short of it.
	t.slots[i] = slot[V]{}
	t.n--
	for j := (i + 1) & mask; t.slots[j].used; j = (j + 1) & mask {
		first := t.index(t.slots[j].key)
		if (j-first)&mask >= (j-i)&mask {
			t.slots[i] = t.slots[j]
			t.slots[j] = slot[V]{}
			i = j
		}
	}
}

// Range calls f for every entry, in no particular order, until f returns
// false.
func (t *Table[V]) Range(f func(hash common.Hash, value V) bool) {
	for i := range t.slots {
		if s := &t.slots[i]; s.used && !f(s.key.hash(), s.value) {
			return
		}
	}
}

// index returns the slot of a key's first probe: the table holds at most
// half its slots, so a probe sequence is short.
func (t *Table[V]) index(k key) uint64 {
	return k.a & uint64(len(t.slots)-1)
}

// grow rebuilds the table with at least 2n slots, a power of two.
func (t *Table[V]) grow(n int) {
	size := 16
	for size < 2*n {
		size *= 2
	}
	old := t.slots
	t.slots = make([]slot[V], size)
	t.n = 0
	for i := range old {
		if s := &old[i]; s.used {
			t.put(s.key, s.value)
		}
	}
}
