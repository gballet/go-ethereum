// Copyright 2022 The go-ethereum Authors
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
	"maps"
	"slices"
	"sync"
)

// opTracer tracks the changes of trie nodes. During the trie operations,
// some nodes can be deleted from the trie, while these deleted nodes
// won't be captured by trie.Hasher or trie.Committer. Thus, these deleted
// nodes won't be removed from the disk at all. opTracer is an auxiliary tool
// used to track all insert and delete operations of trie and capture all
// deleted nodes eventually.
//
// The changed nodes can be mainly divided into two categories: the leaf
// node and intermediate node. The former is inserted/deleted by callers
// while the latter is inserted/deleted in order to follow the rule of trie.
// This tool can track all of them no matter the node is embedded in its
// parent or not, but valueNode is never tracked.
type opTracer struct {
	inserts map[string]struct{}
	deletes map[string]struct{}
	lock    sync.RWMutex
}

// newOpTracer initializes the tracer for capturing trie changes.
func newOpTracer() *opTracer {
	return &opTracer{
		inserts: make(map[string]struct{}),
		deletes: make(map[string]struct{}),
	}
}

// onInsert tracks the newly inserted trie node. If it's already
// in the deletion set (resurrected node), then just wipe it from
// the deletion set as it's "untouched".
func (t *opTracer) onInsert(path []byte) {
	t.lock.Lock()
	defer t.lock.Unlock()

	if _, present := t.deletes[string(path)]; present {
		delete(t.deletes, string(path))
		return
	}
	t.inserts[string(path)] = struct{}{}
}

// onDelete tracks the newly deleted trie node. If it's already
// in the addition set, then just wipe it from the addition set
// as it's untouched.
func (t *opTracer) onDelete(path []byte) {
	t.lock.Lock()
	defer t.lock.Unlock()

	if _, present := t.inserts[string(path)]; present {
		delete(t.inserts, string(path))
		return
	}
	t.deletes[string(path)] = struct{}{}
}

// reset clears the content tracked by tracer.
func (t *opTracer) reset() {
	t.lock.Lock()
	defer t.lock.Unlock()

	clear(t.inserts)
	clear(t.deletes)
}

// copy returns a deep copied tracer instance.
func (t *opTracer) copy() *opTracer {
	t.lock.RLock()
	defer t.lock.RUnlock()

	return &opTracer{
		inserts: maps.Clone(t.inserts),
		deletes: maps.Clone(t.deletes),
	}
}

// deletedList returns a list of node paths which are deleted from the trie.
func (t *opTracer) deletedList() [][]byte {
	t.lock.RLock()
	defer t.lock.RUnlock()

	paths := make([][]byte, 0, len(t.deletes))
	for path := range t.deletes {
		paths = append(paths, []byte(path))
	}
	return paths
}

// PrevalueTracer tracks the original values of resolved trie nodes. Cached trie
// node values are expected to be immutable. A zero-size node value is treated as
// non-existent and should not occur in practice.
//
// Resolving a node records it with one append; the index by path is built the
// first time a value is looked up (by the committer, the deleted-node check or
// witness building). A trie that only reads and hashes never pays for the
// index: every resolved node would otherwise cost a string conversion of its
// path and a map insert, which on a zkVM is more than decoding the node.
//
// Note PrevalueTracer is thread-safe.
type PrevalueTracer struct {
	paths   []byte // the recorded paths, back to back
	entries []prevalueEntry
	data    map[string][]byte // built from entries on first lookup; nil until then
	lock    sync.Mutex        // every operation may build the index: no reader/writer distinction
}

// prevalueEntry is a recorded node: its path is paths[start:end].
type prevalueEntry struct {
	start, end int
	val        []byte
}

// NewPrevalueTracer initializes the tracer for capturing resolved trie nodes.
func NewPrevalueTracer() *PrevalueTracer {
	return &PrevalueTracer{}
}

// Put tracks the newly loaded trie node and caches its RLP-encoded
// blob internally. Do not modify the value outside this function,
// as it is not deep-copied.
func (t *PrevalueTracer) Put(path []byte, val []byte) {
	t.lock.Lock()
	if t.data != nil {
		t.data[string(path)] = val
		t.lock.Unlock()
		return
	}
	if t.entries == nil {
		// Sized for the nodes along a few paths, so that the first resolves
		// do not regrow the slices at every step.
		t.entries = make([]prevalueEntry, 0, 32)
		t.paths = make([]byte, 0, 1024)
	}
	start := len(t.paths)
	t.paths = append(t.paths, path...)
	t.entries = append(t.entries, prevalueEntry{start, len(t.paths), val})
	t.lock.Unlock()
}

// index builds the map from the recorded entries, once. The lock must be held
// for writing.
func (t *PrevalueTracer) index() {
	if t.data != nil {
		return
	}
	t.data = make(map[string][]byte, len(t.entries))
	for _, e := range t.entries {
		t.data[string(t.paths[e.start:e.end])] = e.val
	}
	t.entries, t.paths = nil, nil
}

// Get returns the cached trie node value. If the node is not found, nil will
// be returned.
func (t *PrevalueTracer) Get(path []byte) []byte {
	t.lock.Lock()
	defer t.lock.Unlock()

	t.index()
	return t.data[string(path)]
}

// HasList returns a list of flags indicating whether the corresponding trie nodes
// specified by the path exist in the trie.
func (t *PrevalueTracer) HasList(list [][]byte) []bool {
	t.lock.Lock()
	defer t.lock.Unlock()

	t.index()
	exists := make([]bool, 0, len(list))
	for _, path := range list {
		_, ok := t.data[string(path)]
		exists = append(exists, ok)
	}
	return exists
}

// Values returns a list of values of the cached trie nodes.
func (t *PrevalueTracer) Values() map[string][]byte {
	t.lock.Lock()
	defer t.lock.Unlock()

	t.index()
	return maps.Clone(t.data)
}

// Reset resets the cached content in the prevalueTracer.
func (t *PrevalueTracer) Reset() {
	t.lock.Lock()
	defer t.lock.Unlock()

	t.paths = nil
	t.entries = nil
	t.data = nil
}

// Copy returns a copied prevalueTracer instance.
func (t *PrevalueTracer) Copy() *PrevalueTracer {
	t.lock.Lock()
	defer t.lock.Unlock()

	// Shadow clone is used, as the cached trie node values are immutable
	return &PrevalueTracer{
		paths:   slices.Clone(t.paths),
		entries: slices.Clone(t.entries),
		data:    maps.Clone(t.data),
	}
}
