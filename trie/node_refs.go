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

//go:build !zkvm

package trie

// childRefs boxes the hash references of a full node's children; here each
// one is boxed on its own, as any value put in an interface.
type childRefs struct{}

func makeChildRefs() childRefs { return childRefs{} }

func (childRefs) ref(i int, val []byte) node { return hashNode(val) }

// put makes *dst the hash reference val, that of child i.
func (childRefs) put(dst *node, i int, val []byte) { *dst = hashNode(val) }
