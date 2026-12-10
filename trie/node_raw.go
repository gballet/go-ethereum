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

// rawNode is nothing here: see node_raw_zkvm.go.
type rawNode struct{}

func rawOf([]byte) rawNode { return rawNode{} }

// childChanged returns the flags of a full node of which child i has just
// been replaced.
func (f nodeFlag) childChanged(i byte) nodeFlag { return nodeFlag{dirty: true} }

func (h *hasher) patchFullNode(n *fullNode) []byte { return nil }

// hashesInParallel is whether a trie with many changes is hashed by a
// goroutine for each child of its root.
const hashesInParallel = true
