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

//go:build zkvm && zisk && !wasm && !riscv64 && !tinygo

package trie

// A guest built for the ZisK instruction set (GOOS=zisk GOARCH=zisk) runs on
// one thread and its goroutines are not preempted: handing a node out of a
// slab has no blocking operation, so the slabs need no lock.
func slabsLock()   {}
func slabsUnlock() {}
