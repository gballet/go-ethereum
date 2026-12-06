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

// Package growstack grows the main goroutine's stack to its working size
// before anything else runs.
//
// A goroutine starts with a 2 KiB stack, which Go grows by copying it and
// adjusting every frame on it: work that depends on how deep the stack is and
// on how large the functions on it are, and that a zkVM guest pays for in
// full, some 100,000 to 300,000 instructions a time. Left alone the stack
// grows twice while the packages initialize and again in main. Growing it
// here costs one copy of a stack three frames deep.
//
// The package imports nothing so that it is initialized ahead of the packages
// that do: the linker initializes packages in import path order, as soon as
// their imports are. Initialized later it grows the stack later, to the same
// effect on everything that follows.
//
// The stack is never shrunk: the garbage collector, which would, is off.
package growstack

func init() { grow(false) }

// grow has a frame of the stack's working size. Its prologue makes room for
// the frame whether or not it is used, and unused it is not even cleared.
//
//go:noinline
func grow(use bool) byte {
	if !use {
		return 0
	}
	var frame [120 << 10]byte
	return touch(frame[:])
}

//go:noinline
func touch(b []byte) byte { return b[0] + b[len(b)-1] }
