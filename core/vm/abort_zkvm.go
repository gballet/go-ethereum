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

//go:build zkvm && (wasm || (zisk && (riscv64 || !tinygo)))

package vm

// abortFlag is set by Cancel and read by the interpreter at every jump. A
// wasm zkVM guest runs on one thread, where an atomic load is a function call
// for no benefit: the flag is a plain one. ZisK's RISC-V guest has one hart,
// and there the load is three instructions, two of them fences. A guest built
// for the ZisK instruction set (GOOS=zisk GOARCH=zisk, which is the zisk tag
// without wasm or riscv64) has one thread too, and its atomic load is a call.
type abortFlag struct{ set bool }

func (f *abortFlag) Load() bool { return f.set }

func (f *abortFlag) Store(set bool) { f.set = set }
