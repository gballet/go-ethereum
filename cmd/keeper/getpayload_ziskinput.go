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

// Every ZisK guest that is not a wasm module: RISC-V under either toolchain
// (TinyGo builds riscv64 as GOARCH=arm with the tinygo.riscv64 tag), and the
// ZisK instruction set itself (GOOS=zisk GOARCH=zisk, which sets the zisk tag).

//go:build zisk && !wasm && !example

package main

import "github.com/0xPolygonHermez/zisk/ziskasm/lang/go"

// getInput returns the input of the ZisK zkVM, which is mapped in memory. It
// is not copied.
func getInput() []byte {
	return zkvm.ReadInput()
}

// writeOutput writes the program's public output.
func writeOutput(data []byte) {
	zkvm.WriteOutput(data)
}
