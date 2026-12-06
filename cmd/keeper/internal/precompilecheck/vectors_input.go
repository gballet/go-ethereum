// Copyright 2026 The go-ethereum Authors
// This file is part of go-ethereum.
//
// go-ethereum is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// go-ethereum is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with go-ethereum. If not, see <http://www.gnu.org/licenses/>.

//go:build zisk && (riscv64 || tinygo.riscv64)

package main

import "github.com/0xPolygonHermez/zisk/ziskasm/lang/go"

// readVectors returns the packed vectors: a RISC-V guest has them as its input,
// mapped in memory.
func readVectors() ([]byte, error) {
	return zkvm.ReadInput(), nil
}
