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

//go:build zisk

// The guest: runs every vector on the precompiles as built for ZisK and
// reports. See pack.go for the stream and the commands.
package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"os"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/vm"
)

func main() {
	data, err := io.ReadAll(os.Stdin)
	if err != nil {
		fmt.Fprintln(os.Stderr, "stdin:", err)
		os.Exit(2)
	}
	passed, failed := 0, 0
	for len(data) >= 2 {
		kind, addr := data[0], data[1]
		data = data[2:]
		var name, input, expected []byte
		name, data = readBytes(data)
		input, data = readBytes(data)
		if kind == 0 {
			expected, data = readBytes(data)
		}
		p := (*vm.PrecompiledContractsOsaka())[common.BytesToAddress([]byte{addr})]
		out, err := p.Run(input)
		ok := false
		switch kind {
		case 0:
			ok = err == nil && bytes.Equal(out, expected)
		case 1:
			ok = err != nil
		}
		if ok {
			passed++
		} else {
			failed++
			fmt.Fprintf(os.Stderr, "FAIL %s: err=%v out=%x\n", name, err, out)
		}
	}
	fmt.Printf("precompiles: %d passed, %d failed\n", passed, failed)
	if failed > 0 {
		os.Exit(1)
	}
}

func readBytes(data []byte) ([]byte, []byte) {
	n := binary.LittleEndian.Uint32(data)
	return data[4 : 4+n], data[4+n:]
}
