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

//go:build !zisk

// On the host, precompilecheck packs the precompile test vectors of
// core/vm/testdata/precompiles into the stream the guest build of this
// program (-tags zisk,zkvm) reads, so that the ZisK implementations of the
// precompiles can be checked against the same vectors as the Go ones. The
// wasm guest (GOOS=wasip1 GOARCH=wasm) reads the stream on stdin:
//
//	go run ./cmd/keeper/internal/precompilecheck > vectors.bin
//	GOOS=wasip1 GOARCH=wasm go build -tags zisk,zkvm -o check.wasm ./cmd/keeper/internal/precompilecheck
//	ziskemu --elf check.wasm -i <vectors.bin, 8-byte LE length prefix, padded to 8>
//
// The RISC-V guest (built like the keeper itself, see cmd/keeper/zisk) has it
// as its input:
//
//	ziskemu --elf check.elf --legacy-inputs vectors.bin
//
// Each record is: kind (0 = must succeed, 1 = must fail), the precompile
// address (1 byte), the name, the input and, for kind 0, the expected output,
// the three as a 4-byte little-endian length and the bytes.
package main

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// The vector files and the Prague/Osaka address of the precompile they test,
// as core/vm/contracts_test.go maps them.
var files = []struct {
	name string
	addr byte
	fail bool
}{
	{"bn256Add", 0x06, false}, {"bn256ScalarMul", 0x07, false}, {"bn256Pairing", 0x08, false},
	{"blsG1Add", 0x0b, false}, {"blsG1Mul", 0x0c, false}, {"blsG1MultiExp", 0x0c, false},
	{"blsG2Add", 0x0d, false}, {"blsG2Mul", 0x0e, false}, {"blsG2MultiExp", 0x0e, false},
	{"blsPairing", 0x0f, false}, {"blsMapG1", 0x10, false}, {"blsMapG2", 0x11, false},
	{"pointEvaluation", 0x0a, false}, {"ecRecover", 0x01, false}, {"blake2F", 0x09, false},
	{"modexp", 0x05, false}, {"modexp_eip2565", 0x05, false}, {"modexp_eip7883", 0x05, false},
	{"fail-blsG1Add", 0x0b, true}, {"fail-blsG1Mul", 0x0c, true}, {"fail-blsG1MultiExp", 0x0c, true},
	{"fail-blsG2Add", 0x0d, true}, {"fail-blsG2Mul", 0x0e, true}, {"fail-blsG2MultiExp", 0x0e, true},
	{"fail-blsPairing", 0x0f, true}, {"fail-blsMapG1", 0x10, true}, {"fail-blsMapG2", 0x11, true},
	{"fail-blake2f", 0x09, true},
}

type vector struct {
	Input, Expected, Name string
}

func main() {
	dir := "core/vm/testdata/precompiles"
	if len(os.Args) > 1 {
		dir = os.Args[1]
	}
	out := os.Stdout
	count := 0
	for _, f := range files {
		data, err := os.ReadFile(filepath.Join(dir, f.name+".json"))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		var vectors []vector
		if err := json.Unmarshal(data, &vectors); err != nil {
			fmt.Fprintln(os.Stderr, f.name, err)
			os.Exit(1)
		}
		for _, v := range vectors {
			kind := byte(0)
			if f.fail {
				kind = 1
			}
			out.Write([]byte{kind, f.addr})
			writeBytes(out, []byte(f.name+"/"+v.Name))
			writeBytes(out, unhex(v.Input))
			if !f.fail {
				writeBytes(out, unhex(v.Expected))
			}
			count++
		}
	}
	fmt.Fprintf(os.Stderr, "%d vectors\n", count)
}

func writeBytes(out *os.File, b []byte) {
	out.Write(binary.LittleEndian.AppendUint32(nil, uint32(len(b))))
	out.Write(b)
}

func unhex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(s)
	}
	return b
}
