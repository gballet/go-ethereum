// Copyright 2017 The go-ethereum Authors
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

package vm

import (
	"math/rand/v2"
	"testing"

	"github.com/ethereum/go-ethereum/crypto"
)

func TestJumpDestAnalysis(t *testing.T) {
	jd, p1, p2, p32 := byte(JUMPDEST), byte(PUSH1), byte(PUSH2), byte(PUSH32)
	tests := []struct {
		code  []byte
		exp   byte
		which int
	}{
		{[]byte{jd, 0x01, jd, jd}, 0b0000_1101, 0},
		{[]byte{p1, jd, jd, p1, jd, jd}, 0b0010_0100, 0},
		{[]byte{p1, p1, p1, p1, jd}, 0b0001_0000, 0},
		{[]byte{p2, jd, jd, jd, p2, p1, jd, jd}, 0b1000_1000, 0},
		{[]byte{byte(PUSH8), jd, jd, jd, jd, jd, jd, jd, jd, jd, jd}, 0b0000_0000, 0},
		{[]byte{byte(PUSH8), jd, jd, jd, jd, jd, jd, jd, jd, jd, jd}, 0b0000_0110, 1},
		{[]byte{byte(PUSH16), jd, jd, jd, jd, jd, jd, jd, jd, jd, jd, jd, jd, jd, jd, jd, jd, jd}, 0b0000_0000, 1},
		{[]byte{byte(PUSH16), jd, jd, jd, jd, jd, jd, jd, jd, jd, jd, jd, jd, jd, jd, jd, jd, jd}, 0b0000_0010, 2},
		// The opcodes next to JUMPDEST and to the PUSHes are not either.
		{[]byte{byte(JUMPI), jd, byte(TLOAD), jd, byte(PUSH0), jd, byte(DUP1), jd}, 0b1010_1010, 0},
		{[]byte{byte(PC), byte(MSIZE), byte(GAS), byte(MCOPY), 0xff, 0x80, 0x00, jd}, 0b1000_0000, 0},
		// A PUSH whose argument the code ends in.
		{[]byte{jd, p32}, 0b0000_0001, 0},
		{[]byte{jd, p32, jd, jd, jd, jd, jd, jd, jd}, 0b0000_0001, 0},
		{[]byte{jd, p32, jd, jd, jd, jd, jd, jd, jd}, 0b0000_0000, 1},
		{[]byte{}, 0, 0},
	}
	for i, test := range tests {
		ret := codeBitmap(test.code)
		if ret[test.which] != test.exp {
			t.Fatalf("test %d: expected %08b, got %08b", i, test.exp, ret[test.which])
		}
	}
}

// TestJumpDestAnalysisRandom checks the analysis against the definition, an
// opcode at a time, on code that is one third PUSHes and one third JUMPDESTs.
func TestJumpDestAnalysisRandom(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	for range 2000 {
		code := make([]byte, rng.IntN(300))
		for j := range code {
			switch rng.IntN(3) {
			case 0:
				code[j] = byte(PUSH1) + byte(rng.IntN(32))
			case 1:
				code[j] = byte(JUMPDEST)
			default:
				code[j] = byte(rng.IntN(256))
			}
		}
		want := make([]bool, len(code))
		opcode := make([]bool, len(code)+33) // where an opcode is, or the end of the code
		opcode[0] = true
		for pc := 0; pc < len(code); pc++ {
			if op := OpCode(code[pc]); op == JUMPDEST {
				want[pc] = true
			} else if op.IsPush() && op != PUSH0 {
				pc += int(op - PUSH1 + 1)
			}
			opcode[pc+1] = true
		}
		bits := codeBitmap(code)
		if len(bits) != len(code)/8+1 {
			t.Fatalf("code of %d bytes: bitmap of %d", len(code), len(bits))
		}
		for pc := range code {
			if bits.jumpdest(uint64(pc)) != want[pc] {
				t.Fatalf("code %x: position %d is %v, expected %v", code, pc, !want[pc], want[pc])
			}
		}
		// The walk that the analysis starts with in ZisK's own instruction
		// set, on whatever this runs on: it marks what it goes over, which
		// is all but the end of the code, and stops at an opcode, within
		// the code.
		walked := make(BitVec, len(code)/8+1)
		end := int(codeBitmapWalk(code, walked))
		if end != 0 && end >= len(code) || !opcode[end] || len(code) > 33 && end < len(code)-33 {
			t.Fatalf("code %x: the walk stops at %d", code, end)
		}
		for pc := range code {
			if walked.jumpdest(uint64(pc)) != (want[pc] && pc < end) {
				t.Fatalf("code %x: the walk to %d has position %d as %v", code, end, pc, !want[pc])
			}
		}
	}
}

const analysisCodeSize = 1200 * 1024

func BenchmarkJumpdestAnalysis_1200k(bench *testing.B) {
	// 1.4 ms
	code := make([]byte, analysisCodeSize)
	bench.SetBytes(analysisCodeSize)
	for bench.Loop() {
		codeBitmap(code)
	}
}
func BenchmarkJumpdestHashing_1200k(bench *testing.B) {
	// 4 ms
	code := make([]byte, analysisCodeSize)
	bench.SetBytes(analysisCodeSize)
	for bench.Loop() {
		crypto.Keccak256Hash(code)
	}
}

func BenchmarkJumpdestOpAnalysis(bench *testing.B) {
	var op OpCode
	bencher := func(b *testing.B) {
		code := make([]byte, analysisCodeSize)
		b.SetBytes(analysisCodeSize)
		for i := range code {
			code[i] = byte(op)
		}
		bits := make(BitVec, len(code)/8+1)
		for b.Loop() {
			clear(bits)
			codeBitmapInternal(code, bits)
		}
	}
	for op = PUSH1; op <= PUSH32; op++ {
		bench.Run(op.String(), bencher)
	}
	op = JUMPDEST
	bench.Run(op.String(), bencher)
	op = STOP
	bench.Run(op.String(), bencher)
}
