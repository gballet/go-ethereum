// Copyright 2014 The go-ethereum Authors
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

//go:build zkvm

package vm

import (
	"bytes"
	"math/rand/v2"
	"testing"
)

// analysisCodes is code that the check of a destination has every way
// through: few and many PUSHes, their data full of bytes that are PUSHes
// themselves, JUMPDESTs in data and out of it, and code written for the
// check to walk back a long way.
func analysisCodes() [][]byte {
	rng := rand.New(rand.NewPCG(3, 4))
	var codes [][]byte
	for range 300 {
		code := make([]byte, rng.IntN(700))
		pushes, dests := rng.IntN(5), 1+rng.IntN(4)
		for j := range code {
			switch k := rng.IntN(10); {
			case k < pushes:
				code[j] = byte(PUSH1) + byte(rng.IntN(32))
			case k < pushes+dests:
				code[j] = byte(JUMPDEST)
			default:
				code[j] = byte(rng.IntN(256))
			}
		}
		codes = append(codes, code)
	}
	for _, push := range []OpCode{PUSH1, PUSH2, PUSH5, PUSH31, PUSH32} {
		for _, n := range []int{31, 32, 33, 64, 65, 300, 1000} {
			for shift := range 3 {
				// PUSHes all the way: which of them are opcodes depends on
				// where the first is, and a JUMPDEST after them on that.
				code := append(bytes.Repeat([]byte{byte(STOP)}, shift), bytes.Repeat([]byte{byte(push)}, n)...)
				code = append(code, byte(JUMPDEST), byte(JUMPDEST), byte(push), byte(JUMPDEST), byte(STOP))
				code = append(code, bytes.Repeat([]byte{byte(JUMPDEST)}, 40)...)
				codes = append(codes, code)
			}
		}
	}
	return codes
}

// TestAnalysisCheck checks what a zkVM guest finds out about a destination
// from the bytes before it against the analysis of the whole code: for every
// position, asked of an analysis that knows nothing yet, and of one that was
// asked about others before, in any order.
func TestAnalysisCheck(t *testing.T) {
	rng := rand.New(rand.NewPCG(5, 6))
	for _, code := range analysisCodes() {
		want := codeBitmap(code)
		seen := newAnalysis(code)
		for _, pos := range rng.Perm(len(code)) {
			pos := uint64(pos)
			fresh := newAnalysis(code)
			if got := fresh.jumpdest(pos) || fresh.check(code, pos); got != want.jumpdest(pos) {
				t.Fatalf("code %x: position %d is %v, asked first", code, pos, got)
			}
			if got := seen.jumpdest(pos) || seen.check(code, pos); got != want.jumpdest(pos) {
				t.Fatalf("code %x: position %d is %v, asked after others", code, pos, got)
			}
		}
		// Whatever is marked is a destination: check marks nothing else.
		for pos := range code {
			if seen.jumpdest(uint64(pos)) && !want.jumpdest(uint64(pos)) {
				t.Fatalf("code %x: position %d is marked", code, pos)
			}
		}
	}
}

// TestLocalJumpTargets jumps to every position of that code, and goes on
// from there if it is a destination, in the table loop and in execLocal,
// which sees for itself that most destinations are one.
func TestLocalJumpTargets(t *testing.T) {
	codes := analysisCodes()
	if testing.Short() {
		codes = codes[:40]
	}
	for _, body := range codes {
		// The jump is five bytes with its JUMPDEST, for the analysis to be
		// there when the second jump, to the position, is made.
		for pos := 0; pos < len(body)+12; pos += 1 + pos/64 {
			dest := pos + 9
			code := asm(PUSH1, 0x03, JUMP, JUMPDEST, PUSH2, byte(dest>>8), byte(dest), JUMP, STOP, body)
			checkLocalDiff(t, code, nil, 400)
			code = asm(PUSH1, 0x03, JUMP, JUMPDEST, PUSH1, 0x01, PUSH3, 0x00, byte(dest>>8), byte(dest), JUMPI, STOP, body[min(len(body), 3):])
			checkLocalDiff(t, code, nil, 400)
		}
	}
}
