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
	"encoding/binary"
	"math/bits"
)

// A zkVM guest executes a block and stops: an analysis is not what it is to a
// node, read once and used for as long as the contract is called. Reading the
// whole of a contract's code to mark its JUMPDESTs was a tenth of what the
// guest did, three instructions for every byte of code, for the 140 bytes of
// code there are to each destination that the block's transactions jump to.
//
// So the guest marks the destinations as they are jumped to: a set bit is a
// destination known to be valid, and one that is not set is checked, check,
// from the bytes before it.
//
// A position is where an opcode is unless it is in the data of a PUSH, which
// is the 1 to 32 bytes after its opcode. So a position that no byte before it
// can reach is an opcode for sure, whether or not those bytes are opcodes
// themselves: the byte k before it would have to be a PUSHk or longer. For
// three destinations in four that is all there is to see, in the four words
// before them. For the others, some byte could be a PUSH that reaches them,
// if it is an opcode: the same question, asked of that byte, and of what may
// reach it in turn, until a position that nothing reaches. From there the
// opcodes are what a walk forward finds.
//
// Code can be written to make that walk long, and to have many destinations
// that need one. A contract has walks for half the bytes of its code, a step
// back counting as checkStep of them: after that the analysis is the node's
// after all. The whole code is read, once, and the bits are all there is to
// know. In a mainnet block that is a contract in forty, and a short one.
const (
	checkShare = 2
	checkStep  = 8
)

// analysisTrailer is what an analysis has after its bits: the bytes walked
// so far, a little-endian uint32, and whether it is complete, a byte.
const analysisTrailer = 5

// newAnalysis returns an analysis of code with no destination known yet.
func newAnalysis(code []byte) BitVec {
	return make(BitVec, len(code)/8+1+analysisTrailer)
}

// check reports whether pos, a position in code that is not marked, is a
// JUMPDEST, and marks it if it is.
func (bits BitVec) check(code []byte, pos uint64) bool {
	var (
		trailer = bits[len(bits)-analysisTrailer:]
		walked  = int(binary.LittleEndian.Uint32(trailer))
		dest    = int(pos)
		start   = dest // will be an opcode for sure, at or before dest
	)
	if OpCode(code[pos]) != JUMPDEST || trailer[4] != 0 {
		return false
	}
	for start >= 32 {
		far := pushReach(code, start)
		if far == 0 {
			break
		}
		start -= far
		walked += checkStep
		if walked+dest-start > len(code)/checkShare {
			// The whole code, as codeBitmap reads it.
			codeBitmapInternal(code, bits[:len(bits)-analysisTrailer])
			trailer[4] = 1
			return bits.jumpdest(pos)
		}
	}
	if start < 32 {
		start = 0
	}
	binary.LittleEndian.PutUint32(trailer, uint32(walked+dest-start))
	for start < dest {
		if n := code[start] - byte(PUSH1); n < 32 {
			start += int(n) + 1
		}
		start++
	}
	if start != dest {
		return false // in the data of a PUSH
	}
	bits[pos/8] |= 1 << (pos % 8)
	return true
}

// pushReach returns the distance from pos, which is 32 or more, to the
// farthest byte before it that as an opcode would be a PUSH with pos in its
// data: the byte k before pos, if it is PUSHk or longer. It returns 0 if
// there is none.
func pushReach(code []byte, pos int) int {
	b := code[pos-32 : pos]
	w3 := binary.LittleEndian.Uint64(b[0:])
	w2 := binary.LittleEndian.Uint64(b[8:])
	w1 := binary.LittleEndian.Uint64(b[16:])
	w0 := binary.LittleEndian.Uint64(b[24:])
	t3 := (w3&reachLow7 + reach32) &^ w3 & reachHigh
	t2 := (w2&reachLow7 + reach24) &^ w2 & reachHigh
	t1 := (w1&reachLow7 + reach16) &^ w1 & reachHigh
	t0 := (w0&reachLow7 + reach8) &^ w0 & reachHigh
	switch {
	case t3 != 0:
		return 32 - bits.TrailingZeros64(t3)/8
	case t2 != 0:
		return 24 - bits.TrailingZeros64(t2)/8
	case t1 != 0:
		return 16 - bits.TrailingZeros64(t1)/8
	case t0 != 0:
		return 8 - bits.TrailingZeros64(t0)/8
	}
	return 0
}

// The byte k before a position is a PUSH with the position in its data if
// PUSH1+k-1 <= b <= PUSH32, which is 0x5f+k <= b < 0x80: adding 0x80-(0x5f+k)
// to its low seven bits carries into the eighth, which the byte must not have
// itself. For the eight bytes of a little-endian word w that are k to k-7
// before the position, the farthest in its lowest byte, and reachK the word
// of what is added to each,
//
//	(w&reachLow7 + reachK) &^ w & reachHigh
//
// has the high bit of every such byte. The interpreter's loop has this
// written out for the destination of a jump (see execLocal): a function this
// long is called, and the loop calls nothing.
const (
	reachLow7 = 0x7f7f7f7f7f7f7f7f
	reachHigh = 0x8080808080808080
	reach32   = 0x0807060504030201 // the bytes 32 to 25 before the position
	reach24   = 0x100f0e0d0c0b0a09 // 24 to 17
	reach16   = 0x1817161514131211 // 16 to 9
	reach8    = 0x201f1e1d1c1b1a19 // 8 to 1
)
