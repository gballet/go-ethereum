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

package trie

import (
	"bytes"
	crand "crypto/rand"
	"encoding/hex"
	"math/rand"
	"testing"
)

func TestHexCompact(t *testing.T) {
	tests := []struct{ hex, compact []byte }{
		// empty keys, with and without terminator.
		{hex: []byte{}, compact: []byte{0x00}},
		{hex: []byte{16}, compact: []byte{0x20}},
		// odd length, no terminator
		{hex: []byte{1, 2, 3, 4, 5}, compact: []byte{0x11, 0x23, 0x45}},
		// even length, no terminator
		{hex: []byte{0, 1, 2, 3, 4, 5}, compact: []byte{0x00, 0x01, 0x23, 0x45}},
		// odd length, terminator
		{hex: []byte{15, 1, 12, 11, 8, 16 /*term*/}, compact: []byte{0x3f, 0x1c, 0xb8}},
		// even length, terminator
		{hex: []byte{0, 15, 1, 12, 11, 8, 16 /*term*/}, compact: []byte{0x20, 0x0f, 0x1c, 0xb8}},
	}
	for _, test := range tests {
		if c := hexToCompact(test.hex); !bytes.Equal(c, test.compact) {
			t.Errorf("hexToCompact(%x) -> %x, want %x", test.hex, c, test.compact)
		}
		if h := compactToHex(test.compact); !bytes.Equal(h, test.hex) {
			t.Errorf("compactToHex(%x) -> %x, want %x", test.compact, h, test.hex)
		}
	}
}

func TestHexKeybytes(t *testing.T) {
	tests := []struct{ key, hexIn, hexOut []byte }{
		{key: []byte{}, hexIn: []byte{16}, hexOut: []byte{16}},
		{key: []byte{}, hexIn: []byte{}, hexOut: []byte{16}},
		{
			key:    []byte{0x12, 0x34, 0x56},
			hexIn:  []byte{1, 2, 3, 4, 5, 6, 16},
			hexOut: []byte{1, 2, 3, 4, 5, 6, 16},
		},
		{
			key:    []byte{0x12, 0x34, 0x5},
			hexIn:  []byte{1, 2, 3, 4, 0, 5, 16},
			hexOut: []byte{1, 2, 3, 4, 0, 5, 16},
		},
		{
			key:    []byte{0x12, 0x34, 0x56},
			hexIn:  []byte{1, 2, 3, 4, 5, 6},
			hexOut: []byte{1, 2, 3, 4, 5, 6, 16},
		},
	}
	for _, test := range tests {
		if h := keybytesToHex(test.key); !bytes.Equal(h, test.hexOut) {
			t.Errorf("keybytesToHex(%x) -> %x, want %x", test.key, h, test.hexOut)
		}
		if k := hexToKeybytes(test.hexIn); !bytes.Equal(k, test.key) {
			t.Errorf("hexToKeybytes(%x) -> %x, want %x", test.hexIn, k, test.key)
		}
	}
}

func TestHexToCompactInPlace(t *testing.T) {
	for i, key := range []string{
		"00",
		"060a040c0f000a090b040803010801010900080d090a0a0d0903000b10",
		"10",
	} {
		hexBytes, _ := hex.DecodeString(key)
		exp := hexToCompact(hexBytes)
		got := hexToCompactInPlace(hexBytes)
		if !bytes.Equal(exp, got) {
			t.Fatalf("test %d: encoding err\ninp %v\ngot %x\nexp %x\n", i, key, got, exp)
		}
	}
}

func TestHexToCompactInPlaceRandom(t *testing.T) {
	for i := 0; i < 10000; i++ {
		l := rand.Intn(128)
		key := make([]byte, l)
		crand.Read(key)
		hexBytes := keybytesToHex(key)
		hexOrig := []byte(string(hexBytes))
		exp := hexToCompact(hexBytes)
		got := hexToCompactInPlace(hexBytes)

		if !bytes.Equal(exp, got) {
			t.Fatalf("encoding err \ncpt %x\nhex %x\ngot %x\nexp %x\n",
				key, hexOrig, got, exp)
		}
	}
}

func BenchmarkHexToCompact(b *testing.B) {
	testBytes := []byte{0, 15, 1, 12, 11, 8, 16 /*term*/}
	for i := 0; i < b.N; i++ {
		hexToCompact(testBytes)
	}
}

func BenchmarkHexToCompactInPlace(b *testing.B) {
	testBytes := []byte{0, 15, 1, 12, 11, 8, 16 /*term*/}
	for i := 0; i < b.N; i++ {
		hexToCompactInPlace(testBytes)
	}
}

func BenchmarkCompactToHex(b *testing.B) {
	testBytes := []byte{0, 15, 1, 12, 11, 8, 16 /*term*/}
	for i := 0; i < b.N; i++ {
		compactToHex(testBytes)
	}
}

func BenchmarkKeybytesToHex(b *testing.B) {
	testBytes := []byte{7, 6, 6, 5, 7, 2, 6, 2, 16}
	for i := 0; i < b.N; i++ {
		keybytesToHex(testBytes)
	}
}

func BenchmarkHexToKeybytes(b *testing.B) {
	testBytes := []byte{7, 6, 6, 5, 7, 2, 6, 2, 16}
	for i := 0; i < b.N; i++ {
		hexToKeybytes(testBytes)
	}
}

// TestNibblesByWords checks the conversions that work on several bytes at a
// time against the definition, a byte at a time: for every length around a
// word's, at every alignment, and with bytes that are no nibbles where
// nibbles are expected, which the definition has an answer for as well.
func TestNibblesByWords(t *testing.T) {
	prng := rand.New(rand.NewSource(11))
	for round := range 4000 {
		key := make([]byte, 8+prng.Intn(40))
		prng.Read(key)
		key = key[prng.Intn(8):] // any alignment

		want := make([]byte, 2*len(key))
		for i, b := range key {
			want[2*i], want[2*i+1] = b/16, b%16
		}
		if have := keybytesToHex(key); !bytes.Equal(have, append(bytes.Clone(want), 16)) {
			t.Fatalf("keybytesToHex(%x) = %x", key, have)
		}
		if have := writeHexKey(make([]byte, 2*len(key)+3), key); !bytes.Equal(have, want) {
			t.Fatalf("writeHexKey(%x) = %x", key, have)
		}

		// Back again, from nibbles and, one time in four, from what is not.
		nibbles := bytes.Clone(want)
		if round%4 == 0 && len(nibbles) > 0 {
			nibbles[prng.Intn(len(nibbles))] = byte(16 + prng.Intn(240))
		}
		back := make([]byte, len(nibbles)/2)
		for i := range back {
			back[i] = nibbles[2*i]<<4 | nibbles[2*i+1]
		}
		have := make([]byte, len(back))
		decodeNibbles(nibbles, have)
		if !bytes.Equal(have, back) {
			t.Fatalf("decodeNibbles(%x) = %x, want %x", nibbles, have, back)
		}

		// A common prefix of every length, the other key longer, shorter or
		// as long.
		other := bytes.Clone(want)
		cut := prng.Intn(len(other) + 1)
		if cut < len(other) {
			other[cut] ^= byte(1 + prng.Intn(15))
		}
		other = append(other, 1, 2, 3)[:prng.Intn(len(other)+4)]
		n := 0
		for n < len(want) && n < len(other) && want[n] == other[n] {
			n++
		}
		if have := prefixLen(want, other); have != n {
			t.Fatalf("prefixLen(%x, %x) = %d, want %d", want, other, have, n)
		}
		if have := prefixLen(other, want); have != n {
			t.Fatalf("prefixLen(%x, %x) = %d, want %d", other, want, have, n)
		}
	}
}
