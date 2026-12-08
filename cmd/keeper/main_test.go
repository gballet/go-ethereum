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

//go:build example

package main

import (
	"bytes"
	"context"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/rlp"
)

// checkSplitStrings requires splitStrings to do on items what a loop over
// rlp.SplitString does: the same strings, as slices of items, or an error
// where it returns one.
func checkSplitStrings(t *testing.T, items []byte) {
	t.Helper()
	var (
		want    [][]byte
		wantErr error
		rest    = items
	)
	for len(rest) > 0 && wantErr == nil {
		var item []byte
		if item, rest, wantErr = rlp.SplitString(rest); wantErr == nil {
			want = append(want, item)
		}
	}
	have, err := splitStrings(items)
	if wantErr != nil {
		// Of a list, rlp checks the header before it refuses it.
		if isList := rest[0] >= 0xc0; err != wantErr && !(isList && err == rlp.ErrExpectedString) {
			t.Fatalf("%x: error %v, expected %v", items, err, wantErr)
		}
		return
	}
	if err != nil {
		t.Fatalf("%x: error %v, expected %d strings", items, err, len(want))
	}
	if len(have) != len(want) {
		t.Fatalf("%x: %d strings, expected %d", items, len(have), len(want))
	}
	for i := range want {
		if !bytes.Equal(have[i], want[i]) {
			t.Fatalf("%x: string %d is %x, expected %x", items, i, have[i], want[i])
		}
		if len(want[i]) > 0 && &have[i][0] != &want[i][0] {
			t.Fatalf("%x: string %d is not a slice of the input", items, i)
		}
	}
}

func TestSplitStrings(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	random := func(n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(r.Uint32())
		}
		return b
	}
	// Strings around every change of header: the single byte, the lengths
	// of 55 and 56, and those that take one, two and three bytes to write.
	sizes := []int{0, 1, 1, 2, 31, 32, 55, 56, 57, 255, 256, 532, 65535, 65536}
	var (
		valid []byte
		short int // where the strings of up to 57 bytes end
	)
	for _, size := range sizes {
		enc, err := rlp.EncodeToBytes(random(size))
		if err != nil {
			t.Fatal(err)
		}
		if valid = append(valid, enc...); size == 57 {
			short = len(valid)
		}
	}
	for _, single := range []byte{0x00, 0x7f, 0x80, 0xff} {
		enc, _ := rlp.EncodeToBytes([]byte{single})
		valid = append(valid, enc...)
	}
	checkSplitStrings(t, nil)
	checkSplitStrings(t, valid)
	if strings, _ := splitStrings(valid); len(strings) != len(sizes)+4 {
		t.Fatalf("%d strings, expected %d", len(strings), len(sizes)+4)
	}
	// Cut short anywhere.
	for end := range len(valid) {
		if end < 2000 || end%97 == 0 {
			checkSplitStrings(t, valid[:end])
		}
	}
	// What is not a string in its one encoding.
	for _, malformed := range [][]byte{
		{0x81, 0x05}, // a single byte with a header
		{0xb8, 0x37}, // a long header for a short string
		append([]byte{0xb8, 0x37}, random(0x37)...),       // the same, whole
		append([]byte{0xb9, 0x00, 0x40}, random(0x40)...), // a length with a leading zero
		{0xb8}, {0xb9, 0x01}, {0xbf, 1, 2, 3}, // a length cut short
		{0xbf, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},                         // a length of 2^64-1
		{0xbb, 0xff, 0xff, 0xff, 0xff, 0x00},                                           // more than there is
		{0xc0}, {0xc1, 0x01}, {0xc2, 0x01}, {0xf8}, {0xf8, 0x00}, {0xf8, 0x38}, {0xff}, // lists
	} {
		checkSplitStrings(t, malformed)
		checkSplitStrings(t, append(valid[:short:short], malformed...))
	}
	// Anything: a few bytes drawn mostly from the header values.
	tags := []byte{0x00, 0x01, 0x37, 0x38, 0x7f, 0x80, 0x81, 0x82, 0xb7, 0xb8, 0xb9, 0xba, 0xbf, 0xc0, 0xc1, 0xf7, 0xf8, 0xff}
	for range 200000 {
		items := random(r.IntN(70))
		for i := range items {
			if r.IntN(3) > 0 {
				items[i] = tags[r.IntN(len(tags))]
			}
		}
		checkSplitStrings(t, items)
	}
}

// TestDecodePayload checks the hand-written decoder of the payload against
// rlp's, on the example payload.
func TestDecodePayload(t *testing.T) {
	have, err := decodePayload(payloadRlp)
	if err != nil {
		t.Fatal(err)
	}
	var want Payload
	if err := rlp.DecodeBytes(payloadRlp, &want); err != nil {
		t.Fatal(err)
	}
	if have.ChainID != want.ChainID {
		t.Fatalf("chain ID %d, expected %d", have.ChainID, want.ChainID)
	}
	if have.Block.Hash() != want.Block.Hash() {
		t.Fatalf("block %x, expected %x", have.Block.Hash(), want.Block.Hash())
	}
	for name, field := range map[string][2][]hexutil.Bytes{
		"codes": {have.Witness.Codes, want.Witness.Codes},
		"state": {have.Witness.State, want.Witness.State},
		"keys":  {have.Witness.Keys, want.Witness.Keys},
	} {
		if len(field[0]) != len(field[1]) {
			t.Fatalf("%d %s, expected %d", len(field[0]), name, len(field[1]))
		}
		for i := range field[0] {
			if !bytes.Equal(field[0][i], field[1][i]) {
				t.Fatalf("%s %d: %x, expected %x", name, i, field[0][i], field[1][i])
			}
		}
	}
	// The headers come out newest first, whatever their order in the payload.
	headers := make(map[common.Hash]bool)
	for _, header := range want.Witness.Headers {
		headers[header.Hash()] = true
	}
	if len(have.Witness.Headers) != len(headers) {
		t.Fatalf("%d headers, expected %d", len(have.Witness.Headers), len(headers))
	}
	for i, header := range have.Witness.Headers {
		if !headers[header.Hash()] {
			t.Fatalf("header %d (%x) is not in the payload", i, header.Hash())
		}
	}
}

// BenchmarkPayloads does what the keeper does with a payload once it has read
// it, for every payload (*.rlp, as cmd/fetchpayload writes them) of the
// directory $KEEPER_PAYLOADS, or for the example payload.
//
// Its CPU profile over blocks of the chain the keeper is to prove, with the
// build tags of the guest, is what build/keeper-pgo.go makes default.pgo
// from: see the README.
func BenchmarkPayloads(b *testing.B) {
	payloads := [][]byte{payloadRlp}
	if dir := os.Getenv("KEEPER_PAYLOADS"); dir != "" {
		files, err := filepath.Glob(filepath.Join(dir, "*.rlp"))
		if err != nil || len(files) == 0 {
			b.Fatalf("no payloads in %s", dir)
		}
		payloads = payloads[:0]
		for _, file := range files {
			payload, err := os.ReadFile(file)
			if err != nil {
				b.Fatal(err)
			}
			payloads = append(payloads, payload)
		}
	}
	// As in the guest, nothing is collected while a block executes.
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	for b.Loop() {
		for _, input := range payloads {
			payload, err := decodePayload(input)
			if err != nil {
				b.Fatal(err)
			}
			chainConfig, err := getChainConfig(payload.ChainID)
			if err != nil {
				b.Fatal(err)
			}
			stateRoot, receiptRoot, err := core.ExecuteStateless(context.Background(), chainConfig, vm.Config{}, payload.Block, payload.Witness)
			if err != nil {
				b.Fatal(err)
			}
			if stateRoot != payload.Block.Root() || receiptRoot != payload.Block.ReceiptHash() {
				b.Fatalf("block %d: roots %x and %x, expected %x and %x", payload.Block.NumberU64(), stateRoot, receiptRoot, payload.Block.Root(), payload.Block.ReceiptHash())
			}
			runtime.GC()
		}
	}
}
