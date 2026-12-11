// Copyright 2025 The go-ethereum Authors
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

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"slices"

	_ "github.com/ethereum/go-ethereum/cmd/keeper/internal/growstack"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/stateless"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/rlp"
)

// Payload represents the input data for stateless execution containing
// a block and its associated witness data for verification.
type Payload struct {
	ChainID uint64
	Block   *types.Block
	Witness *stateless.ExtWitness
}

// decodePayload decodes the RLP payload. It avoids rlp's reflection-based type
// cache (which a zkVM guest would build on every run) and, for the witness,
// the stream decoder's copy of every value: the headers decode through their
// generated decoder, the codes and trie nodes are slices of the input, which
// is never written to again.
func decodePayload(input []byte) (*Payload, error) {
	list, _, err := rlp.SplitList(input)
	if err != nil {
		return nil, err
	}
	chainID, rest, err := rlp.SplitUint64(list)
	if err != nil {
		return nil, err
	}
	// The block (header, transactions, uncles, withdrawals) keeps the stream
	// decoder: its types have generated decoders, and it is small.
	blockStart := len(list) - len(rest)
	_, _, afterBlock, err := rlp.Split(rest)
	if err != nil {
		return nil, err
	}
	block := new(types.Block)
	if err := rlp.DecodeBytes(list[blockStart:len(list)-len(afterBlock)], block); err != nil {
		return nil, err
	}
	witness, err := decodeExtWitness(afterBlock)
	if err != nil {
		return nil, err
	}
	return &Payload{ChainID: chainID, Block: block, Witness: witness}, nil
}

// countStrings returns the number of RLP strings in items, counting by their
// headers alone (the split that follows validates them); any other content
// counts as one, which only mis-sizes the slice.
func countStrings(items []byte) (n int) {
	for len(items) > 0 {
		n++
		size := uint64(1)
		switch b := items[0]; {
		case b < 0x80:
		case b < 0xb8:
			size += uint64(b - 0x80)
		case b < 0xc0:
			ll := int(b - 0xb7)
			if len(items) < 1+ll {
				return n
			}
			var l uint64
			for _, d := range items[1 : 1+ll] {
				l = l<<8 | uint64(d)
			}
			if l > uint64(len(items)) {
				return n // more than there is, and up to 2^64-1
			}
			size = 1 + uint64(ll) + l // header, length, content
		default:
			return n
		}
		if size > uint64(len(items)) {
			return n
		}
		items = items[size:]
	}
	return n
}

// decodeExtWitness decodes [headers, codes, state, keys] with the byte strings
// as slices of enc.
func decodeExtWitness(enc []byte) (*stateless.ExtWitness, error) {
	list, _, err := rlp.SplitList(enc)
	if err != nil {
		return nil, err
	}
	headersEnc, rest, err := rlp.SplitList(list)
	if err != nil {
		return nil, err
	}
	w := new(stateless.ExtWitness)
	for len(headersEnc) > 0 {
		var after []byte
		if _, _, after, err = rlp.Split(headersEnc); err != nil {
			return nil, err
		}
		header := new(types.Header)
		if err := rlp.DecodeBytes(headersEnc[:len(headersEnc)-len(after)], header); err != nil {
			return nil, err
		}
		w.Headers = append(w.Headers, header)
		headersEnc = after
	}
	if len(w.Headers) == 0 {
		return nil, errors.New("witness must contain at least one header")
	}
	// Headers newest first, as Witness.FromExtWitness orders them: Root is
	// the first one's.
	slices.SortFunc(w.Headers, func(a, b *types.Header) int {
		return b.Number.Cmp(a.Number)
	})
	for i, field := range []*[]hexutil.Bytes{&w.Codes, &w.State, &w.Keys} {
		var items []byte
		if items, rest, err = rlp.SplitList(rest); err != nil {
			return nil, fmt.Errorf("witness field %d: %w", i+1, err)
		}
		if *field, err = splitStrings(items); err != nil {
			return nil, err
		}
	}
	return w, nil
}

// splitStrings returns the RLP strings that items is made of, as slices of
// it, or an error if it holds anything but strings in their one encoding, as
// rlp.SplitString checks it.
//
// It reads the string headers itself: a witness is a few headers and codes
// and hundreds or thousands of trie nodes, and rlp.SplitString, three calls
// deep with as many results each, costs a zkVM some 700 steps a node.
func splitStrings(items []byte) ([]hexutil.Bytes, error) {
	out := make([]hexutil.Bytes, 0, countStrings(items))
	for len(items) > 0 {
		var start, end uint64 // of the content
		switch tag := items[0]; {
		case tag < 0x80:
			end = 1
		case tag < 0xb8:
			start, end = 1, 1+uint64(tag-0x80)
			if end == 2 && len(items) > 1 && items[1] < 0x80 {
				return nil, rlp.ErrCanonSize // a single byte is its own encoding
			}
		case tag < 0xc0:
			start = 1 + uint64(tag-0xb7)
			if start > uint64(len(items)) {
				return nil, io.ErrUnexpectedEOF
			}
			var size uint64
			for _, d := range items[1:start] {
				size = size<<8 | uint64(d)
			}
			if size < 56 || items[1] == 0 {
				return nil, rlp.ErrCanonSize
			}
			if size > uint64(len(items))-start {
				return nil, rlp.ErrValueTooLarge
			}
			end = start + size
		default:
			return nil, rlp.ErrExpectedString
		}
		if end > uint64(len(items)) {
			return nil, rlp.ErrValueTooLarge
		}
		out = append(out, items[start:end])
		items = items[end:]
	}
	return out, nil
}

func init() {
	debug.SetGCPercent(-1) // Disable garbage collection
}

// main validates the block that the input describes. There are two kinds of
// input:
//
//   - a stateless input as the execution specifications define it for
//     EIP-8025: a schema identifier, then a payload request and its witness
//     in SSZ (see decodeStatelessInput). The program writes the result that
//     the specifications define as its output, whether the payload is valid
//     or not, and ends normally.
//   - the RLP encoding of a Payload: the chain, a block and its witness. The
//     program ends normally if the block is valid, and with a status that
//     says what is wrong if it is not. It has no output.
//
// An RLP list starts with a byte that no schema identifier starts with.
func main() {
	input := getInput()
	if len(input) == 0 || input[0] < 0xc0 {
		// The output is all that the program writes: there are zkVMs whose
		// public output is what the guest prints, to stdout or to stderr.
		// What is wrong with an invalid block is for a test to tell, see
		// TestStatelessFixtures.
		output, _ := runStatelessGuest(input)
		writeOutput(output[:])
		return
	}
	payload, err := decodePayload(input)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to decode the payload: %v\n", err)
		os.Exit(14)
	}

	chainConfig, err := getChainConfig(payload.ChainID)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to get chain config: %v\n", err)
		os.Exit(13)
	}
	vmConfig := vm.Config{}

	crossStateRoot, crossReceiptRoot, err := core.ExecuteStateless(context.Background(), chainConfig, vmConfig, payload.Block, payload.Witness)
	if err != nil {
		fmt.Fprintf(os.Stderr, "stateless self-validation failed: %v\n", err)
		os.Exit(10)
	}
	if crossStateRoot != payload.Block.Root() {
		fmt.Fprintf(os.Stderr, "stateless self-validation root mismatch (cross: %x local: %x)\n", crossStateRoot, payload.Block.Root())
		os.Exit(11)
	}
	if crossReceiptRoot != payload.Block.ReceiptHash() {
		fmt.Fprintf(os.Stderr, "stateless self-validation receipt root mismatch (cross: %x local: %x)\n", crossReceiptRoot, payload.Block.ReceiptHash())
		os.Exit(12)
	}
}
