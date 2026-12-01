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

// A zkVM guest parses the GODEBUG defaults at start-up; the settings the
// go.mod's Go version would keep at their older values are none it uses, so
// the baseline is the toolchain's and the list is empty.
//
//go:debug default=go1.26
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime/debug"
	"slices"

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
		size := 1
		switch b := items[0]; {
		case b < 0x80:
		case b < 0xb8:
			size += int(b - 0x80)
		case b < 0xc0:
			ll := int(b - 0xb7)
			if len(items) < 1+ll {
				return n
			}
			l := 0
			for _, d := range items[1 : 1+ll] {
				l = l<<8 | int(d)
			}
			size = 1 + ll + l // header, length, content
		default:
			return n
		}
		if size > len(items) {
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
		*field = make([]hexutil.Bytes, 0, countStrings(items))
		for len(items) > 0 {
			var item []byte
			if item, items, err = rlp.SplitString(items); err != nil {
				return nil, err
			}
			*field = append(*field, item)
		}
	}
	return w, nil
}

func init() {
	debug.SetGCPercent(-1) // Disable garbage collection
}

func main() {
	growStack()
	input := getInput()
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

// growStack grows the goroutine's stack to its working size while the stack
// is two frames deep. Go grows a stack by copying it and adjusting every
// frame, which deep in the EVM cost a zkVM guest some 350,000 instructions
// per doubling, three doublings on the example block; a frame this large
// grows it now, in one go, at under half of one. (The stack is never
// shrunk: the garbage collector, which would, is off.)
//
//go:noinline
func growStack() byte {
	var frame [120 << 10]byte
	return touch(frame[:])
}

//go:noinline
func touch(b []byte) byte { return b[0] + b[len(b)-1] }
