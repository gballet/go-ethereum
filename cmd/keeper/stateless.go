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

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/stateless"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/ethereum/go-ethereum/trie"
)

// statelessResultSize is the size of the output of a stateless guest, the SSZ
// encoding of
//
//	StatelessValidationResult {
//		new_payload_request_root: Bytes32
//		successful_validation: boolean
//		chain_id: uint64
//		schema_id: uint16
//	}
const statelessResultSize = common.HashLength + 1 + 8 + 2

// runStatelessGuest validates a stateless input and returns the output that
// the execution specifications define for it (run_stateless_guest): the root
// of the payload request, whether the payload is valid, and the chain and the
// schema of the input. Of an input that does not decode, nothing can be said:
// the output is all zeros.
//
// The error says why the input does not decode or why the payload is not
// valid. It is not part of the output.
func runStatelessGuest(input []byte) (output [statelessResultSize]byte, err error) {
	in, err := decodeStatelessInput(input)
	if err != nil {
		return output, err
	}
	copy(output[:], in.RequestRoot[:])
	binary.LittleEndian.PutUint64(output[common.HashLength+1:], in.ChainID)
	binary.LittleEndian.PutUint16(output[common.HashLength+9:], in.schema())
	if err = in.verify(); err == nil {
		output[common.HashLength] = 1
	}
	return output, err
}

// verify tells whether the payload is valid: whether a node that has the
// chain would accept it from engine_newPayload.
func (in *statelessInput) verify() (err error) {
	// Whatever keeps the payload from being validated makes it invalid.
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	// The headers of the witness are a chain that ends with the parent of the
	// block: its state is where the execution starts, and the hashes of the
	// others are what BLOCKHASH returns.
	n := len(in.Headers)
	if n == 0 {
		return errors.New("witness has no headers")
	}
	witness := &stateless.ExtWitness{
		Headers: make([]*types.Header, n), // newest first
		Codes:   make([]hexutil.Bytes, len(in.Codes)),
		State:   make([]hexutil.Bytes, len(in.State)),
	}
	var last common.Hash
	for i, enc := range in.Headers {
		header := new(types.Header)
		if err := rlp.DecodeBytes(enc, header); err != nil {
			return fmt.Errorf("witness header %d: %w", i, err)
		}
		if i > 0 && header.ParentHash != last {
			return fmt.Errorf("witness header %d does not follow the one before it", i)
		}
		last = crypto.Keccak256Hash(enc)
		witness.Headers[n-1-i] = header
	}
	for i, code := range in.Codes {
		witness.Codes[i] = code
	}
	for i, node := range in.State {
		witness.State[i] = node
	}
	block, err := in.block()
	if err != nil {
		return err
	}
	if block.ParentHash() != last {
		return errors.New("witness headers do not end with the parent of the block")
	}
	// The header's requests hash is the hash of in.Requests: see block.
	return core.VerifyStateless(context.Background(), statelessChainConfig(in.Fork, in.ChainID), vm.Config{}, block, in.Requests, witness)
}

// block returns the block that the payload request describes, as
// engine_newPayload makes it: the header of the payload, completed with what
// the transactions, the withdrawals, the requests and the access list hash
// to. The payload has the hash of that block, which commits to all of it.
//
// The access list that a payload has from Amsterdam on is not decoded: the
// execution builds the block's own, whose hash must be the one in the header,
// which is the hash of the payload's.
func (in *statelessInput) block() (*types.Block, error) {
	var (
		txs   = make([]*types.Transaction, len(in.Transactions))
		blobs int
	)
	for i, enc := range in.Transactions {
		txs[i] = new(types.Transaction)
		if err := txs[i].UnmarshalBinary(enc); err != nil {
			return nil, fmt.Errorf("transaction %d: %w", i, err)
		}
		// The consensus layer says which blobs the block has, from the
		// commitments it holds: they are those of the transactions.
		for _, hash := range txs[i].BlobHashes() {
			if blobs == len(in.VersionedHashes) || in.VersionedHashes[blobs] != hash {
				return nil, fmt.Errorf("transaction %d: blob hash %x is not versioned hash %d", i, hash, blobs)
			}
			blobs++
		}
	}
	if blobs != len(in.VersionedHashes) {
		return nil, fmt.Errorf("%d versioned hashes, %d blobs", len(in.VersionedHashes), blobs)
	}
	var (
		header       = in.Header
		requestsHash = types.CalcRequestsHash(in.Requests)
	)
	header.ParentBeaconRoot = &in.BeaconRoot
	header.RequestsHash = &requestsHash
	if in.amsterdam() {
		accessList := crypto.Keccak256Hash(in.AccessList)
		header.BlockAccessListHash = &accessList
	}

	block := types.NewBlockFromBody(header, types.Body{Transactions: txs, Withdrawals: in.Withdrawals}, trie.NewStackTrie(nil))
	if hash := block.Hash(); hash != in.BlockHash {
		return nil, fmt.Errorf("block hash is %x, payload has %x", hash, in.BlockHash)
	}
	return block, nil
}
