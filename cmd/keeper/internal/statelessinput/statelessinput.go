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

// Package statelessinput makes the stateless input of a zkVM guest (EIP-8025)
// out of a block and its witness: the input that the execution specifications
// define for Amsterdam, as the guests that take it (reth's, ethrex's and the
// others of github.com/eth-act/ere-guests) extend it to the blocks of the
// forks before, see cmd/keeper/stateless_input.go.
//
// It is for the host: the keeper decodes that input and does not encode it.
package statelessinput

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/consensus"
	"github.com/ethereum/go-ethereum/consensus/beacon"
	"github.com/ethereum/go-ethereum/consensus/ethash"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/stateless"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/params/forks"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/ethereum/go-ethereum/triedb"
)

// The numbers of the forks in the identifier of a schema, which is the
// number and then the revision of the schema.
const (
	Prague    = 0x11
	Osaka     = 0x12
	BPO1      = 0x13
	BPO2      = 0x14
	Amsterdam = 0x15

	revision = 1
)

// Fork returns the number that the schema of a block of the given time has
// on the chain of config.
func Fork(config *params.ChainConfig, time uint64) (byte, error) {
	switch fork := config.LatestFork(time); fork {
	case forks.Prague:
		return Prague, nil
	case forks.Osaka:
		return Osaka, nil
	case forks.BPO1:
		return BPO1, nil
	case forks.BPO2:
		return BPO2, nil
	default:
		return 0, fmt.Errorf("no stateless input for a block of %v", fork)
	}
}

// FromBlock returns the stateless input for a block of the chain of config,
// with the witness that it is to be validated with.
//
// The requests of the block, which the consensus layer has and the block
// commits to without holding them, are those that its execution makes.
func FromBlock(config *params.ChainConfig, block *types.Block, witness *stateless.ExtWitness) ([]byte, error) {
	fork, err := Fork(config, block.Time())
	if err != nil {
		return nil, err
	}
	requests, err := executionRequests(config, block, witness)
	if err != nil {
		return nil, err
	}
	if hash := types.CalcRequestsHash(requests); block.RequestsHash() == nil || hash != *block.RequestsHash() {
		return nil, fmt.Errorf("the execution makes requests of hash %x, the block has %v", hash, block.RequestsHash())
	}
	return Encode(fork, config.ChainID.Uint64(), block, requests, witness)
}

// Encode returns the stateless input for a block of a fork from Prague to
// BPO2: the identifier of the schema of that fork, then
//
//	StatelessInput {
//		new_payload_request: NewPayloadRequest {
//			execution_payload, versioned_hashes,
//			parent_beacon_block_root, execution_requests
//		}
//		witness: ExecutionWitness { state, codes, headers }
//		chain_id: uint64
//	}
//
// requests are the requests of the block as the engine API has them: for
// each type that has any, the type and then the requests.
func Encode(fork byte, chainID uint64, block *types.Block, requests [][]byte, witness *stateless.ExtWitness) ([]byte, error) {
	if fork < Prague || fork > BPO2 {
		return nil, fmt.Errorf("no stateless input for fork %#x", fork)
	}
	header := block.Header()
	if header.BlobGasUsed == nil || header.ExcessBlobGas == nil || header.ParentBeaconRoot == nil || header.BaseFee == nil || block.Withdrawals() == nil {
		return nil, errors.New("block lacks what a block of Cancun has")
	}
	var (
		txs         = make([][]byte, len(block.Transactions()))
		hashes      []byte
		withdrawals []byte
		baseFee     = make([]byte, 32) // little endian
		lists       [3][]byte          // deposits, withdrawals, consolidations
		last        = -1
	)
	for i, tx := range block.Transactions() {
		enc, err := tx.MarshalBinary()
		if err != nil {
			return nil, err
		}
		txs[i] = enc
		for _, hash := range tx.BlobHashes() {
			hashes = append(hashes, hash[:]...)
		}
	}
	for _, w := range block.Withdrawals() {
		withdrawals = binary.LittleEndian.AppendUint64(withdrawals, w.Index)
		withdrawals = binary.LittleEndian.AppendUint64(withdrawals, w.Validator)
		withdrawals = append(withdrawals, w.Address[:]...)
		withdrawals = binary.LittleEndian.AppendUint64(withdrawals, w.Amount)
	}
	for i, b := range header.BaseFee.FillBytes(make([]byte, 32)) {
		baseFee[31-i] = b
	}
	// A request is made of fixed-size fields, in the order that SSZ has
	// them: the requests of a type are its list as they are.
	for _, request := range requests {
		if len(request) < 2 || int(request[0]) >= len(lists) || int(request[0]) <= last {
			return nil, fmt.Errorf("unexpected requests of type %x", request[:min(len(request), 1)])
		}
		last = int(request[0])
		lists[last] = request[1:]
	}
	payload := container(
		fixed(header.ParentHash[:]),
		fixed(header.Coinbase[:]),
		fixed(header.Root[:]),
		fixed(header.ReceiptHash[:]),
		fixed(header.Bloom[:]),
		fixed(header.MixDigest[:]),
		fixed(uint64le(header.Number.Uint64())),
		fixed(uint64le(header.GasLimit)),
		fixed(uint64le(header.GasUsed)),
		fixed(uint64le(header.Time)),
		variable(header.Extra),
		fixed(baseFee),
		fixed(block.Hash().Bytes()),
		variable(list(txs)),
		variable(withdrawals),
		fixed(uint64le(*header.BlobGasUsed)),
		fixed(uint64le(*header.ExcessBlobGas)),
	)
	request := container(
		variable(payload),
		variable(hashes),
		fixed(header.ParentBeaconRoot[:]),
		variable(container(variable(lists[0]), variable(lists[1]), variable(lists[2]))),
	)
	// The headers of the witness: oldest first, the parent of the block last.
	sorted := slices.Clone(witness.Headers)
	slices.SortFunc(sorted, func(a, b *types.Header) int { return a.Number.Cmp(b.Number) })
	if n := len(sorted); n == 0 || sorted[n-1].Hash() != block.ParentHash() {
		return nil, errors.New("witness lacks the header of the parent of the block")
	}
	headers := make([][]byte, len(sorted))
	for i, h := range sorted {
		enc, err := rlp.EncodeToBytes(h)
		if err != nil {
			return nil, err
		}
		headers[i] = enc
	}
	nodes, codes := make([][]byte, len(witness.State)), make([][]byte, len(witness.Codes))
	for i, node := range witness.State {
		nodes[i] = node
	}
	for i, code := range witness.Codes {
		codes[i] = code
	}
	input := container(
		variable(request),
		variable(container(variable(list(nodes)), variable(list(codes)), variable(list(headers)))),
		fixed(uint64le(chainID)),
	)
	return append([]byte{fork, revision}, input...), nil
}

// field is a field of a container: its encoding, and whether the size of
// that varies, so that the container has an offset in its place.
type field struct {
	enc      []byte
	variable bool
}

func fixed(enc []byte) field    { return field{enc, false} }
func variable(enc []byte) field { return field{enc, true} }

func uint64le(v uint64) []byte { return binary.LittleEndian.AppendUint64(nil, v) }

// container returns the SSZ encoding of a container: the fields of a fixed
// size and the offsets of the others, then the others.
func container(fields ...field) []byte {
	size, total := 0, 0
	for _, f := range fields {
		if f.variable {
			size += 4
		} else {
			size += len(f.enc)
		}
		total += len(f.enc)
	}
	enc := make([]byte, 0, size+total)
	offset := size
	for _, f := range fields {
		if f.variable {
			enc = binary.LittleEndian.AppendUint32(enc, uint32(offset))
			offset += len(f.enc)
		} else {
			enc = append(enc, f.enc...)
		}
	}
	for _, f := range fields {
		if f.variable {
			enc = append(enc, f.enc...)
		}
	}
	return enc
}

// list returns the SSZ encoding of a list of byte lists: an offset for each
// one, then the lists.
func list(items [][]byte) []byte {
	fields := make([]field, len(items))
	for i, item := range items {
		fields[i] = variable(item)
	}
	return container(fields...)
}

// executionRequests executes the block on its witness and returns the
// requests that it makes.
func executionRequests(config *params.ChainConfig, block *types.Block, witness *stateless.ExtWitness) ([][]byte, error) {
	parent := slices.IndexFunc(witness.Headers, func(h *types.Header) bool { return h.Hash() == block.ParentHash() })
	if parent < 0 {
		return nil, errors.New("witness lacks the header of the parent of the block")
	}
	memdb := witness.MakeHashDB()
	db, err := state.New(witness.Headers[parent].Root, state.NewDatabase(triedb.NewDatabase(memdb, triedb.HashDefaults), state.NewCodeDB(memdb)))
	if err != nil {
		return nil, err
	}
	chain := &headers{config: config, engine: beacon.New(ethash.NewFaker()), byHash: make(map[common.Hash]*types.Header)}
	for _, h := range witness.Headers {
		chain.byHash[h.Hash()] = h
	}
	res, err := core.NewStateProcessor(chain).Process(context.Background(), block, db, nil, nil, vm.Config{}, nil, nil)
	if err != nil {
		return nil, err
	}
	if err := db.Error(); err != nil {
		return nil, fmt.Errorf("witness is incomplete: %w", err)
	}
	return res.Requests, nil
}

// headers is the chain that a block is executed on: the headers of its
// witness.
type headers struct {
	config *params.ChainConfig
	engine consensus.Engine
	byHash map[common.Hash]*types.Header
}

func (c *headers) Config() *params.ChainConfig  { return c.config }
func (c *headers) Engine() consensus.Engine     { return c.engine }
func (c *headers) CurrentHeader() *types.Header { return nil }

func (c *headers) GetHeaderByHash(hash common.Hash) *types.Header { return c.byHash[hash] }

func (c *headers) GetHeader(hash common.Hash, number uint64) *types.Header {
	if h := c.byHash[hash]; h != nil && h.Number.Uint64() == number {
		return h
	}
	return nil
}

func (c *headers) GetHeaderByNumber(number uint64) *types.Header {
	for _, h := range c.byHash {
		if h.Number.Uint64() == number {
			return h
		}
	}
	return nil
}
