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
	"encoding/binary"
	"errors"
	"math/big"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
)

// The input of a stateless guest, as the execution specifications define it
// for EIP-8025 (ethereum/execution-specs, forks/amsterdam/stateless.py): the
// identifier of a schema, then the SSZ encoding of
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
// which is what engine_newPayload is given, with the witness that lets the
// payload be executed without the chain.

const (
	// schemaAmsterdam identifies the one schema there is: the number of the
	// fork (0x15, Amsterdam) and the revision of its schema (1).
	schemaAmsterdam = 0x1501

	// schemaSize is the size of the identifier, which is big endian.
	schemaSize = 2

	// The limits of the SSZ lists. An input that exceeds one does not decode.
	maxExtraDataSize   = 32
	maxVersionedHashes = 4096
	maxWitnessHeaders  = 256
	maxHeaderSize      = 1 << 10
	maxWitnessNodeSize = 1 << 10
	maxCodeSize        = 1 << 16
)

var errSchema = errors.New("unsupported stateless input schema")

// statelessInput is a decoded stateless input. Its byte slices are slices of
// the input.
type statelessInput struct {
	// The payload request. Header is the header that the payload gives: it
	// lacks what the header says of the body, of the requests and of the
	// parent beacon block (see block).
	Header          *types.Header
	BlockHash       common.Hash
	Transactions    [][]byte
	Withdrawals     []*types.Withdrawal
	AccessList      []byte // RLP
	VersionedHashes []common.Hash
	BeaconRoot      common.Hash
	Requests        [][]byte // one for each type that has requests: the type, then the requests

	// RequestRoot is the SSZ root of the payload request: what identifies it
	// to the consensus layer.
	RequestRoot common.Hash

	// The witness: trie nodes, contract codes, and the RLP encodings of the
	// headers of the block's ancestors, oldest first, its parent last.
	State   [][]byte
	Codes   [][]byte
	Headers [][]byte

	ChainID uint64
}

// decodeStatelessInput decodes a stateless input and computes the root of its
// payload request.
func decodeStatelessInput(input []byte) (*statelessInput, error) {
	if len(input) < schemaSize || binary.BigEndian.Uint16(input) != schemaAmsterdam {
		return nil, errSchema
	}
	// StatelessInput: new_payload_request, witness, chain_id.
	enc := input[schemaSize:]
	fields, err := sszFields(enc, 16, 0, 4)
	if err != nil {
		return nil, err
	}
	in := &statelessInput{ChainID: binary.LittleEndian.Uint64(enc[8:])}
	if err := in.decodeRequest(fields[0]); err != nil {
		return nil, err
	}
	if err := in.decodeWitness(fields[1]); err != nil {
		return nil, err
	}
	return in, nil
}

// decodeRequest decodes a NewPayloadRequest: execution_payload,
// versioned_hashes, parent_beacon_block_root, execution_requests.
func (in *statelessInput) decodeRequest(enc []byte) error {
	fields, err := sszFields(enc, 44, 0, 4, 40)
	if err != nil {
		return err
	}
	payloadRoot, err := in.decodePayload(fields[0])
	if err != nil {
		return err
	}
	count, err := sszCount(fields[1], common.HashLength, maxVersionedHashes)
	if err != nil {
		return err
	}
	in.VersionedHashes = make([]common.Hash, count)
	for i := range in.VersionedHashes {
		copy(in.VersionedHashes[i][:], fields[1][i*common.HashLength:])
	}
	hashesRoot := sszMixIn(sszMerkleize(sszPack(fields[1]), sszDepth(maxVersionedHashes)), uint64(count))

	copy(in.BeaconRoot[:], enc[8:40])

	requestsRoot, err := in.decodeRequests(fields[2])
	if err != nil {
		return err
	}
	in.RequestRoot = sszProgressiveContainerRoot(payloadRoot, hashesRoot, in.BeaconRoot, requestsRoot)
	return nil
}

// The fixed part of an ExecutionPayload: the position of each field in it,
// or of its offset if its size varies.
const (
	payloadParentHash    = 0
	payloadFeeRecipient  = 32
	payloadStateRoot     = 52
	payloadReceiptsRoot  = 84
	payloadLogsBloom     = 116
	payloadPrevRandao    = 372
	payloadBlockNumber   = 404
	payloadGasLimit      = 412
	payloadGasUsed       = 420
	payloadTimestamp     = 428
	payloadExtraData     = 436 // offset
	payloadBaseFee       = 440
	payloadBlockHash     = 472
	payloadTransactions  = 504 // offset
	payloadWithdrawals   = 508 // offset
	payloadBlobGasUsed   = 512
	payloadExcessBlobGas = 520
	payloadAccessList    = 528 // offset
	payloadSlotNumber    = 532
	payloadFixedSize     = 540
)

// withdrawalFields are the sizes of the fields of a Withdrawal: index,
// validator_index, address, amount.
var withdrawalFields = []int{8, 8, common.AddressLength, 8}

// decodePayload decodes an ExecutionPayload and returns its root.
func (in *statelessInput) decodePayload(enc []byte) (common.Hash, error) {
	fields, err := sszFields(enc, payloadFixedSize, payloadExtraData, payloadTransactions, payloadWithdrawals, payloadAccessList)
	if err != nil {
		return common.Hash{}, err
	}
	extra, withdrawals, accessList := fields[0], fields[2], fields[3]
	if len(extra) > maxExtraDataSize {
		return common.Hash{}, errSSZ
	}
	txs, err := sszList(fields[1], 0)
	if err != nil {
		return common.Hash{}, err
	}
	const withdrawalSize = 8 + 8 + common.AddressLength + 8
	count, err := sszCount(withdrawals, withdrawalSize, 0)
	if err != nil {
		return common.Hash{}, err
	}
	var (
		u64          = func(at int) uint64 { return binary.LittleEndian.Uint64(enc[at:]) }
		blobGasUsed  = u64(payloadBlobGasUsed)
		excessBlob   = u64(payloadExcessBlobGas)
		slotNumber   = u64(payloadSlotNumber)
		baseFee      [32]byte // big endian
		txRoots      = make([]common.Hash, len(txs))
		withdrawRoot = make([]common.Hash, count)
	)
	for i, b := range enc[payloadBaseFee : payloadBaseFee+32] {
		baseFee[31-i] = b
	}
	in.Header = &types.Header{
		ParentHash:    common.Hash(enc[payloadParentHash:]),
		UncleHash:     types.EmptyUncleHash,
		Coinbase:      common.Address(enc[payloadFeeRecipient:]),
		Root:          common.Hash(enc[payloadStateRoot:]),
		ReceiptHash:   common.Hash(enc[payloadReceiptsRoot:]),
		Bloom:         types.Bloom(enc[payloadLogsBloom:]),
		Difficulty:    new(big.Int),
		Number:        new(big.Int).SetUint64(u64(payloadBlockNumber)),
		GasLimit:      u64(payloadGasLimit),
		GasUsed:       u64(payloadGasUsed),
		Time:          u64(payloadTimestamp),
		Extra:         extra,
		MixDigest:     common.Hash(enc[payloadPrevRandao:]),
		BaseFee:       new(big.Int).SetBytes(baseFee[:]),
		BlobGasUsed:   &blobGasUsed,
		ExcessBlobGas: &excessBlob,
		SlotNumber:    &slotNumber,
	}
	in.BlockHash = common.Hash(enc[payloadBlockHash:])
	in.Transactions = txs
	in.AccessList = accessList
	in.Withdrawals = make([]*types.Withdrawal, count)
	for i := range in.Withdrawals {
		w := withdrawals[i*withdrawalSize : (i+1)*withdrawalSize]
		in.Withdrawals[i] = &types.Withdrawal{
			Index:     binary.LittleEndian.Uint64(w),
			Validator: binary.LittleEndian.Uint64(w[8:]),
			Address:   common.Address(w[16:]),
			Amount:    binary.LittleEndian.Uint64(w[16+common.AddressLength:]),
		}
		withdrawRoot[i] = sszFixedContainerRoot(w, withdrawalFields)
	}
	for i, tx := range txs {
		txRoots[i] = sszProgressiveBytesRoot(tx)
	}
	chunk := func(at, size int) common.Hash { return sszChunk(enc[at : at+size]) }
	return sszProgressiveContainerRoot(
		chunk(payloadParentHash, 32),
		chunk(payloadFeeRecipient, common.AddressLength),
		chunk(payloadStateRoot, 32),
		chunk(payloadReceiptsRoot, 32),
		sszBytesRoot(enc[payloadLogsBloom:payloadLogsBloom+types.BloomByteLength]),
		chunk(payloadPrevRandao, 32),
		chunk(payloadBlockNumber, 8),
		chunk(payloadGasLimit, 8),
		chunk(payloadGasUsed, 8),
		chunk(payloadTimestamp, 8),
		sszByteListRoot(extra, maxExtraDataSize),
		chunk(payloadBaseFee, 32),
		chunk(payloadBlockHash, 32),
		sszProgressiveListRoot(txRoots),
		sszProgressiveListRoot(withdrawRoot),
		chunk(payloadBlobGasUsed, 8),
		chunk(payloadExcessBlobGas, 8),
		sszProgressiveBytesRoot(accessList),
		chunk(payloadSlotNumber, 8),
	), nil
}

// requestFields are the sizes of the fields of an execution request, by the
// type of the request, which is also its position in ExecutionRequests:
// deposits, withdrawals, consolidations, builder deposits and builder exits.
var requestFields = [][]int{
	{48, 32, 8, 96, 8},             // pubkey, withdrawal_credentials, amount, signature, index
	{common.AddressLength, 48, 8},  // source_address, validator_pubkey, amount
	{common.AddressLength, 48, 48}, // source_address, source_pubkey, target_pubkey
	{48, 32, 8, 96},                // pubkey, withdrawal_credentials, amount, signature
	{common.AddressLength, 48},     // source_address, pubkey
}

// decodeRequests decodes an ExecutionRequests, a list of requests for each
// type, and returns its root. The engine API has the requests of a type as
// one byte string, the type and then the requests: as SSZ has them, the type
// apart, since a request is made of fixed-size fields only.
func (in *statelessInput) decodeRequests(enc []byte) (common.Hash, error) {
	lists, err := sszFields(enc, len(requestFields)*sszOffsetSize, 0, 4, 8, 12, 16)
	if err != nil {
		return common.Hash{}, err
	}
	in.Requests = [][]byte{}
	roots := make([]common.Hash, len(lists))
	for typ, list := range lists {
		size := 0
		for _, field := range requestFields[typ] {
			size += field
		}
		count, err := sszCount(list, size, 0)
		if err != nil {
			return common.Hash{}, err
		}
		items := make([]common.Hash, count)
		for i := range items {
			items[i] = sszFixedContainerRoot(list[i*size:(i+1)*size], requestFields[typ])
		}
		roots[typ] = sszProgressiveListRoot(items)
		if count > 0 {
			request := make([]byte, 1+len(list))
			request[0] = byte(typ)
			copy(request[1:], list)
			in.Requests = append(in.Requests, request)
		}
	}
	return sszProgressiveContainerRoot(roots...), nil
}

// decodeWitness decodes an ExecutionWitness: state, codes, headers.
func (in *statelessInput) decodeWitness(enc []byte) (err error) {
	fields, err := sszFields(enc, 12, 0, 4, 8)
	if err != nil {
		return err
	}
	if in.State, err = sszByteLists(fields[0], 0, maxWitnessNodeSize); err != nil {
		return err
	}
	if in.Codes, err = sszByteLists(fields[1], 0, maxCodeSize); err != nil {
		return err
	}
	in.Headers, err = sszByteLists(fields[2], maxWitnessHeaders, maxHeaderSize)
	return err
}
