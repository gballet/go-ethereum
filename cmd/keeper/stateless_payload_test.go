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
	"bytes"
	"context"
	"encoding/binary"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/cmd/keeper/internal/statelessinput"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/consensus/beacon"
	"github.com/ethereum/go-ethereum/consensus/ethash"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params"
)

// TestStatelessInputBeforeAmsterdam checks the stateless input of a block of
// a fork before Amsterdam, whose schema the execution specifications do not
// have: a block with transactions, a withdrawal and requests is made on a
// chain of that fork, turned into the input with the witness that the chain
// makes for it, and validated.
func TestStatelessInputBeforeAmsterdam(t *testing.T) {
	for _, fork := range []byte{forkPrague, forkOsaka, forkBPO2} {
		testStatelessInputBeforeAmsterdam(t, fork)
	}
}

func testStatelessInputBeforeAmsterdam(t *testing.T, fork byte) {
	const chainID = 1337
	var (
		key, _ = crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
		sender = crypto.PubkeyToAddress(key.PublicKey)
		config = statelessChainConfig(fork, chainID)
		signer = types.LatestSigner(config)
		engine = beacon.New(ethash.NewFaker())
		gwei   = big.NewInt(params.GWei)
		gspec  = &core.Genesis{
			Config: config,
			Alloc: types.GenesisAlloc{
				sender:                           {Balance: new(big.Int).Mul(gwei, gwei)},
				params.BeaconRootsAddress:        {Nonce: 1, Code: params.BeaconRootsCode},
				params.HistoryStorageAddress:     {Nonce: 1, Code: params.HistoryStorageCode},
				params.WithdrawalQueueAddress:    {Nonce: 1, Code: params.WithdrawalQueueCode},
				params.ConsolidationQueueAddress: {Nonce: 1, Code: params.ConsolidationQueueCode},
			},
		}
		send = func(b *core.BlockGen, to common.Address, value *big.Int, data []byte) {
			b.AddTx(types.MustSignNewTx(key, signer, &types.DynamicFeeTx{
				ChainID:   config.ChainID,
				Nonce:     b.TxNonce(sender),
				To:        &to,
				Gas:       500_000,
				GasFeeCap: new(big.Int).Mul(big.NewInt(5), gwei),
				GasTipCap: big.NewInt(2),
				Value:     value,
				Data:      data,
			}))
		}
	)
	_, blocks, _ := core.GenerateChainWithGenesis(gspec, engine, 2, func(i int, b *core.BlockGen) {
		send(b, common.Address{0xaa}, gwei, nil)
		if i == 0 {
			return
		}
		// A withdrawal request and a consolidation request.
		send(b, params.WithdrawalQueueAddress, gwei, common.FromHex("b917cfdc0d25b72d55cf94db328e1629b7f4fde2c30cdacf873b664416f76a0c7f7cc50c9f72a3cb84be88144cde91250000000000000d80"))
		send(b, params.ConsolidationQueueAddress, gwei, common.FromHex("b917cfdc0d25b72d55cf94db328e1629b7f4fde2c30cdacf873b664416f76a0c7f7cc50c9f72a3cb84be88144cde9125b9812f7d0b1f2f969b52bbb2d316b0c2fa7c9dba85c428c5e6c27766bcc4b0c6e874702ff1eb1c7024b08524a9771601"))
		b.AddWithdrawal(&types.Withdrawal{Index: 7, Validator: 9, Address: common.Address{0xbb}, Amount: 3})
	})
	chain, err := core.NewBlockChain(rawdb.NewMemoryDatabase(), gspec, engine, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer chain.Stop()
	if _, err := chain.InsertChain(blocks[:1]); err != nil {
		t.Fatal(err)
	}
	block := blocks[1]
	witness, err := chain.InsertBlockWithoutSetHead(context.Background(), block, true)
	if err != nil {
		t.Fatal(err)
	}
	input, err := statelessinput.FromBlock(config, block, witness.ToExtWitness())
	if err != nil {
		t.Fatal(err)
	}
	if input[0] != fork || input[1] != schemaRevision {
		t.Fatalf("fork %#x: schema %x", fork, input[:schemaSize])
	}
	in, err := decodeStatelessInput(input)
	if err != nil {
		t.Fatal(err)
	}
	if in.BlockHash != block.Hash() || len(in.Transactions) != 3 || len(in.Withdrawals) != 1 || len(in.Requests) != 2 || in.ChainID != chainID || len(in.Headers) != 1 {
		t.Fatalf("fork %#x: the input does not decode to the block and the witness it was made of", fork)
	}
	output, err := runStatelessGuest(input)
	if err != nil {
		t.Fatalf("fork %#x: the block is not valid: %v", fork, err)
	}
	want := append(in.RequestRoot.Bytes(), 1)
	want = binary.LittleEndian.AppendUint64(want, chainID)
	want = binary.LittleEndian.AppendUint16(want, uint16(fork)<<8|schemaRevision)
	if !bytes.Equal(output[:], want) {
		t.Fatalf("fork %#x: output %x, want %x", fork, output, want)
	}
	// The identifier of the schema says what the input is made of: the
	// payload of this fork is not that of Amsterdam, and the input is not
	// one under that identifier. The forks before Prague have other
	// requests, or none.
	for _, other := range []byte{forkAmsterdam, forkPrague - 1} {
		tampered := bytes.Clone(input)
		tampered[0] = other
		if output, err = runStatelessGuest(tampered); err == nil || output != [statelessResultSize]byte{} {
			t.Errorf("input of fork %#x as one of fork %#x: output %x, error %v", fork, other, output, err)
		}
	}
	// A request that the block does not commit to: the last byte of the
	// requests, which the witness follows, is that of a public key.
	tampered := bytes.Clone(input)
	end := schemaSize + int(binary.LittleEndian.Uint32(tampered[schemaSize+4:]))
	tampered[end-1] ^= 1
	if output, err = runStatelessGuest(tampered); err == nil || output[common.HashLength] != 0 || bytes.Equal(output[:common.HashLength], in.RequestRoot[:]) {
		t.Errorf("fork %#x, tampered request: output %x, error %v", fork, output, err)
	}
}
