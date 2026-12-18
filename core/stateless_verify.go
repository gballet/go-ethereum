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

package core

import (
	"context"
	"errors"
	"fmt"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/lru"
	"github.com/ethereum/go-ethereum/consensus"
	"github.com/ethereum/go-ethereum/consensus/beacon"
	"github.com/ethereum/go-ethereum/consensus/ethash"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/triedb"
)

// VerifyStateless validates a block the way a node does when it imports one,
// from a witness instead of a chain and a state: the header against its
// parent, the body against the header, and the execution against everything
// the header commits to, the state root and the receipt root included.
// ExecuteStateless leaves those two roots to its caller, whose block comes
// without them; an execution payload has them.
//
// The witness is all there is. Whatever the block reads and the witness lacks
// invalidates the block, where a node would read it as absent: an account, a
// storage slot, a contract's code, or the header of an ancestor whose hash is
// asked for.
//
// The requests hash of a block made from an execution payload is the hash of
// the requests that came with it. A caller that made the block so passes
// those requests, and the ones of the execution are compared with them
// instead of being hashed as well; one that passes nil has them hashed.
func VerifyStateless(ctx context.Context, config *params.ChainConfig, vmconfig vm.Config, block *types.Block, requests [][]byte, witness StatelessWitness) error {
	memdb := witness.MakeHashDB()
	chain := &statelessChain{HeaderChain: &HeaderChain{
		config:      config,
		chainDb:     memdb,
		headerCache: lru.NewCache[common.Hash, *types.Header](256),
		engine:      beacon.New(ethash.NewFaker()),
	}}
	// The header, against its parent.
	if block.NumberU64() == 0 {
		return errors.New("genesis block")
	}
	if err := chain.engine.VerifyHeader(chain, block.Header()); err != nil {
		return err
	}
	parent := chain.GetHeader(block.ParentHash(), block.NumberU64()-1)
	if parent == nil {
		return consensus.ErrUnknownAncestor
	}

	// The body, against the header.
	if config.IsOsaka(block.Number(), block.Time()) && block.Size() > params.MaxBlockSize {
		return ErrBlockOversized
	}
	if len(block.Uncles()) > 0 {
		return errors.New("uncles not allowed")
	}
	if err := validateBody(config, block); err != nil {
		return err
	}
	// The execution, from the state the parent left. Nothing is known of the
	// nodes of a witness but their hashes.
	nodes := triedb.NewDatabase(memdb, &triedb.Config{HashDB: triedb.HashDefaults.HashDB, Untrusted: true})
	db, err := state.New(parent.Root, state.NewDatabase(nodes, state.NewCodeDB(memdb)))
	if err != nil {
		return err
	}
	res, err := NewStateProcessor(chain).Process(ctx, block, db, nil, nil, vmconfig, nil, nil)
	if err != nil {
		return err
	}
	if err := NewBlockValidator(config, nil).validateState(block, db, res, false, requests, nil); err != nil {
		return err
	}
	// A read that failed gave the execution an empty account, slot or code,
	// and the roots can come out right all the same.
	if err := db.Error(); err != nil {
		return fmt.Errorf("witness is incomplete: %w", err)
	}
	if chain.missing {
		return errors.New("witness is incomplete: missing ancestor header")
	}
	return nil
}

// statelessChain is the chain that VerifyStateless executes on: the headers
// of the witness and no others. It remembers that BLOCKHASH was asked for
// the hash of an ancestor whose header the witness lacks.
type statelessChain struct {
	*HeaderChain
	missing bool
}

// getHashFn returns what BLOCKHASH gets the hash of an ancestor of ref from.
// A chain knows the hash of a block from the header of the next one. Here the
// witness must have the header of the block itself, as the hashes that the
// execution specifications give BLOCKHASH are those of the witness headers.
func (c *statelessChain) getHashFn(ref *types.Header) func(n uint64) common.Hash {
	getHash := GetHashFn(ref, c.HeaderChain)
	return func(n uint64) common.Hash {
		hash := getHash(n)
		if n < ref.Number.Uint64() && c.HeaderChain.GetHeader(hash, n) == nil {
			c.missing = true
		}
		return hash
	}
}
