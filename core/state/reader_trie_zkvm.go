// Copyright 2024 The go-ethereum Authors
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

package state

import (
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/trie"
)

// The MPT reader's tries are only read, each account and slot once (the
// state objects cache them), and on a zkVM guest decoding a node into the
// trie costs far more than the raw walk that follows one child: an account
// read resolved some eight nodes at 25,000 steps each on ZisK. The reads go
// through Trie.Lookup, which walks the node blobs and resolves nothing, when
// the trie is a Merkle-Patricia one.

func readAccount(tr Trie, addr common.Address) (*types.StateAccount, error) {
	if st, ok := tr.(*trie.StateTrie); ok {
		return st.LookupAccount(addr)
	}
	return tr.GetAccount(addr)
}

func readStorage(tr Trie, addr common.Address, key []byte) ([]byte, error) {
	if st, ok := tr.(*trie.StateTrie); ok {
		return st.LookupStorage(addr, key)
	}
	return tr.GetStorage(addr, key)
}
