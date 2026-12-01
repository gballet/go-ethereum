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

//go:build !zkvm

package state

import (
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
)

// The MPT reader's trie reads resolve the nodes on the way into its tries,
// where later reads along the same paths find them (see reader_trie_zkvm.go
// for the other choice).

func readAccount(tr Trie, addr common.Address) (*types.StateAccount, error) {
	return tr.GetAccount(addr)
}

func readStorage(tr Trie, addr common.Address, key []byte) ([]byte, error) {
	return tr.GetStorage(addr, key)
}
