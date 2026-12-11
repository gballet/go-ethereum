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

package state

import (
	"bytes"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/triedb"
)

// TestCodeWrittenThenRead checks that a code which the block writes serves
// the reads of an account that has had it all along, when the database lacks
// it: the witness of a block has no code that the block writes before it
// reads it.
func TestCodeWrittenThenRead(t *testing.T) {
	var (
		holder = common.HexToAddress("0xaa") // has the code in the state the block starts from
		writer = common.HexToAddress("0xbb") // is given the same code by the block
		code   = []byte{0x60, 0x01, 0x60, 0x00, 0x55, 0x00}
		other  = []byte{0x00}
		hash   = crypto.Keccak256Hash(code)
		disk   = rawdb.NewMemoryDatabase()
		rules  = params.TestChainConfig.Rules(common.Big0, true, 0)
	)
	state, _ := New(types.EmptyRootHash, NewDatabase(triedb.NewDatabase(disk, nil), NewCodeDB(disk)))
	state.SetCode(holder, code, tracing.CodeChangeUnspecified)
	root, err := state.Commit(rules, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := state.Database().TrieDB().Commit(root, false); err != nil {
		t.Fatal(err)
	}
	// The database has the account and not its code.
	rawdb.DeleteCode(disk, hash)
	open := func() *StateDB {
		state, err := New(root, NewDatabase(triedb.NewDatabase(disk, nil), NewCodeDB(disk)))
		if err != nil {
			t.Fatal(err)
		}
		return state
	}
	if state = open(); len(state.GetCode(holder)) != 0 || state.Error() == nil {
		t.Fatalf("code read from a database that lacks it: %x, error %v", state.GetCode(holder), state.Error())
	}
	// A write, for whatever account, makes the code known.
	state = open()
	state.SetCode(writer, code, tracing.CodeChangeUnspecified)
	if size := state.GetCodeSize(holder); size != len(code) {
		t.Errorf("code size after a write of the code: %d, want %d", size, len(code))
	}
	if have := state.GetCode(holder); !bytes.Equal(have, code) {
		t.Errorf("code after a write of the code: %x, want %x", have, code)
	}
	if err := state.Error(); err != nil {
		t.Errorf("error after a write of the code: %v", err)
	}
	// It stays known when the account that was given it is given another.
	state = open()
	state.SetCode(writer, code, tracing.CodeChangeUnspecified)
	state.SetCode(writer, other, tracing.CodeChangeUnspecified)
	if have := state.GetCode(holder); !bytes.Equal(have, code) || state.Error() != nil {
		t.Errorf("code after the write was written over: %x, error %v", have, state.Error())
	}
	// And across transactions.
	state = open()
	state.SetCode(writer, code, tracing.CodeChangeUnspecified)
	state.Finalise(rules)
	if have := state.GetCode(holder); !bytes.Equal(have, code) || state.Error() != nil {
		t.Errorf("code in the transaction after the write: %x, error %v", have, state.Error())
	}
	// A write that is reverted never took place.
	state = open()
	snapshot := state.Snapshot()
	state.SetCode(writer, code, tracing.CodeChangeUnspecified)
	state.RevertToSnapshot(snapshot)
	if have := state.GetCode(holder); len(have) != 0 || state.Error() == nil {
		t.Errorf("code after the write was reverted: %x, error %v", have, state.Error())
	}
	// A copy knows what the state it is a copy of knows.
	state = open()
	state.SetCode(writer, code, tracing.CodeChangeUnspecified)
	state.Finalise(rules)
	if copied := state.Copy(); !bytes.Equal(copied.GetCode(holder), code) || copied.Error() != nil {
		t.Errorf("code in a copy of the state: %x, error %v", copied.GetCode(holder), copied.Error())
	}
}
