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

package types

import (
	"math/big"
	"math/rand"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/holiman/uint256"
)

// sigRand draws the field values of signed payloads, covering the cases the
// encoder treats apart: nil pointers, zero, single bytes below and above 0x7f,
// values longer than 55 bytes and negative integers.
type sigRand struct{ *rand.Rand }

func (r sigRand) bytes(max int) []byte {
	switch r.Intn(6) {
	case 0:
		return nil
	case 1:
		return []byte{}
	case 2:
		return []byte{byte(r.Intn(256))}
	}
	b := make([]byte, 1+r.Intn(max))
	r.Read(b)
	return b
}

func (r sigRand) big() *big.Int {
	switch r.Intn(12) {
	case 0:
		return nil
	case 1:
		return new(big.Int)
	case 2:
		return big.NewInt(-1 - r.Int63())
	}
	return new(big.Int).SetBytes(r.bytes(32))
}

func (r sigRand) u256() *uint256.Int {
	switch r.Intn(10) {
	case 0:
		return nil
	case 1:
		return new(uint256.Int)
	}
	return new(uint256.Int).SetBytes(r.bytes(32))
}

func (r sigRand) address() (addr common.Address) {
	r.Read(addr[:])
	return addr
}

func (r sigRand) addressPtr() *common.Address {
	if r.Intn(4) == 0 {
		return nil
	}
	addr := r.address()
	return &addr
}

func (r sigRand) hashes() []common.Hash {
	if r.Intn(4) == 0 {
		return nil
	}
	hashes := make([]common.Hash, r.Intn(4))
	for i := range hashes {
		r.Read(hashes[i][:])
	}
	return hashes
}

func (r sigRand) accessList() AccessList {
	if r.Intn(4) == 0 {
		return nil
	}
	al := make(AccessList, r.Intn(4))
	for i := range al {
		al[i] = AccessTuple{Address: r.address(), StorageKeys: r.hashes()}
	}
	return al
}

func (r sigRand) auth() SetCodeAuthorization {
	auth := SetCodeAuthorization{Address: r.address(), Nonce: r.Uint64(), V: uint8(r.Intn(256))}
	for _, v := range []*uint256.Int{&auth.ChainID, &auth.R, &auth.S} {
		if x := r.u256(); x != nil {
			*v = *x
		}
	}
	return auth
}

func (r sigRand) authList() []SetCodeAuthorization {
	if r.Intn(4) == 0 {
		return nil
	}
	auths := make([]SetCodeAuthorization, r.Intn(4))
	for i := range auths {
		auths[i] = r.auth()
	}
	return auths
}

// TestSigHashEncoding checks the signing hashes against the RLP encoding of
// the signed fields as rlp.Encode produces it from a list of values, which is
// how they are specified and were computed.
func TestSigHashEncoding(t *testing.T) {
	r := sigRand{rand.New(rand.NewSource(1))}
	check := func(what string, i int, got, want common.Hash) {
		t.Helper()
		if got != want {
			t.Fatalf("%s %d: signing hash %x, want %x", what, i, got, want)
		}
	}
	for i := range 2000 {
		chainID := r.big()

		legacy := &LegacyTx{Nonce: r.Uint64(), GasPrice: r.big(), Gas: r.Uint64(), To: r.addressPtr(), Value: r.big(), Data: r.bytes(100)}
		check("LegacyTx", i, legacy.sigHash(chainID), rlpHash([]any{
			legacy.Nonce, legacy.GasPrice, legacy.Gas, legacy.To, legacy.Value, legacy.Data,
			chainID, uint(0), uint(0),
		}))

		// The Frontier hash goes through the accessors, which copy the
		// integers and so need them to be there.
		frontier := &LegacyTx{Nonce: r.Uint64(), GasPrice: r.big(), Gas: r.Uint64(), To: r.addressPtr(), Value: r.big(), Data: r.bytes(100)}
		if frontier.GasPrice == nil {
			frontier.GasPrice = new(big.Int)
		}
		if frontier.Value == nil {
			frontier.Value = new(big.Int)
		}
		ftx := NewTx(frontier)
		check("FrontierSigner", i, FrontierSigner{}.Hash(ftx), rlpHash([]any{
			ftx.Nonce(), ftx.GasPrice(), ftx.Gas(), ftx.To(), ftx.Value(), ftx.Data(),
		}))

		al := &AccessListTx{Nonce: r.Uint64(), GasPrice: r.big(), Gas: r.Uint64(), To: r.addressPtr(), Value: r.big(), Data: r.bytes(100), AccessList: r.accessList()}
		check("AccessListTx", i, al.sigHash(chainID), prefixedRlpHash(AccessListTxType, []any{
			chainID, al.Nonce, al.GasPrice, al.Gas, al.To, al.Value, al.Data, al.AccessList,
		}))

		dyn := &DynamicFeeTx{Nonce: r.Uint64(), GasTipCap: r.big(), GasFeeCap: r.big(), Gas: r.Uint64(), To: r.addressPtr(), Value: r.big(), Data: r.bytes(100), AccessList: r.accessList()}
		check("DynamicFeeTx", i, dyn.sigHash(chainID), prefixedRlpHash(DynamicFeeTxType, []any{
			chainID, dyn.Nonce, dyn.GasTipCap, dyn.GasFeeCap, dyn.Gas, dyn.To, dyn.Value, dyn.Data, dyn.AccessList,
		}))

		blob := &BlobTx{Nonce: r.Uint64(), GasTipCap: r.u256(), GasFeeCap: r.u256(), Gas: r.Uint64(), To: r.address(), Value: r.u256(), Data: r.bytes(100), AccessList: r.accessList(), BlobFeeCap: r.u256(), BlobHashes: r.hashes()}
		check("BlobTx", i, blob.sigHash(chainID), prefixedRlpHash(BlobTxType, []any{
			chainID, blob.Nonce, blob.GasTipCap, blob.GasFeeCap, blob.Gas, blob.To, blob.Value, blob.Data, blob.AccessList, blob.BlobFeeCap, blob.BlobHashes,
		}))

		setcode := &SetCodeTx{Nonce: r.Uint64(), GasTipCap: r.u256(), GasFeeCap: r.u256(), Gas: r.Uint64(), To: r.address(), Value: r.u256(), Data: r.bytes(100), AccessList: r.accessList(), AuthList: r.authList()}
		check("SetCodeTx", i, setcode.sigHash(chainID), prefixedRlpHash(SetCodeTxType, []any{
			chainID, setcode.Nonce, setcode.GasTipCap, setcode.GasFeeCap, setcode.Gas, setcode.To, setcode.Value, setcode.Data, setcode.AccessList, setcode.AuthList,
		}))

		auth := r.auth()
		check("SetCodeAuthorization", i, auth.SigHash(), prefixedRlpHash(0x05, []any{
			auth.ChainID, auth.Address, auth.Nonce,
		}))
	}
}
