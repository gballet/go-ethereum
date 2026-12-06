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

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/holiman/uint256"
)

// sigEncoder computes the hash a signature covers: the Keccak-256 of an
// optional type byte followed by the RLP list of the signed fields.
//
// The fields are written one by one. Handing rlp.Encode a []any of them gives
// the same bytes through the reflection-based encoder, which boxes every
// field and, the first time it meets a type, builds that type's encoder and
// decoder.
type sigEncoder struct {
	rlp.EncoderBuffer
	sha   crypto.KeccakState
	outer int
	// failed records a negative big.Int. rlp.Encode fails on one and writes
	// nothing, so the hash is that of the type byte alone.
	failed bool
}

// newSigEncoder starts a signed list, after the type byte if there is one.
func newSigEncoder(txType ...byte) sigEncoder {
	sha := hasherPool.Get().(crypto.KeccakState)
	sha.Reset()
	if len(txType) > 0 {
		sha.Write(txType)
	}
	e := sigEncoder{EncoderBuffer: rlp.NewEncoderBuffer(sha), sha: sha}
	e.outer = e.List()
	return e
}

// hash closes the list and returns the hash.
func (e *sigEncoder) hash() (h common.Hash) {
	e.ListEnd(e.outer)
	if !e.failed {
		e.Flush()
	}
	e.sha.Read(h[:])
	hasherPool.Put(e.sha)
	return h
}

func (e *sigEncoder) bigInt(i *big.Int) {
	switch {
	case i == nil:
		e.Write(rlp.EmptyString)
	case i.Sign() < 0:
		e.failed = true
	default:
		e.WriteBigInt(i)
	}
}

func (e *sigEncoder) uint256(i *uint256.Int) {
	if i == nil {
		e.Write(rlp.EmptyString)
	} else {
		e.WriteUint256(i)
	}
}

func (e *sigEncoder) address(addr *common.Address) {
	if addr == nil {
		e.Write(rlp.EmptyString)
	} else {
		e.WriteBytes(addr[:])
	}
}

func (e *sigEncoder) hashes(hashes []common.Hash) {
	list := e.List()
	for i := range hashes {
		e.WriteBytes(hashes[i][:])
	}
	e.ListEnd(list)
}

func (e *sigEncoder) accessList(al AccessList) {
	list := e.List()
	for i := range al {
		tuple := e.List()
		e.WriteBytes(al[i].Address[:])
		e.hashes(al[i].StorageKeys)
		e.ListEnd(tuple)
	}
	e.ListEnd(list)
}

func (e *sigEncoder) authList(auths []SetCodeAuthorization) {
	list := e.List()
	for i := range auths {
		auth := e.List()
		e.WriteUint256(&auths[i].ChainID)
		e.WriteBytes(auths[i].Address[:])
		e.WriteUint64(auths[i].Nonce)
		e.WriteUint64(uint64(auths[i].V))
		e.WriteUint256(&auths[i].R)
		e.WriteUint256(&auths[i].S)
		e.ListEnd(auth)
	}
	e.ListEnd(list)
}
