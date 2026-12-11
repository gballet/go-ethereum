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
	"encoding/binary"
	"math/big"
	"slices"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/params"
	"github.com/holiman/uint256"
)

// The system contracts of EIP-4788, EIP-2935, EIP-7002 and EIP-7251 are fixed
// bytecode at fixed addresses, which every block calls from the system
// address. What such a call does to the contract's storage is written out
// below, so that it can be applied to the state without the EVM: the same
// slots are read and written, but no code is loaded and analysed, no gas
// metered and no access list kept.
//
// The functions follow the bytecode, not the pseudocode of the EIPs:
// arithmetic wraps at 256 bits, and a slot is written even with the value it
// holds, as the contracts do.
//
// A call is only replaced when the account holds exactly the bytecode its EIP
// deploys, and when nothing but the state observes the execution: a tracer is
// shown the frames and the opcodes of the EVM, and a witness under
// construction must hold the code the EVM loads. No fork puts a precompile at
// these addresses, which the EVM would run in place of the code.

// The Keccak-256 hashes of params.BeaconRootsCode, HistoryStorageCode,
// WithdrawalQueueCode and ConsolidationQueueCode.
var (
	beaconRootsCodeHash = common.Hash{
		0xf5, 0x7a, 0xcd, 0x40, 0x25, 0x98, 0x72, 0x60, 0x6d, 0x76, 0x19, 0x7e, 0xf0, 0x52, 0xf3, 0xd3,
		0x55, 0x88, 0xda, 0xdf, 0x91, 0x9e, 0xe1, 0xf0, 0xe3, 0xcb, 0x9b, 0x62, 0xd3, 0xf4, 0xb0, 0x2c,
	}
	historyStorageCodeHash = common.Hash{
		0x6e, 0x49, 0xe6, 0x67, 0x82, 0x03, 0x7c, 0x05, 0x55, 0x89, 0x78, 0x70, 0xe2, 0x9f, 0xa5, 0xe5,
		0x52, 0xda, 0xf4, 0x71, 0x95, 0x52, 0x13, 0x1a, 0x0a, 0xbc, 0xe7, 0x79, 0xda, 0xec, 0x0a, 0x5d,
	}
	withdrawalQueueCodeHash = common.Hash{
		0x03, 0x45, 0xa3, 0x65, 0xd2, 0xf4, 0xc5, 0x97, 0x5b, 0x9f, 0x15, 0x99, 0xab, 0xe0, 0xa2, 0xee,
		0x76, 0xb7, 0xa3, 0xa7, 0x31, 0xbc, 0x68, 0x78, 0x1b, 0xd0, 0x4c, 0x84, 0xe4, 0x85, 0x8f, 0x50,
	}
	consolidationQueueCodeHash = common.Hash{
		0x78, 0xc6, 0xcb, 0x52, 0x02, 0x68, 0x52, 0x28, 0xbb, 0xcb, 0xfb, 0x99, 0x2b, 0x1c, 0x4e, 0x11,
		0x6c, 0x7e, 0xc5, 0xef, 0x11, 0xe2, 0x5b, 0x8e, 0x92, 0x71, 0x6c, 0xfc, 0x62, 0x8d, 0xdd, 0x60,
	}
)

// runsNatively reports whether a system call to addr, expected to hold the
// code with the given hash, is to be replaced by its effect on the state.
func runsNatively(evm *vm.EVM, addr common.Address, codeHash common.Hash) bool {
	if !nativeSystemContracts ||
		evm.Config.Tracer != nil ||
		evm.StateDB.Witness() != nil ||
		evm.StateDB.GetCodeHash(addr) != codeHash {
		return false
	}
	// The code is not run, but the call is a call to it all the same: a
	// state that lacks it, as that of a witness can, lacks what the block
	// needs. Asking for its size finds that out.
	evm.StateDB.GetCodeSize(addr)
	return true
}

// slotKey returns the key of a storage slot numbered below 2^64.
func slotKey(slot uint64) (key common.Hash) {
	binary.BigEndian.PutUint64(key[24:], slot)
	return key
}

// slotValue reads a storage slot numbered below 2^64 as an integer.
func slotValue(db vm.StateDB, addr common.Address, slot uint64) *uint256.Int {
	value := db.GetState(addr, slotKey(slot))
	return new(uint256.Int).SetBytes32(value[:])
}

// beaconRootsBufferLength is the HISTORY_BUFFER_LENGTH of EIP-4788.
const beaconRootsBufferLength = 8191

// storeBeaconRoot is the EIP-4788 contract called by the system address with
// a beacon block root, in a block of the given timestamp:
//
//	storage[time % 8191] = time
//	storage[time % 8191 + 8191] = root
func storeBeaconRoot(db vm.StateDB, time uint64, root common.Hash) {
	index := time % beaconRootsBufferLength
	db.SetState(params.BeaconRootsAddress, slotKey(index), slotKey(time))
	db.SetState(params.BeaconRootsAddress, slotKey(index+beaconRootsBufferLength), root)
}

// storeParentHash is the EIP-2935 contract called by the system address with
// the parent's hash, in the block of the given number:
//
//	storage[(number - 1) % 8191] = hash
func storeParentHash(db vm.StateDB, number *big.Int, hash common.Hash) {
	var index uint256.Int
	index.SetFromBig(number) // as the NUMBER opcode reads it
	index.SubUint64(&index, 1)
	index.Mod(&index, uint256.NewInt(params.HistoryServeWindow))
	db.SetState(params.HistoryStorageAddress, index.Bytes32(), hash)
}

// requestQueue is a request contract of EIP-7002 or EIP-7251. The two are one
// queue, with a request of another size and other numbers of requests a block
// takes and targets.
type requestQueue struct {
	codeHash common.Hash
	slots    uint64 // storage slots of a queued request
	max      uint64 // requests a block takes off the queue at most
	target   uint64 // requests per block above which the excess grows
	// amount tells a withdrawal request, whose last slot holds, after the 16
	// bytes that end the public key, an amount of 8 bytes that the contract
	// returns in the opposite byte order, and nothing else.
	amount bool
}

// requestQueueAt returns the queue of the request contract at addr.
func requestQueueAt(addr common.Address) (requestQueue, bool) {
	switch addr {
	case params.WithdrawalQueueAddress:
		return requestQueue{codeHash: withdrawalQueueCodeHash, slots: 3, max: 16, target: 2, amount: true}, true
	case params.ConsolidationQueueAddress:
		return requestQueue{codeHash: consolidationQueueCodeHash, slots: 4, max: 2, target: 1}, true
	}
	return requestQueue{}, false
}

// The storage of a request contract.
const (
	queueExcessSlot = iota // requests in excess of the target, which set the fee
	queueCountSlot         // requests added by the block
	queueHeadSlot          // index of the oldest queued request
	queueTailSlot          // index past the newest
	queueFirstSlot         // slot of the request of index 0
)

// dequeue is a request contract called by the system address. It takes the
// oldest requests off the queue and settles the counters for the next block:
//
//	n = min(tail - head, max)
//	requests = queue[head : head+n]
//	head, tail = 0, 0 if head+n == tail, else head+n, tail
//	excess = excess + count - target, or 0 if that is not positive;
//	         an excess of 2^256-1, set at deployment, counts as 0
//	count = 0
//
// It returns the requests as a block lists them, their type followed by what
// the contract returns, or nil if there is none. A request is its source
// address, which is the low 20 bytes of its first slot, and the slots that
// follow it.
func (q *requestQueue) dequeue(db vm.StateDB, addr common.Address, requestType byte) []byte {
	var (
		tail = slotValue(db, addr, queueTailSlot)
		head = slotValue(db, addr, queueHeadSlot)
		n    = q.max
		out  []byte
	)
	if queued := new(uint256.Int).Sub(tail, head); queued.LtUint64(q.max) {
		n = queued.Uint64()
	}
	if n > 0 {
		out = make([]byte, 1, 1+n*(common.AddressLength+(q.slots-1)*common.HashLength))
		out[0] = requestType
	}
	for i := range n {
		var slot uint256.Int
		slot.AddUint64(head, i)
		slot.Mul(&slot, uint256.NewInt(q.slots))
		slot.AddUint64(&slot, queueFirstSlot)

		word := db.GetState(addr, slot.Bytes32())
		out = append(out, word[common.HashLength-common.AddressLength:]...)
		for range q.slots - 1 {
			slot.AddUint64(&slot, 1)
			word = db.GetState(addr, slot.Bytes32())
			out = append(out, word[:]...)
		}
		if q.amount {
			slices.Reverse(out[len(out)-16 : len(out)-8])
			out = out[:len(out)-8]
		}
	}
	if head.AddUint64(head, n); head.Eq(tail) {
		db.SetState(addr, slotKey(queueHeadSlot), common.Hash{})
		db.SetState(addr, slotKey(queueTailSlot), common.Hash{})
	} else {
		db.SetState(addr, slotKey(queueHeadSlot), head.Bytes32())
	}
	excess := slotValue(db, addr, queueExcessSlot)
	if excess.Eq(new(uint256.Int).SetAllOne()) {
		excess.Clear()
	}
	excess.Add(excess, slotValue(db, addr, queueCountSlot))
	if excess.GtUint64(q.target) {
		excess.SubUint64(excess, q.target)
	} else {
		excess.Clear()
	}
	db.SetState(addr, slotKey(queueExcessSlot), excess.Bytes32())
	db.SetState(addr, slotKey(queueCountSlot), common.Hash{})
	return out
}
