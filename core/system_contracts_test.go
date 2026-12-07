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
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
	"math/big"
	"math/rand/v2"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/stateless"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/types/bal"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params"
	"github.com/holiman/uint256"
)

// TestSystemContractCodeHashes checks the code hashes a system call is
// matched against.
func TestSystemContractCodeHashes(t *testing.T) {
	for _, c := range []struct {
		name string
		code []byte
		hash common.Hash
	}{
		{"beacon roots", params.BeaconRootsCode, beaconRootsCodeHash},
		{"history storage", params.HistoryStorageCode, historyStorageCodeHash},
		{"withdrawal queue", params.WithdrawalQueueCode, withdrawalQueueCodeHash},
		{"consolidation queue", params.ConsolidationQueueCode, consolidationQueueCodeHash},
	} {
		if have := crypto.Keccak256Hash(c.code); have != c.hash {
			t.Errorf("%s: code hash %x, expected %x", c.name, c.hash, have)
		}
	}
}

// systemCallTest is a block and a state holding contracts at the system
// contracts' addresses, on which a system call can be run any number of
// times, each on a state of its own.
type systemCallTest struct {
	config *params.ChainConfig
	header *types.Header
	db     state.Database
	root   common.Hash
}

type contractStorage map[common.Hash]common.Hash

var systemContractCodes = map[common.Address][]byte{
	params.BeaconRootsAddress:        params.BeaconRootsCode,
	params.HistoryStorageAddress:     params.HistoryStorageCode,
	params.WithdrawalQueueAddress:    params.WithdrawalQueueCode,
	params.ConsolidationQueueAddress: params.ConsolidationQueueCode,
}

func newSystemCallTest(t *testing.T, config *params.ChainConfig, header *types.Header, codes map[common.Address][]byte, storage map[common.Address]contractStorage) *systemCallTest {
	t.Helper()
	db := state.NewDatabaseForTesting()
	statedb, err := state.New(types.EmptyRootHash, db)
	if err != nil {
		t.Fatal(err)
	}
	for addr, code := range codes {
		statedb.SetNonce(addr, 1, tracing.NonceChangeUnspecified)
		statedb.SetCode(addr, code, tracing.CodeChangeUnspecified)
	}
	for addr, slots := range storage {
		for key, value := range slots {
			statedb.SetState(addr, key, value)
		}
	}
	root, err := statedb.Commit(config.Rules(header.Number, true, header.Time), 0)
	if err != nil {
		t.Fatal(err)
	}
	return &systemCallTest{config: config, header: header, db: db, root: root}
}

// evm returns an EVM on a fresh copy of the test's state.
func (st *systemCallTest) evm(t *testing.T, vmConfig vm.Config) (*vm.EVM, *state.StateDB) {
	t.Helper()
	statedb, err := state.New(st.root, st.db)
	if err != nil {
		t.Fatal(err)
	}
	context := NewEVMBlockContext(st.header, &BlockChain{chainConfig: st.config}, new(common.Address))
	return vm.NewEVM(context, statedb, st.config, vmConfig), statedb
}

// systemCallResult is all that a system call leaves behind.
type systemCallResult struct {
	out      []byte      // the requests it adds to the block, if any
	root     common.Hash // the state
	accesses common.Hash // the block access list, from Amsterdam
}

func (r systemCallResult) String() string {
	return fmt.Sprintf("out %x, state root %x, access list %x", r.out, r.root, r.accesses)
}

func (r systemCallResult) equal(other systemCallResult) bool {
	return bytes.Equal(r.out, other.out) && r.root == other.root && r.accesses == other.accesses
}

// run runs a system call on a fresh copy of the state.
func (st *systemCallTest) run(t *testing.T, call func(evm *vm.EVM) ([]byte, *bal.ConstructionBlockAccessList)) systemCallResult {
	t.Helper()
	evm, statedb := st.evm(t, vm.Config{})
	out, accesses := call(evm)

	result := systemCallResult{out: out, root: statedb.IntermediateRoot(evm.GetRules())}
	if evm.GetRules().IsAmsterdam {
		result.accesses = accesses.ToEncodingObj().Hash()
	}
	return result
}

// The index a block access list files the request calls of the tests under.
// The calls that precede the transactions are filed under 0.
const testAccessIndex = 7

// inEVM is a system call as the EVM makes it, whatever the build.
func inEVM(t *testing.T, addr common.Address, input []byte, requestType byte, accessIndex uint32) func(evm *vm.EVM) ([]byte, *bal.ConstructionBlockAccessList) {
	return func(evm *vm.EVM) ([]byte, *bal.ConstructionBlockAccessList) {
		gasLimit, gasBudget := systemCallGasBudget(evm)
		msg := &Message{
			From:      params.SystemAddress,
			GasLimit:  gasLimit,
			GasPrice:  uint256.NewInt(0),
			GasFeeCap: uint256.NewInt(0),
			GasTipCap: uint256.NewInt(0),
			To:        &addr,
			Data:      input,
		}
		evm.SetTxContext(NewEVMTxContext(msg))
		evm.StateDB.Prepare(evm.GetRules(), common.Address{}, common.Address{}, nil, nil, nil)
		evm.StateDB.SetTxContext(common.Hash{}, 0, accessIndex)
		evm.StateDB.AddAddressToAccessList(addr)
		ret, _, err := evm.Call(msg.From, addr, input, gasBudget, common.U2560)
		if err != nil {
			t.Fatalf("system call to %x failed in the EVM: %v", addr, err)
		}
		accesses := evm.StateDB.Finalise(evm.GetRules())
		if len(ret) == 0 {
			return nil, accesses
		}
		return append([]byte{requestType}, ret...), accesses
	}
}

// natively is a system call applied to the state, whatever the build.
func natively(accessIndex uint32, body func(evm *vm.EVM) []byte) func(evm *vm.EVM) ([]byte, *bal.ConstructionBlockAccessList) {
	return func(evm *vm.EVM) ([]byte, *bal.ConstructionBlockAccessList) {
		evm.StateDB.Prepare(evm.GetRules(), common.Address{}, common.Address{}, nil, nil, nil)
		evm.StateDB.SetTxContext(common.Hash{}, 0, accessIndex)
		out := body(evm)
		return out, evm.StateDB.Finalise(evm.GetRules())
	}
}

// check runs a system call three ways, in the EVM, natively and as the block
// processor makes it, and requires the three to leave the same behind.
func (st *systemCallTest) check(t *testing.T, name string, inEVM, natively, processor func(evm *vm.EVM) ([]byte, *bal.ConstructionBlockAccessList)) {
	t.Helper()
	want := st.run(t, inEVM)
	if have := st.run(t, natively); !have.equal(want) {
		t.Fatalf("%s: applied natively: %v\nin the EVM: %v", name, have, want)
	}
	if have := st.run(t, processor); !have.equal(want) {
		t.Fatalf("%s: by the block processor: %v\nin the EVM: %v", name, have, want)
	}
}

// systemCallConfigs are the chain configurations the system calls are
// checked under: the block access list they feed only exists from Amsterdam.
func systemCallConfigs() map[string]*params.ChainConfig {
	amsterdam := *params.MergedTestChainConfig
	amsterdam.AmsterdamTime = new(uint64)
	return map[string]*params.ChainConfig{"osaka": params.MergedTestChainConfig, "amsterdam": &amsterdam}
}

func randomHash(r *rand.Rand) (h common.Hash) {
	for i := 0; i < len(h); i += 8 {
		binary.BigEndian.PutUint64(h[i:], r.Uint64())
	}
	return h
}

// TestBeaconRootNatively checks storeBeaconRoot, and the block processor,
// against the EIP-4788 contract.
func TestBeaconRootNatively(t *testing.T) {
	r := rand.New(rand.NewPCG(4788, 0))
	times := []uint64{0, 1, 8190, 8191, 8192, 2*8191 - 1, 1_700_000_000, math.MaxUint64 - 1, math.MaxUint64}
	for range 30 {
		times = append(times, r.Uint64())
	}
	for name, config := range systemCallConfigs() {
		for i, time := range times {
			var (
				addr    = params.BeaconRootsAddress
				root    = randomHash(r)
				index   = time % 8191
				storage = contractStorage{}
			)
			// Every third root is zero, and the slots hold, in turn, nothing,
			// something else, and what the call is about to write.
			if i%3 == 2 {
				root = common.Hash{}
			}
			switch i % 4 {
			case 1:
				storage[slotKey(index)], storage[slotKey(index+8191)] = randomHash(r), randomHash(r)
			case 2:
				storage[slotKey(index)], storage[slotKey(index+8191)] = slotKey(time), root
			case 3:
				storage[slotKey(index)] = slotKey(time)
			}
			header := &types.Header{Number: big.NewInt(int64(i) + 1), Time: time, Difficulty: new(big.Int)}
			st := newSystemCallTest(t, config, header, systemContractCodes, map[common.Address]contractStorage{addr: storage})
			st.check(t, fmt.Sprintf("%s, time %d", name, time),
				inEVM(t, addr, root[:], 0, 0),
				natively(0, func(evm *vm.EVM) []byte {
					storeBeaconRoot(evm.StateDB, evm.Context.Time, root)
					return nil
				}),
				func(evm *vm.EVM) ([]byte, *bal.ConstructionBlockAccessList) {
					accesses := bal.NewConstructionBlockAccessList()
					ProcessBeaconBlockRoot(root, evm, accesses)
					return nil, accesses
				})
		}
	}
}

// TestParentHashNatively checks storeParentHash, and the block processor,
// against the EIP-2935 contract.
func TestParentHashNatively(t *testing.T) {
	r := rand.New(rand.NewPCG(2935, 0))
	numbers := []uint64{0, 1, 2, 8190, 8191, 8192, 8193, 2 * 8191, 1 << 40, math.MaxInt64}
	for range 30 {
		numbers = append(numbers, r.Uint64()>>1)
	}
	for name, config := range systemCallConfigs() {
		for i, number := range numbers {
			var (
				addr    = params.HistoryStorageAddress
				hash    = randomHash(r)
				storage = contractStorage{}
				index   = new(uint256.Int).SubUint64(uint256.NewInt(number), 1)
			)
			index.Mod(index, uint256.NewInt(8191))
			if i%3 == 2 {
				hash = common.Hash{}
			}
			switch i % 3 {
			case 1:
				storage[index.Bytes32()] = randomHash(r)
			case 2:
				storage[index.Bytes32()] = hash
			}
			header := &types.Header{Number: new(big.Int).SetUint64(number), Time: 1_700_000_000, Difficulty: new(big.Int)}
			st := newSystemCallTest(t, config, header, systemContractCodes, map[common.Address]contractStorage{addr: storage})
			st.check(t, fmt.Sprintf("%s, block %d", name, number),
				inEVM(t, addr, hash[:], 0, 0),
				natively(0, func(evm *vm.EVM) []byte {
					storeParentHash(evm.StateDB, evm.Context.BlockNumber, hash)
					return nil
				}),
				func(evm *vm.EVM) ([]byte, *bal.ConstructionBlockAccessList) {
					accesses := bal.NewConstructionBlockAccessList()
					ProcessParentBlockHash(hash, evm, accesses)
					return nil, accesses
				})
		}
	}
}

// TestRequestQueuesNatively checks requestQueue.dequeue, and the block
// processor, against the EIP-7002 and EIP-7251 contracts.
func TestRequestQueuesNatively(t *testing.T) {
	var (
		r         = rand.New(rand.NewPCG(7002, 7251))
		allOnes   = new(uint256.Int).SetAllOne()
		minusTwo  = new(uint256.Int).SubUint64(allOnes, 1)
		nearWrap  = new(uint256.Int).SubUint64(allOnes, 2)
		words     = uint256.NewInt
		randomInt = func() *uint256.Int { h := randomHash(r); return new(uint256.Int).SetBytes32(h[:]) }
	)
	for _, queue := range []struct {
		name        string
		addr        common.Address
		requestType byte
		slots, max  uint64
		target      uint64
		process     func(requests *[][]byte, rules params.Rules, evm *vm.EVM, blockAccessIndex uint32, blockAccessList *bal.ConstructionBlockAccessList) error
	}{
		{"withdrawals", params.WithdrawalQueueAddress, 0x01, 3, 16, 2, ProcessWithdrawalQueue},
		{"consolidations", params.ConsolidationQueueAddress, 0x02, 4, 2, 1, ProcessConsolidationQueue},
	} {
		native, ok := requestQueueAt(queue.addr)
		if !ok {
			t.Fatalf("%s: no queue at %x", queue.name, queue.addr)
		}
		var (
			// Where the queue starts: at the first request, further on, and
			// where the slot numbers wrap.
			heads = []*uint256.Int{words(0), words(1), words(5), words(1 << 40), nearWrap, randomInt()}
			// The requests in the queue: around what a block takes, and one
			// less than none, for a tail before the head.
			queued = []*uint256.Int{words(0), words(1), words(queue.max - 1), words(queue.max), words(queue.max + 1), words(3 * queue.max), allOnes}
			// The excess, the inhibitor among them, and the count: around
			// the target, and where their sum wraps.
			excesses = []*uint256.Int{words(0), words(1), words(queue.target), words(queue.target + 1), words(1000), allOnes, minusTwo, randomInt()}
			counts   = []*uint256.Int{words(0), words(1), words(queue.target), words(queue.target + 1), words(queue.max + 3), allOnes, randomInt()}
			scenario int
		)
		for name, config := range systemCallConfigs() {
			for _, head := range heads {
				for _, n := range queued {
					// Two of the excesses and counts for every queue, so
					// that each of them comes up with several.
					for range 2 {
						scenario++
						var (
							excess  = excesses[scenario%len(excesses)]
							count   = counts[(scenario/len(excesses)+scenario)%len(counts)]
							tail    = new(uint256.Int).Add(head, n)
							storage = contractStorage{
								slotKey(queueExcessSlot): excess.Bytes32(),
								slotKey(queueCountSlot):  count.Bytes32(),
								slotKey(queueHeadSlot):   head.Bytes32(),
								slotKey(queueTailSlot):   tail.Bytes32(),
							}
						)
						// Requests from the head to past what a block takes,
						// one word in eight left empty.
						for i := range queue.max + 2 {
							slot := new(uint256.Int).AddUint64(head, i)
							slot.Mul(slot, uint256.NewInt(queue.slots))
							slot.AddUint64(slot, queueFirstSlot)
							for range queue.slots {
								if word := randomHash(r); word[0]&7 != 0 {
									storage[slot.Bytes32()] = word
								}
								slot.AddUint64(slot, 1)
							}
						}
						header := &types.Header{Number: big.NewInt(100), Time: 1_700_000_000, Difficulty: new(big.Int)}
						st := newSystemCallTest(t, config, header, systemContractCodes, map[common.Address]contractStorage{queue.addr: storage})
						st.check(t, fmt.Sprintf("%s, %s: head %s, queued %s, excess %s, count %s", name, queue.name, head.Hex(), n.Hex(), excess.Hex(), count.Hex()),
							inEVM(t, queue.addr, nil, queue.requestType, testAccessIndex),
							natively(testAccessIndex, func(evm *vm.EVM) []byte {
								return native.dequeue(evm.StateDB, queue.addr, queue.requestType)
							}),
							func(evm *vm.EVM) ([]byte, *bal.ConstructionBlockAccessList) {
								var (
									requests [][]byte
									accesses = bal.NewConstructionBlockAccessList()
								)
								if err := queue.process(&requests, evm.GetRules(), evm, testAccessIndex, accesses); err != nil {
									t.Fatal(err)
								}
								if len(requests) == 0 {
									return nil, accesses
								}
								return requests[0], accesses
							})
					}
				}
			}
		}
	}
}

// TestSystemCallsLeftToTheEVM checks that the EVM runs a system call that
// something other than the state observes, or that finds other code than its
// system contract.
func TestSystemCallsLeftToTheEVM(t *testing.T) {
	var (
		header = &types.Header{Number: big.NewInt(100), Time: 1_700_000_000, Difficulty: new(big.Int)}
		config = params.MergedTestChainConfig
		rules  = config.Rules(header.Number, true, header.Time)
		calls  = func(t *testing.T, evm *vm.EVM) {
			var requests [][]byte
			ProcessBeaconBlockRoot(common.Hash{1}, evm, nil)
			ProcessParentBlockHash(common.Hash{2}, evm, nil)
			if err := ProcessWithdrawalQueue(&requests, rules, evm, 0, nil); err != nil {
				t.Fatal(err)
			}
			if err := ProcessConsolidationQueue(&requests, rules, evm, 0, nil); err != nil {
				t.Fatal(err)
			}
		}
	)
	t.Run("tracer", func(t *testing.T) {
		var entered []common.Address
		tracer := &tracing.Hooks{OnEnter: func(depth int, typ byte, from, to common.Address, input []byte, gas uint64, value *big.Int) {
			entered = append(entered, to)
		}}
		st := newSystemCallTest(t, config, header, systemContractCodes, nil)
		evm, _ := st.evm(t, vm.Config{Tracer: tracer})
		calls(t, evm)

		want := []common.Address{params.BeaconRootsAddress, params.HistoryStorageAddress, params.WithdrawalQueueAddress, params.ConsolidationQueueAddress}
		if fmt.Sprint(entered) != fmt.Sprint(want) {
			t.Fatalf("the tracer saw calls to %x, expected %x", entered, want)
		}
	})
	t.Run("witness", func(t *testing.T) {
		witness, err := stateless.NewWitness(header, nil, false)
		if err != nil {
			t.Fatal(err)
		}
		st := newSystemCallTest(t, config, header, systemContractCodes, nil)
		evm, statedb := st.evm(t, vm.Config{})
		statedb.StartPrefetcher("", witness)
		defer statedb.StopPrefetcher()
		calls(t, evm)

		for addr, code := range systemContractCodes {
			if _, ok := witness.Codes[string(code)]; !ok {
				t.Errorf("the witness lacks the code of %x", addr)
			}
		}
	})
	t.Run("other code", func(t *testing.T) {
		// A contract that sets its slot 0x99 to 1, in place of each of the
		// system contracts.
		var (
			marker = []byte{byte(vm.PUSH1), 1, byte(vm.PUSH1), 0x99, byte(vm.SSTORE), byte(vm.STOP)}
			codes  = make(map[common.Address][]byte)
		)
		for addr := range systemContractCodes {
			codes[addr] = marker
		}
		st := newSystemCallTest(t, config, header, codes, nil)
		evm, statedb := st.evm(t, vm.Config{})
		calls(t, evm)

		for addr := range systemContractCodes {
			if have := statedb.GetState(addr, slotKey(0x99)); have != slotKey(1) {
				t.Errorf("%x: the code at the address did not run", addr)
			}
		}
		if have := statedb.GetState(params.HistoryStorageAddress, slotKey(99)); have != (common.Hash{}) {
			t.Errorf("the parent hash was stored in a contract that is not the history storage's")
		}
	})
}
