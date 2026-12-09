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

//go:build zkvm

package vm

import (
	"bytes"
	"fmt"
	"math/rand"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/params"
	"github.com/holiman/uint256"
)

// With the zkvm tag the tests of the generated dispatch (TestInterpreterDiff,
// FuzzInterpreterDiff) compare execLocal with the table loop, since that is
// what Run takes. The tests here aim at what execLocal does itself.

// localOp is what execLocal assumes of an opcode it has a body for.
type localOp struct {
	op       OpCode
	gas      uint64
	min, max int    // the stack depths it runs at (max: the limit if it checks none)
	since    string // the params.Rules field it tests before running it
	handler  string // the handler its body restates
	memory   bool   // has a fast path for when the memory need not grow
}

func localOps() []localOp {
	const limit = int(params.StackLimit)
	ops := []localOp{
		{op: PUSH0, gas: GasQuickStep, max: limit - 1, since: "IsShanghai", handler: "opPush0"},
		{op: POP, gas: GasQuickStep, min: 1, max: limit, handler: "opPop"},
		{op: JUMPDEST, gas: params.JumpdestGas, max: limit, handler: "opJumpdest"},
		{op: JUMP, gas: GasMidStep, min: 1, max: limit, handler: "opJump"},
		{op: JUMPI, gas: GasSlowStep, min: 2, max: limit, handler: "opJumpi"},
		{op: ADD, gas: GasFastestStep, min: 2, max: limit, handler: "opAdd"},
		{op: SUB, gas: GasFastestStep, min: 2, max: limit, handler: "opSub"},
		{op: LT, gas: GasFastestStep, min: 2, max: limit, handler: "opLt"},
		{op: GT, gas: GasFastestStep, min: 2, max: limit, handler: "opGt"},
		{op: EQ, gas: GasFastestStep, min: 2, max: limit, handler: "opEq"},
		{op: AND, gas: GasFastestStep, min: 2, max: limit, handler: "opAnd"},
		{op: OR, gas: GasFastestStep, min: 2, max: limit, handler: "opOr"},
		{op: XOR, gas: GasFastestStep, min: 2, max: limit, handler: "opXor"},
		{op: ISZERO, gas: GasFastestStep, min: 1, max: limit, handler: "opIszero"},
		{op: NOT, gas: GasFastestStep, min: 1, max: limit, handler: "opNot"},
		{op: MUL, gas: GasFastStep, min: 2, max: limit, handler: "opMul"},
		{op: ADDMOD, gas: GasMidStep, min: 3, max: limit, handler: "opAddmod"},
		{op: MULMOD, gas: GasMidStep, min: 3, max: limit, handler: "opMulmod"},
		{op: DIV, gas: GasFastStep, min: 2, max: limit, handler: "opDiv"},
		{op: SDIV, gas: GasFastStep, min: 2, max: limit, handler: "opSdiv"},
		{op: MOD, gas: GasFastStep, min: 2, max: limit, handler: "opMod"},
		{op: SMOD, gas: GasFastStep, min: 2, max: limit, handler: "opSmod"},
		{op: SIGNEXTEND, gas: GasFastStep, min: 2, max: limit, handler: "opSignExtend"},
		{op: SLT, gas: GasFastestStep, min: 2, max: limit, handler: "opSlt"},
		{op: SGT, gas: GasFastestStep, min: 2, max: limit, handler: "opSgt"},
		{op: BYTE, gas: GasFastestStep, min: 2, max: limit, handler: "opByte"},
		{op: SHL, gas: GasFastestStep, min: 2, max: limit, since: "IsConstantinople", handler: "opSHL"},
		{op: SHR, gas: GasFastestStep, min: 2, max: limit, since: "IsConstantinople", handler: "opSHR"},
		{op: SAR, gas: GasFastestStep, min: 2, max: limit, since: "IsConstantinople", handler: "opSAR"},
		{op: MLOAD, gas: GasFastestStep, min: 1, max: limit, handler: "opMload", memory: true},
		{op: MSTORE, gas: GasFastestStep, min: 2, max: limit, handler: "opMstore", memory: true},
		{op: CALLDATALOAD, gas: GasFastestStep, min: 1, max: limit, handler: "opCallDataLoad"},
		{op: CALLDATASIZE, gas: GasQuickStep, max: limit - 1, handler: "opCallDataSize"},
		{op: RETURNDATASIZE, gas: GasQuickStep, max: limit - 1, since: "IsByzantium", handler: "opReturnDataSize"},
		{op: GAS, gas: GasQuickStep, max: limit - 1, handler: "opGas"},
		{op: ADDRESS, gas: GasQuickStep, max: limit - 1, handler: "opAddress"},
		{op: CALLER, gas: GasQuickStep, max: limit - 1, handler: "opCaller"},
		{op: CALLVALUE, gas: GasQuickStep, max: limit - 1, handler: "opCallValue"},
		{op: MSTORE8, gas: GasFastestStep, min: 2, max: limit, handler: "opMstore8", memory: true},
	}
	for i := range 32 {
		ops = append(ops, localOp{op: PUSH1 + OpCode(i), gas: GasFastestStep, max: limit - 1, handler: fmt.Sprintf("opPush%d", i+1)})
	}
	for i := range 16 {
		ops = append(ops,
			localOp{op: DUP1 + OpCode(i), gas: GasFastestStep, min: i + 1, max: limit - 1, handler: fmt.Sprintf("opDup%d", i+1)},
			localOp{op: SWAP1 + OpCode(i), gas: GasFastestStep, min: i + 2, max: limit, handler: fmt.Sprintf("opSwap%d", i+1)})
	}
	return ops
}

// TestLocalOps checks, in the instruction set of every fork, what execLocal
// takes for granted when it runs an opcode itself: the gas it charges, the
// stack depths it accepts, the fork it waits for, and that the handler whose
// work it does is the one the table has.
func TestLocalOps(t *testing.T) {
	forks := GenForks()
	for _, lop := range localOps() {
		defined := false
		for _, fork := range forks {
			spec := fork.Ops[lop.op]
			if !spec.Defined {
				if defined {
					t.Errorf("%v: no longer defined in %s", lop.op, fork.Name)
				}
				continue
			}
			if !defined && fork.RuleField != lop.since {
				t.Errorf("%v: appears with %q, execLocal waits for %q", lop.op, fork.RuleField, lop.since)
			}
			defined = true
			if spec.ConstantGas != lop.gas {
				t.Errorf("%v in %s: constant gas %d, execLocal charges %d", lop.op, fork.Name, spec.ConstantGas, lop.gas)
			}
			// An opcode that pushes no more than it pops has a bound the
			// stack cannot exceed, which execLocal does not check.
			maxOK := spec.MaxStack == lop.max
			if lop.max == int(params.StackLimit) {
				maxOK = spec.MaxStack >= lop.max
			}
			if spec.MinStack != lop.min || !maxOK {
				t.Errorf("%v in %s: stack %d..%d, execLocal takes %d..%d", lop.op, fork.Name, spec.MinStack, spec.MaxStack, lop.min, lop.max)
			}
			if spec.ExecuteFn != lop.handler {
				t.Errorf("%v in %s: handler %s, execLocal restates %s", lop.op, fork.Name, spec.ExecuteFn, lop.handler)
			}
			if lop.memory {
				// The fast path charges nothing for memory that need not
				// grow: true of the plain memory gas, and of no other.
				if spec.DynamicGasFn != "pureMemoryGascost" {
					t.Errorf("%v in %s: dynamic gas %s, execLocal assumes pureMemoryGascost", lop.op, fork.Name, spec.DynamicGasFn)
				}
			} else if spec.DynamicGasFn != "" || spec.MemorySizeFn != "" {
				t.Errorf("%v in %s: has dynamic gas (%s) or a memory size (%s)", lop.op, fork.Name, spec.DynamicGasFn, spec.MemorySizeFn)
			}
		}
		if !defined {
			t.Errorf("%v: defined in no fork", lop.op)
		}
	}
}

// checkLocalDiff runs code in the table loop and in execLocal, under every
// fork of the differential tests, and requires the same outcome.
func checkLocalDiff(t *testing.T, code, input []byte, gas uint64) {
	t.Helper()
	for _, fk := range diffForks {
		table := runOne(t, fk.cfg, fk.merged, true, code, input, gas)
		local := runOne(t, fk.cfg, fk.merged, false, code, input, gas)
		if where, ok := local.equal(table); !ok {
			t.Fatalf("divergence in %s (fork %s): code=%x input=%x gas=%d\n  table: ret=%x %s err=%q\n  local: ret=%x %s err=%q",
				where, fk.name, code, input, gas, table.ret, gasSummary(table.gas), table.errStr, local.ret, gasSummary(local.gas), local.errStr)
		}
	}
}

// returnTop is code that returns the top of the stack.
var returnTop = asm(PUSH1, 0x00, MSTORE, PUSH1, 0x20, PUSH1, 0x00, RETURN)

// TestLocalBounds runs every opcode execLocal has a body for at the stack
// depths around its bounds and with the gas around its cost.
func TestLocalBounds(t *testing.T) {
	for _, lop := range localOps() {
		withDepth := func(d int) []byte {
			return append(bytes.Repeat([]byte{byte(CALLDATASIZE)}, d), byte(lop.op))
		}
		for _, d := range []int{lop.min - 1, lop.min, lop.max, lop.max + 1} {
			if d < 0 || d > int(params.StackLimit) {
				continue
			}
			code := withDepth(d)
			checkLocalDiff(t, code, nil, 1_000_000)
			checkLocalDiff(t, append(code, bytes.Repeat([]byte{byte(POP)}, int(params.StackLimit)+1)...), nil, 1_000_000)
		}
		base := GasQuickStep * uint64(lop.min)
		for gas := base; gas <= base+lop.gas+2; gas++ {
			checkLocalDiff(t, append(withDepth(lop.min), returnTop...), nil, gas)
		}
	}
}

// TestLocalPushes checks the pushes at both ends of the code, where their
// data is cut short or the bytes before it are not there to be read.
func TestLocalPushes(t *testing.T) {
	data := make([]byte, 32)
	for i := range data {
		data[i] = byte(0xa0 + i)
	}
	for n := range 33 {
		push := PUSH0 + OpCode(n)
		for _, before := range []int{0, 1, 6, 7, 8, 9, 22, 23, 24, 25, 30, 31, 32, 33, 40} {
			prefix := bytes.Repeat([]byte{byte(JUMPDEST)}, before)
			// Cut anywhere in the data, then whole and followed by code.
			for have := range n + 1 {
				code := append(append(prefix[:before:before], byte(push)), data[:have]...)
				checkLocalDiff(t, code, nil, 100_000)
			}
			code := append(append(append(prefix[:before:before], byte(push)), data[:n]...), returnTop...)
			checkLocalDiff(t, code, nil, 100_000)
		}
	}
}

// TestLocalStack checks that DUP and SWAP move whole words, and the right ones.
func TestLocalStack(t *testing.T) {
	r := rand.New(rand.NewSource(4))
	var items []byte
	for range 17 {
		w := make([]byte, 32)
		r.Read(w)
		items = append(items, asm(PUSH32, w)...)
	}
	for i := range 16 {
		dup, swap := DUP1+OpCode(i), SWAP1+OpCode(i)
		checkLocalDiff(t, asm(items, dup, returnTop), nil, 100_000)
		checkLocalDiff(t, asm(items, swap, returnTop), nil, 100_000)
		checkLocalDiff(t, asm(items, swap, swap, returnTop), nil, 100_000)
		if i < 15 {
			checkLocalDiff(t, asm(items, swap, dup+1, returnTop), nil, 100_000) // what went down
		} else {
			checkLocalDiff(t, asm(items, swap, POP, SWAP15, returnTop), nil, 100_000)
		}
	}
}

// localWords are operands at the edges of what the arithmetic distinguishes.
func localWords(r *rand.Rand) [][]byte {
	word := func(fill byte, set map[int]byte) []byte {
		w := bytes.Repeat([]byte{fill}, 32)
		for i, b := range set {
			w[i] = b
		}
		return w
	}
	words := [][]byte{
		word(0, nil), word(0, map[int]byte{31: 1}), word(0, map[int]byte{31: 2}), word(0xff, nil),
		word(0xff, map[int]byte{31: 0xfe}), word(0, map[int]byte{0: 0x80}), word(0xff, map[int]byte{0: 0x7f}),
		word(0, map[int]byte{24: 1}), word(0, map[int]byte{23: 1}), word(0, map[int]byte{16: 1}), word(0, map[int]byte{15: 1}),
		word(0, map[int]byte{8: 1}), word(0, map[int]byte{7: 1}), word(0, map[int]byte{24: 0xff, 25: 0xff, 26: 0xff, 27: 0xff, 28: 0xff, 29: 0xff, 30: 0xff, 31: 0xff}),
		word(0, map[int]byte{31: 31}), word(0, map[int]byte{31: 32}), word(0, map[int]byte{31: 63}), word(0, map[int]byte{31: 64}),
		word(0, map[int]byte{31: 65}), word(0, map[int]byte{31: 255}), word(0, map[int]byte{30: 1}), word(0, map[int]byte{30: 1, 31: 1}),
	}
	for range 6 {
		w := make([]byte, 32)
		r.Read(w)
		words = append(words, w)
	}
	return words
}

// TestLocalArithmetic checks the opcodes of one and two operands on operands
// at the edges and at random.
func TestLocalArithmetic(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	words := localWords(r)
	for _, op := range []OpCode{ADD, SUB, MUL, DIV, SDIV, MOD, SMOD, SIGNEXTEND, LT, GT, SLT, SGT, EQ, AND, OR, XOR, BYTE, SHL, SHR, SAR} {
		for _, x := range words {
			for _, y := range words {
				checkLocalDiff(t, append(asm(PUSH32, y, PUSH32, x, op), returnTop...), nil, 100_000)
			}
		}
	}
	for _, op := range []OpCode{ISZERO, NOT} {
		for _, x := range words {
			checkLocalDiff(t, append(asm(PUSH32, x, op), returnTop...), nil, 100_000)
		}
	}
	// The two of three operands, with every modulus.
	for _, op := range []OpCode{ADDMOD, MULMOD} {
		for i, x := range words {
			for j, y := range words {
				if (i+j)%4 != 0 {
					continue
				}
				for _, m := range words {
					checkLocalDiff(t, append(asm(PUSH32, m, PUSH32, y, PUSH32, x, op), returnTop...), nil, 100_000)
				}
			}
		}
	}
}

// TestLocalShifts checks SHL, SHR and SAR by every count, with what is left
// of a value after each: the words that a count of 64 or more moves, and the
// bits that cross from one word to the next.
func TestLocalShifts(t *testing.T) {
	r := rand.New(rand.NewSource(5))
	values := [][]byte{bytes.Repeat([]byte{0xff}, 32), bytes.Repeat([]byte{0x80, 0, 0, 0, 0, 0, 0, 1}, 4)}
	for range 3 {
		w := make([]byte, 32)
		r.Read(w)
		values = append(values, w)
	}
	for _, op := range []OpCode{SHL, SHR, SAR} {
		for _, value := range values {
			for count := range 260 {
				checkLocalDiff(t, append(asm(PUSH32, value, PUSH2, byte(count>>8), byte(count), op), returnTop...), nil, 100_000)
			}
		}
	}
}

// TestLocalSignExtend checks SIGNEXTEND from every byte of a word, and from
// past its last, with either sign there.
func TestLocalSignExtend(t *testing.T) {
	r := rand.New(rand.NewSource(7))
	values := [][]byte{bytes.Repeat([]byte{0x80}, 32), bytes.Repeat([]byte{0x7f}, 32), bytes.Repeat([]byte{0xff}, 32), make([]byte, 32)}
	for range 4 {
		w := make([]byte, 32)
		r.Read(w)
		values = append(values, w)
	}
	for _, value := range values {
		for from := range 34 {
			checkLocalDiff(t, append(asm(PUSH32, value, PUSH1, byte(from), SIGNEXTEND), returnTop...), nil, 100_000)
		}
		for _, from := range localWords(r) {
			checkLocalDiff(t, append(asm(PUSH32, value, PUSH32, from, SIGNEXTEND), returnTop...), nil, 100_000)
		}
	}
}

// TestLocalContext checks ADDRESS, CALLER and CALLVALUE in a call whose
// addresses and value have no two bytes alike: what the opcode pushes is what
// the call was made with, in the table loop and in execLocal.
func TestLocalContext(t *testing.T) {
	var (
		caller = common.HexToAddress("0x0102030405060708090a0b0c0d0e0f1011121314")
		self   = common.HexToAddress("0xa1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4")
		value  = new(uint256.Int).SetBytes(common.FromHex("0x7172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f90"))
	)
	for _, tc := range []struct {
		op   OpCode
		want []byte
	}{
		{ADDRESS, common.LeftPadBytes(self[:], 32)},
		{CALLER, common.LeftPadBytes(caller[:], 32)},
		{CALLVALUE, value.PaddedBytes(32)},
	} {
		for _, fk := range diffForks {
			for _, useTable := range []bool{true, false} {
				statedb := newDiffState(t)
				statedb.SetCode(self, append(asm(tc.op), returnTop...), tracing.CodeChangeUnspecified)
				statedb.SetBalance(caller, new(uint256.Int).SetAllOne(), tracing.BalanceChangeUnspecified)
				evm := NewEVM(diffBlockCtx(fk.merged), statedb, fk.cfg, Config{})
				evm.SetTxContext(TxContext{Origin: caller, GasPrice: uint256.NewInt(1)})
				evm.forceTableLoop = useTable
				ret, left, err := evm.Call(caller, self, nil, NewGasBudget(100_000, 0), value)
				if err != nil || !bytes.Equal(ret, tc.want) || left.ExecutionGas != 100_000-2-3-3-3-3-3 {
					t.Fatalf("%v (fork %s, table loop %v): ret=%x err=%v gas left %d, want %x", tc.op, fk.name, useTable, ret, err, left.ExecutionGas, tc.want)
				}
			}
		}
	}
}

// TestLocalMemory checks MLOAD, MSTORE, MSTORE8 and CALLDATALOAD on either side of
// what their fast paths take: the end of the memory, the end of the input.
func TestLocalMemory(t *testing.T) {
	r := rand.New(rand.NewSource(2))
	input := make([]byte, 100)
	r.Read(input)
	value := make([]byte, 32)
	r.Read(value)
	huge := func(i int) []byte { w := make([]byte, 32); w[i] = 1; return w }
	offsets := [][]byte{{0}, {1}, {31}, {32}, {33}, {63}, {64}, {65}, {67}, {68}, {69}, {95}, {96}, {97}, {99}, {100}, {101}, {0x01, 0x00},
		{0xff, 0xff}, {0x01, 0x00, 0x00, 0x00}, {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xe0}, {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, huge(23), huge(15), huge(0)}
	push := func(b []byte) []byte { return append([]byte{byte(PUSH1) + byte(len(b)-1)}, b...) }
	// The memory is 96 bytes when the opcode runs.
	grow := asm(PUSH1, 0x01, PUSH1, 0x5f, MSTORE8)
	for _, off := range offsets {
		for _, gas := range []uint64{100_000, 1 << 40} {
			checkLocalDiff(t, append(asm(grow, push(off), MLOAD), returnTop...), input, gas)
			checkLocalDiff(t, asm(grow, PUSH32, value, push(off), MSTORE, MSIZE, PUSH1, 0x00, RETURN), input, gas)
			checkLocalDiff(t, asm(grow, PUSH32, value, push(off), MSTORE, PUSH1, 0x80, PUSH1, 0x00, RETURN), input, gas)
			checkLocalDiff(t, asm(grow, PUSH32, value, push(off), MSTORE8, MSIZE, PUSH1, 0x00, MSTORE, PUSH1, 0x80, PUSH1, 0x00, RETURN), input, gas)
			checkLocalDiff(t, append(asm(push(off), CALLDATALOAD), returnTop...), input, gas)
			for _, size := range []int{0, 1, 31, 32, 33, 64} {
				checkLocalDiff(t, append(asm(push(off), CALLDATALOAD), returnTop...), input[:size], gas)
			}
		}
	}
}

// TestLocalMemoryGrowth checks the MSTORE that grows the memory, which
// execLocal does itself where the memory has room: at every offset around
// that room, twice over for the second to find what the first left, and with
// the gas around what the growth costs.
func TestLocalMemoryGrowth(t *testing.T) {
	r := rand.New(rand.NewSource(6))
	value := make([]byte, 32)
	r.Read(value)
	// The memory is 128 bytes when the opcode runs, with room for more: it
	// has been appended to twice.
	grow := asm(PUSH1, 0x01, PUSH1, 0x5f, MSTORE8, PUSH1, 0x01, PUSH1, 0x7f, MSTORE8)
	tail := asm(MSIZE, PUSH2, 0x04, 0x00, MSTORE, GAS, PUSH2, 0x04, 0x20, MSTORE, PUSH2, 0x04, 0x40, PUSH1, 0x00, RETURN)
	for off := 0; off < 0x300; off += 1 + off/40 {
		store := asm(PUSH32, value, PUSH2, byte(off>>8), byte(off), MSTORE)
		checkLocalDiff(t, asm(grow, store, tail), nil, 100_000)
		for _, next := range []int{off + 1, off + 32, off + 33, 2 * off, 0x2f0} {
			checkLocalDiff(t, asm(grow, store, PUSH32, value, PUSH2, byte(next>>8), byte(next), MSTORE, tail), nil, 100_000)
		}
	}
	for _, off := range []int{97, 128, 150, 0x2f0} {
		code := asm(grow, PUSH32, value, PUSH2, byte(off>>8), byte(off), MSTORE, tail)
		for gas := uint64(20); gas < 140; gas++ {
			checkLocalDiff(t, code, nil, gas)
		}
	}
}

// TestLocalJumps checks jumps to every position of a code that has valid
// destinations, bytes that only look like one, and none past its end.
func TestLocalJumps(t *testing.T) {
	// 0: the jump under test, 6 bytes; then a JUMPDEST, one inside the data
	// of a PUSH2, one after it, and the return of a marker.
	tail := asm(JUMPDEST, PUSH2, byte(JUMPDEST), byte(JUMPDEST), JUMPDEST, PUSH1, 0x2a, returnTop)
	huge := func(i int) []byte { w := make([]byte, 32); w[i] = 1; return w }
	for dest := range 40 {
		for _, gas := range []uint64{100_000, 20, 12, 11, 10, 9, 5} {
			checkLocalDiff(t, asm(PUSH1, dest, JUMP, STOP, STOP, STOP, tail), nil, gas)
			for _, cond := range []int{0, 1} {
				checkLocalDiff(t, asm(PUSH1, cond, PUSH1, dest, JUMPI, STOP, tail), nil, gas)
			}
		}
	}
	for _, i := range []int{0, 15, 23, 24} {
		checkLocalDiff(t, asm(PUSH32, huge(i), JUMP, tail), nil, 100_000)
		checkLocalDiff(t, asm(PUSH1, 0x01, PUSH32, huge(i), JUMPI, tail), nil, 100_000)
		checkLocalDiff(t, asm(PUSH32, huge(i), PUSH32, huge(i), JUMPI, tail), nil, 100_000)
		checkLocalDiff(t, asm(PUSH32, huge(i), PUSH1, 0x44, JUMPI, tail), nil, 100_000) // true, to its JUMPDEST
	}
	// A destination that is one only in its low 64 bits.
	for _, i := range []int{0, 15, 23} {
		dest := huge(i)
		dest[31] = 0x26 // the JUMPDEST after the 33 bytes of the push and 5 more
		for _, jump := range [][]byte{asm(JUMP, STOP, STOP, STOP, STOP), asm(PUSH1, 0x01, SWAP1, JUMPI, STOP)} {
			checkLocalDiff(t, asm(PUSH32, dest, jump, JUMPDEST, PUSH1, 0x2a, returnTop), nil, 100_000)
		}
	}
	// Init code, which has no code hash to file its analysis under.
	checkLocalDiff(t, asm(
		PUSH11, asm(PUSH1, 0x05, JUMP, STOP, STOP, JUMPDEST, PUSH1, 0x00, PUSH1, 0x00, RETURN), PUSH1, 0x00, MSTORE,
		PUSH1, 0x0b, PUSH1, 0x15, PUSH1, 0x00, CREATE, returnTop), nil, 1_000_000)
}

// TestLocalJumpPairs checks the jumps that execLocal takes together with the
// PUSH2 of their destination and with the JUMPDEST they land on: with the gas
// around what the three cost, at the stack depths where one of them fails,
// to destinations that are not one, and at the end of the code.
func TestLocalJumpPairs(t *testing.T) {
	// The analysis is the work of a first jump, which is not in a pair.
	head := asm(PUSH1, 0x03, JUMP, JUMPDEST)
	// A JUMPDEST after a byte, one inside the data of a PUSH2, one after it,
	// and the return of a marker.
	tail := asm(STOP, JUMPDEST, PUSH2, byte(JUMPDEST), byte(JUMPDEST), JUMPDEST, PUSH1, 0x2a, returnTop)
	pair := func(dest int, jump OpCode) []byte {
		return asm(PUSH2, byte(dest>>8), byte(dest), jump)
	}
	gases := []uint64{100_000}
	for gas := uint64(10); gas <= 40; gas++ {
		gases = append(gases, gas)
	}
	for _, dest := range append([]int{0x100, 0x7fff, 0xffff}, intRange(48)...) {
		for _, gas := range gases {
			checkLocalDiff(t, asm(head, pair(dest, JUMP), tail), nil, gas)
			checkLocalDiff(t, asm(head, pair(dest, JUMPI), tail), nil, gas) // no condition
			for _, cond := range []int{0, 1} {
				checkLocalDiff(t, asm(head, PUSH1, cond, pair(dest, JUMPI), tail), nil, gas)
			}
		}
	}
	// A condition that is one only above its low 64 bits.
	for _, i := range []int{0, 15, 23} {
		cond := make([]byte, 32)
		cond[i] = 1
		checkLocalDiff(t, asm(head, PUSH32, cond, pair(4+33+4+1, JUMPI), tail), nil, 100_000)
	}
	// The stack with no room for the destination, and with just enough.
	for _, depth := range []int{int(params.StackLimit) - 2, int(params.StackLimit) - 1, int(params.StackLimit)} {
		fill := bytes.Repeat([]byte{byte(CALLDATASIZE)}, depth)
		dest := len(head) + depth + 4 + 1
		for _, jump := range []OpCode{JUMP, JUMPI} {
			checkLocalDiff(t, asm(head, fill, pair(dest, jump), tail), []byte{1}, 1_000_000)
			checkLocalDiff(t, asm(head, fill, pair(dest, jump), tail), nil, 1_000_000)
		}
	}
	// The end of the code after each byte of a pair, which jumps back to the
	// first JUMPDEST until the gas runs out.
	for _, jump := range []OpCode{JUMP, JUMPI} {
		whole := asm(head, PUSH1, 0x01, pair(3, jump))
		for cut := range 5 {
			for _, gas := range []uint64{100_000, 500, 499, 498, 497} {
				checkLocalDiff(t, whole[:len(whole)-cut], nil, gas)
			}
		}
	}
}

func intRange(n int) []int {
	s := make([]int, n)
	for i := range s {
		s[i] = i
	}
	return s
}

// TestLocalAfterCalls checks that the stack is where execLocal left it after
// a call has run in a frame above: the callee's stack is carved out of the
// same arena, which it may have had to move.
func TestLocalAfterCalls(t *testing.T) {
	call := asm(PUSH1, 0x20, PUSH1, 0x00, PUSH1, 0x00, PUSH1, 0x00, PUSH1, 0x00, PUSH20, diffCalleeAddr.Bytes(), PUSH2, 0xff, 0xff, CALL)
	for _, depth := range []int{0, 1, 500, 1000, 1016} {
		code := bytes.Repeat([]byte{byte(GAS)}, depth)
		code = append(code, asm(PUSH1, 0x11, PUSH1, 0x22, call, ADD, ADD, call, POP, DUP2, SWAP1, SUB, returnTop)...)
		checkLocalDiff(t, code, nil, 1_000_000)
	}
}

// TestLocalRandom runs random sequences of the opcodes execLocal has bodies
// for, with enough of the others for it to go back and forth, and with every
// amount of gas up to what the sequence needs.
func TestLocalRandom(t *testing.T) {
	r := rand.New(rand.NewSource(3))
	var pool []OpCode
	for _, lop := range localOps() {
		pool = append(pool, lop.op)
		if lop.op >= PUSH1 && lop.op <= PUSH4 || lop.op >= DUP1 && lop.op <= DUP4 || lop.op == SWAP1 || lop.op == SWAP2 {
			pool = append(pool, lop.op, lop.op, lop.op)
		}
	}
	pool = append(pool, MSTORE8, MSIZE, PC, ADDRESS, CALLER, CALLVALUE, CODESIZE, KECCAK256, SLOAD, SSTORE, ADDMOD, MULMOD, EXP, CALLDATACOPY, RETURN, STOP, REVERT, INVALID)
	input := make([]byte, 68)
	r.Read(input)
	programs := 1500
	if testing.Short() {
		programs = 200
	}
	for range programs {
		var code []byte
		for n := 3 + r.Intn(60); n > 0; n-- {
			op := pool[r.Intn(len(pool))]
			if op == JUMP || op == JUMPI || op == MLOAD || op == MSTORE || op == CALLDATALOAD {
				// A small operand more often than not, to land somewhere.
				switch r.Intn(4) {
				case 0:
				case 1:
					code = append(code, byte(PUSH2), 0x00, byte(r.Intn(96)))
				default:
					code = append(code, byte(PUSH1), byte(r.Intn(96)))
				}
			}
			code = append(code, byte(op))
			if op >= PUSH1 && op <= PUSH32 {
				data := make([]byte, int(op-PUSH1)+1)
				r.Read(data)
				if r.Intn(3) == 0 {
					data[0] = byte(JUMPDEST)
				}
				code = append(code, data...)
			}
		}
		if r.Intn(2) == 0 {
			code = append(code, returnTop...)
		}
		checkLocalDiff(t, code, input, 1_000_000)
		for range 8 {
			checkLocalDiff(t, code, input, uint64(r.Intn(400)))
		}
	}
}
