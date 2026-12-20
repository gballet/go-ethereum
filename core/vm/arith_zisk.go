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

//go:build zisk

package vm

import (
	"unsafe"

	"github.com/0xPolygonHermez/zisk/ziskasm/lang/go"
	patched_big "github.com/ethereum/go-bigmodexpfix/src/math/big"
	"github.com/holiman/uint256"
)

// ZisK proves a 256-bit multiplication with a division in one row of a
// machine made for it, where the same arithmetic in instructions is hundreds
// of rows of the main one. An ADDMOD is that machine's a*1+b. The results
// are those of the EVM in every case, a zero divisor or modulus included.
//
// ADD is not here: a guest reaches a precompile through a call, which costs
// more than the four additions with carry.

// le is x as ZisK takes a word: four limbs, least significant first, which
// is what a uint256.Int is.
func le(x *uint256.Int) *zkvm.U256LE { return (*zkvm.U256LE)(unsafe.Pointer(x)) }

// wordDiv sets z to x / y, as DIV does.
func wordDiv(z, x, y *uint256.Int) {
	if x.IsUint64() {
		// A quotient of zero, or of two machine words: one instruction.
		z.Div(x, y)
		return
	}
	*le(z) = zkvm.U256LEDiv(le(x), le(y))
}

// wordMul sets z to x * y, as MUL does.
func wordMul(z, x, y *uint256.Int) {
	*le(z) = zkvm.U256LEMul(le(x), le(y))
}

// wordExp sets z to x ** y, as EXP does.
func wordExp(z, x, y *uint256.Int) {
	*le(z) = zkvm.U256LEExp(le(x), le(y))
}

// wordMod sets z to x % y, as MOD does.
func wordMod(z, x, y *uint256.Int) {
	if x.IsUint64() {
		z.Mod(x, y)
		return
	}
	*le(z) = zkvm.U256LEMod(le(x), le(y))
}

// wordAddMod sets z to (x + y) % m, as ADDMOD does.
func wordAddMod(z, x, y, m *uint256.Int) {
	*le(z) = zkvm.U256LEAddMod(le(x), le(y), le(m))
}

// wordMulMod sets z to x * y % m, as MULMOD does.
func wordMulMod(z, x, y, m *uint256.Int) {
	*le(z) = zkvm.U256LEMulMod(le(x), le(y), le(m))
}

// modexpMaxLen is the length of the longest operand that ZisK's modexp
// takes. EIP-7823 allows none longer.
const modexpMaxLen = 1024

// modexp returns base^exp % mod, big-endian and without leading zeros. The
// modulus is not zero.
func modexp(base, exp, mod []byte) []byte {
	if len(base) > 0 && len(exp) > 0 && max(len(base), len(exp), len(mod)) <= modexpMaxLen {
		if out, err := zkvm.Modexp(base, exp, mod); err == nil {
			return out
		}
	}
	// An operand that is empty, or longer than any that a fork with EIP-7823
	// accepts.
	b := new(patched_big.Int).SetBytes(base)
	return b.Exp(b, new(patched_big.Int).SetBytes(exp), new(patched_big.Int).SetBytes(mod)).Bytes()
}
