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

//go:build !zisk

package vm

import (
	patched_big "github.com/ethereum/go-bigmodexpfix/src/math/big"
	"github.com/holiman/uint256"
)

// The arithmetic that a zkVM may have a precompile for: MUL, DIV, MOD,
// ADDMOD, MULMOD and EXP on the words of the EVM, and the exponentiation of
// MODEXP. This file is the arithmetic of every other build; arith_zisk.go
// is that of ZisK.

// wordDiv sets z to x / y, as DIV does.
func wordDiv(z, x, y *uint256.Int) { z.Div(x, y) }

// wordMul sets z to x * y, as MUL does.
func wordMul(z, x, y *uint256.Int) { z.Mul(x, y) }

// wordExp sets z to x ** y, as EXP does.
func wordExp(z, x, y *uint256.Int) { z.Exp(x, y) }

// wordMod sets z to x % y, as MOD does.
func wordMod(z, x, y *uint256.Int) { z.Mod(x, y) }

// wordAddMod sets z to (x + y) % m, as ADDMOD does.
func wordAddMod(z, x, y, m *uint256.Int) { z.AddMod(x, y, m) }

// wordMulMod sets z to x * y % m, as MULMOD does.
func wordMulMod(z, x, y, m *uint256.Int) { z.MulMod(x, y, m) }

// modexp returns base^exp % mod, big-endian and without leading zeros. The
// modulus is not zero.
func modexp(base, exp, mod []byte) []byte {
	b := new(patched_big.Int).SetBytes(base)
	m := new(patched_big.Int).SetBytes(mod)
	if b.BitLen() == 1 { // a bit length of 1 means it's 1 (or -1).
		// If base == 1, then we can just return base % mod (if mod >= 1, which it is)
		return b.Mod(b, m).Bytes()
	}
	return b.Exp(b, new(patched_big.Int).SetBytes(exp), m).Bytes()
}
