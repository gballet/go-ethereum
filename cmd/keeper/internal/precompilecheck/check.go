// Copyright 2026 The go-ethereum Authors
// This file is part of go-ethereum.
//
// go-ethereum is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// go-ethereum is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with go-ethereum. If not, see <http://www.gnu.org/licenses/>.

//go:build zisk

// The guest: runs every vector on the precompiles as built for ZisK and
// reports. See pack.go for the stream and the commands.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"hash/fnv"
	"math/big"
	"os"
	"unsafe"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/core/vm/runtime"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/holiman/uint256"
)

func main() {
	data, err := readVectors()
	if err != nil {
		fmt.Fprintln(os.Stderr, "reading the vectors:", err)
		os.Exit(2)
	}
	passed, failed := 0, 0
	for len(data) >= 2 {
		kind, addr := data[0], data[1]
		data = data[2:]
		var name, input, expected []byte
		name, data = readBytes(data)
		input, data = readBytes(data)
		if kind == 0 {
			expected, data = readBytes(data)
		}
		p := (*vm.PrecompiledContractsOsaka())[common.BytesToAddress([]byte{addr})]
		out, err := p.Run(input)
		if addr == 0x05 {
			// The vectors of MODEXP are older than the cap that Osaka puts
			// on its operands: Prague's has the result of all of them, and
			// Osaka's that of those it does not refuse.
			pragueOut, pragueErr := (*vm.PrecompiledContractsPrague())[common.BytesToAddress([]byte{addr})].Run(input)
			if err == nil && !bytes.Equal(out, pragueOut) {
				pragueErr = fmt.Errorf("Osaka returns %x", out)
			}
			out, err = pragueOut, pragueErr
		}
		ok := false
		switch kind {
		case 0:
			ok = err == nil && bytes.Equal(out, expected)
		case 1:
			ok = err != nil
		}
		if ok {
			passed++
		} else {
			failed++
			fmt.Fprintf(os.Stderr, "FAIL %s: err=%v out=%x\n", name, err, out)
		}
	}
	cp, cf := checkCurve()
	passed, failed = passed+cp, failed+cf
	wp, wf := checkWords()
	passed, failed = passed+wp, failed+wf
	sp, sf := checkSha256()
	passed, failed = passed+sp, failed+sf
	kp, kf := checkKeccak()
	passed, failed = passed+kp, failed+kf
	fmt.Printf("precompiles: %d passed, %d failed\n", passed, failed)
	if failed > 0 {
		os.Exit(1)
	}
}

// checkCurve exercises crypto.S256 (the group law on the secp256k1 precompiles
// under the zisk tag) against known multiples of the generator, and the
// signature helpers built on it.
func checkCurve() (passed, failed int) {
	check := func(ok bool, name string) {
		if ok {
			passed++
		} else {
			failed++
			fmt.Fprintf(os.Stderr, "FAIL curve/%s\n", name)
		}
	}
	curve := crypto.S256()
	gx, gy := curve.Params().Gx, curve.Params().Gy
	// 2G and 3G (the constants of every secp256k1 test vector set).
	x2, _ := new(big.Int).SetString("c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5", 16)
	y2, _ := new(big.Int).SetString("1ae168fea63dc339a3c58419466ceaeef7f632653266d0e1236431a950cfe52a", 16)
	x3, _ := new(big.Int).SetString("f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9", 16)
	y3, _ := new(big.Int).SetString("388f7b0f632de8140fe337e62a37f3566500a99934c2231b6cb9fd7584b8e672", 16)
	dx, dy := curve.Double(gx, gy)
	check(dx.Cmp(x2) == 0 && dy.Cmp(y2) == 0, "double")
	ax, ay := curve.Add(gx, gy, x2, y2)
	check(ax.Cmp(x3) == 0 && ay.Cmp(y3) == 0, "add")
	sx, sy := curve.ScalarBaseMult([]byte{3})
	check(sx.Cmp(x3) == 0 && sy.Cmp(y3) == 0, "scalar base mult")
	mx, my := curve.ScalarMult(x2, y2, []byte{1, 0}) // 256 * 2G = 512G
	bx, by := curve.ScalarBaseMult([]byte{2, 0})
	check(mx.Cmp(bx) == 0 && my.Cmp(by) == 0, "scalar mult")
	// G + (-G) is the point at infinity, reported as (0, 0).
	negy := new(big.Int).Sub(curve.Params().P, gy)
	ix, iy := curve.Add(gx, gy, gx, negy)
	check(ix.Sign() == 0 && iy.Sign() == 0, "add to infinity")
	// A private key's public key, recovered from a signature made elsewhere.
	key, _ := crypto.HexToECDSA("4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318")
	pub := crypto.FromECDSAPub(&key.PublicKey)
	check(len(pub) == 65 && pub[0] == 4, "public key from private key")
	// Sign is unavailable; the keeper's example payload holds a real signature,
	// its recovery is the ecRecover vectors above.
	back, err := crypto.UnmarshalPubkey(pub)
	check(err == nil && back.X.Cmp(key.PublicKey.X) == 0, "unmarshal")
	comp := crypto.CompressPubkey(&key.PublicKey)
	dec, err := crypto.DecompressPubkey(comp)
	check(err == nil && dec.X.Cmp(key.PublicKey.X) == 0 && dec.Y.Cmp(key.PublicKey.Y) == 0, "compress round trip")
	return
}

// checkWords runs the opcodes whose arithmetic the zisk build gives to ZisK
// (see core/vm/arith_zisk.go), and those next to them, in the EVM, and
// compares what they leave on the stack with uint256: on the values where a
// word overflows, a divisor is zero or a sign changes, taken two and three at
// a time, and on words of every length.
func checkWords() (passed, failed int) {
	special := []uint256.Int{
		{0}, {1}, {2}, {3}, {7}, {1 << 63}, {^uint64(0)}, {0, 1}, {^uint64(0), 1}, {0, 0, 1}, {0, 0, 0, 1},
		{0, 0, 0, 1 << 63}, {1, 0, 0, 1 << 63}, {^uint64(0), ^uint64(0), ^uint64(0), 1<<63 - 1},
		{^uint64(0), ^uint64(0), ^uint64(0), ^uint64(0)}, {^uint64(0) - 1, ^uint64(0), ^uint64(0), ^uint64(0)},
		// The moduli of the fields that contracts compute in.
		{0x3c208c16d87cfd47, 0x97816a916871ca8d, 0xb85045b68181585d, 0x30644e72e131a029},
		{0xfffffffefffffc2f, ^uint64(0), ^uint64(0), ^uint64(0)},
	}
	var operands [][3]uint256.Int
	for _, x := range special {
		for _, y := range special {
			for _, m := range special {
				operands = append(operands, [3]uint256.Int{x, y, m})
			}
		}
	}
	seed := uint64(88172645463325252)
	rnd := func() uint64 { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; return seed }
	word := func() (x uint256.Int) {
		x = uint256.Int{rnd(), rnd(), rnd(), rnd()}
		return *x.Rsh(&x, uint(rnd()%257))
	}
	for range 600 {
		operands = append(operands, [3]uint256.Int{word(), word(), word()})
	}
	ops := []struct {
		op   vm.OpCode
		want func(z, x, y, m *uint256.Int)
	}{
		{vm.ADD, func(z, x, y, m *uint256.Int) { z.Add(x, y) }},
		{vm.DIV, func(z, x, y, m *uint256.Int) { z.Div(x, y) }},
		{vm.MOD, func(z, x, y, m *uint256.Int) { z.Mod(x, y) }},
		{vm.SDIV, func(z, x, y, m *uint256.Int) { z.SDiv(x, y) }},
		{vm.SMOD, func(z, x, y, m *uint256.Int) { z.SMod(x, y) }},
		{vm.MUL, func(z, x, y, m *uint256.Int) { z.Mul(x, y) }},
		{vm.EXP, func(z, x, y, m *uint256.Int) { z.Exp(x, y) }},
		{vm.ADDMOD, func(z, x, y, m *uint256.Int) { z.AddMod(x, y, m) }},
		{vm.MULMOD, func(z, x, y, m *uint256.Int) { z.MulMod(x, y, m) }},
	}
	for _, o := range ops {
		// The code leaves every result in memory, one word after the other,
		// and returns them all.
		var code []byte
		push := func(x *uint256.Int) {
			b := x.Bytes32()
			code = append(append(code, byte(vm.PUSH32)), b[:]...)
		}
		for i := range operands {
			x, y, m := &operands[i][0], &operands[i][1], &operands[i][2]
			if o.op == vm.ADDMOD || o.op == vm.MULMOD {
				push(m)
			}
			push(y)
			push(x)
			code = append(code, byte(o.op), byte(vm.PUSH4), byte(i>>19), byte(i>>11), byte(i>>3), byte(i<<5), byte(vm.MSTORE))
		}
		size := len(operands) * 32
		code = append(code, byte(vm.PUSH4), byte(size>>24), byte(size>>16), byte(size>>8), byte(size), byte(vm.PUSH0), byte(vm.RETURN))
		out, _, err := runtime.Execute(code, nil, &runtime.Config{GasLimit: 1 << 40})
		if err != nil || len(out) != size {
			failed++
			fmt.Fprintf(os.Stderr, "FAIL words/%s: err=%v, %d bytes returned\n", o.op, err, len(out))
			continue
		}
		for i := range operands {
			x, y, m := operands[i][0], operands[i][1], operands[i][2]
			var want uint256.Int
			o.want(&want, &x, &y, &m)
			if got := new(uint256.Int).SetBytes32(out[32*i:]); got.Eq(&want) {
				passed++
			} else {
				failed++
				fmt.Fprintf(os.Stderr, "FAIL words/%s(%x, %x, %x): %x, expected %x\n", o.op, &x, &y, &m, got, &want)
			}
		}
	}
	return
}

// checkSha256 runs the SHA-256 of the standard library, whose block function
// is ZisK's precompile in the riscv64 guest (cmd/keeper/_overlay), on
// messages of every length up to five blocks, at every alignment: the
// precompile takes aligned words, which a message need not be. What the
// digests fold to was computed apart, with Python's hashlib.
func checkSha256() (passed, failed int) {
	check := func(ok bool, name string) {
		if ok {
			passed++
		} else {
			failed++
			fmt.Fprintf(os.Stderr, "FAIL sha256/%s\n", name)
		}
	}
	const maxLen = 300
	want := [8]uint64{
		0x1722bf7b0e6eb849, 0xc95ef8f894a80b3b, 0x50881c2ef15ce778, 0x05fa8b61608d35a2,
		0x2562655451fd2485, 0x212d85f3acd59d6b, 0x2c973fadbcb943cf, 0xfb1bd23d8e645223,
	}
	buf := make([]byte, 8+8+maxLen)
	start := int(-uintptr(unsafe.Pointer(&buf[0])) & 7)
	region := buf[start : start+8+maxLen] // starts at a multiple of 8
	for j := range region {
		region[j] = byte(j*131 + 17)
	}
	for off := range 8 {
		var (
			fold   = fnv.New64a()
			pieces = true
		)
		for n := 0; n <= maxLen; n++ {
			msg := region[off : off+n]
			sum := sha256.Sum256(msg)
			fold.Write(sum[:])
			// The same message, written in pieces that end before the end
			// of a block, at it and after it.
			h := sha256.New()
			for _, size := range []int{1, 62, 1, 1, 64, 127} {
				size = min(size, len(msg))
				h.Write(msg[:size])
				msg = msg[size:]
			}
			h.Write(msg)
			pieces = pieces && bytes.Equal(h.Sum(nil), sum[:])
		}
		check(fold.Sum64() == want[off], fmt.Sprintf("offset %d", off))
		check(pieces, fmt.Sprintf("offset %d, in pieces", off))
	}
	return
}

// checkKeccak hashes messages of every length up to five blocks, at every
// alignment: ZisK's keccak256 absorbs the blocks of an aligned message where
// they are, and those of any other through a copy. What the digests fold to
// was computed apart, with a Keccak-256 written in Python.
func checkKeccak() (passed, failed int) {
	check := func(ok bool, name string) {
		if ok {
			passed++
		} else {
			failed++
			fmt.Fprintf(os.Stderr, "FAIL keccak/%s\n", name)
		}
	}
	const maxLen = 700
	want := [8]uint64{
		0x8603fde3577f9de5, 0xcfa99062b382740a, 0xa8b4d76c99797417, 0x3eb6e70a9f7c9dc9,
		0x520b69ceba45f5aa, 0xc2fd95c634094a3b, 0xe86a71125864d3b7, 0x28964829e68a9070,
	}
	buf := make([]byte, 8+8+maxLen)
	start := int(-uintptr(unsafe.Pointer(&buf[0])) & 7)
	region := buf[start : start+8+maxLen] // starts at a multiple of 8
	for j := range region {
		region[j] = byte(j*131 + 17)
	}
	for off := range 8 {
		var (
			fold   = fnv.New64a()
			pieces = true
		)
		for n := 0; n <= maxLen; n++ {
			msg := region[off : off+n]
			sum := crypto.Keccak256Hash(msg)
			fold.Write(sum[:])
			// The same message, written in pieces that end before the end
			// of a block, at it and after it.
			h := crypto.NewKeccakState()
			for _, size := range []int{1, 134, 1, 1, 136, 271} {
				size = min(size, len(msg))
				h.Write(msg[:size])
				msg = msg[size:]
			}
			h.Write(msg)
			var got common.Hash
			h.Read(got[:])
			pieces = pieces && got == sum
		}
		check(fold.Sum64() == want[off], fmt.Sprintf("offset %d", off))
		check(pieces, fmt.Sprintf("offset %d, in pieces", off))
	}
	return
}

func readBytes(data []byte) ([]byte, []byte) {
	n := binary.LittleEndian.Uint32(data)
	return data[4 : 4+n], data[4+n:]
}
