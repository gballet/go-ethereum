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
	"encoding/binary"
	"fmt"
	"math/big"
	"os"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/crypto"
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

func readBytes(data []byte) ([]byte, []byte) {
	n := binary.LittleEndian.Uint32(data)
	return data[4 : 4+n], data[4+n:]
}
