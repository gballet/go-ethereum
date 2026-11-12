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

package crypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"errors"
	"math/big"

	"github.com/0xPolygonHermez/zisk/ziskasm/lang/go/precompiles"
)

// The secp256k1 curve for the ZisK zkVM, in place of the decred library: the
// group law runs on the secp256k1_add/secp256k1_dbl precompiles, and the
// constants are literals, so nothing is parsed or precomputed at package
// init (decred's init parsed its constants from hex and cost a guest a
// million instructions). Signing is not available: a guest verifies, it does
// not sign.

var (
	secp256k1P  = bigFromLimbs(0xFFFFFFFEFFFFFC2F, 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF)
	secp256k1B  = big.NewInt(7)
	secp256k1Gx = bigFromLimbs(0x59F2815B16F81798, 0x029BFCDB2DCE28D9, 0x55A06295CE870B07, 0x79BE667EF9DCBBAC)
	secp256k1Gy = bigFromLimbs(0x9C47D08FFB10D4B8, 0xFD17B448A6855419, 0x5DA4FBFC0E1108A8, 0x483ADA7726A3C465)

	secp256k1Params = &elliptic.CurveParams{
		P:       secp256k1P,
		N:       bigFromLimbs(0xBFD25E8CD0364141, 0xBAAEDCE6AF48A03B, 0xFFFFFFFFFFFFFFFE, 0xFFFFFFFFFFFFFFFF),
		B:       secp256k1B,
		Gx:      secp256k1Gx,
		Gy:      secp256k1Gy,
		BitSize: 256,
		Name:    "secp256k1",
	}
	secp256k1Curve = ziskCurve{}
)

// bigFromLimbs builds a big.Int from little-endian 64-bit limbs.
func bigFromLimbs(limbs ...uint64) *big.Int {
	words := make([]big.Word, len(limbs))
	for i, l := range limbs {
		words[i] = big.Word(l)
	}
	return new(big.Int).SetBits(words)
}

// S256 returns an instance of the secp256k1 curve.
func S256() EllipticCurve {
	return secp256k1Curve
}

// ziskCurve implements EllipticCurve on the ZisK precompiles.
type ziskCurve struct{}

func (ziskCurve) Params() *elliptic.CurveParams { return secp256k1Params }

// IsOnCurve reports whether (x, y) is a canonical point of the curve.
func (ziskCurve) IsOnCurve(x, y *big.Int) bool {
	if x.Sign() < 0 || x.Cmp(secp256k1P) >= 0 || y.Sign() < 0 || y.Cmp(secp256k1P) >= 0 {
		return false
	}
	// y² == x³ + 7 (mod p)
	lhs := new(big.Int).Mul(y, y)
	lhs.Mod(lhs, secp256k1P)
	rhs := new(big.Int).Mul(x, x)
	rhs.Mul(rhs, x)
	rhs.Add(rhs, secp256k1B)
	rhs.Mod(rhs, secp256k1P)
	return lhs.Cmp(rhs) == 0
}

// point is an affine point in the precompiles' layout: x then y, four
// little-endian limbs each. The point at infinity, which the instructions
// cannot represent, is tracked beside it.
type point struct {
	c   [8]uint64
	inf bool
}

func toPoint(x, y *big.Int) point {
	if x == nil || y == nil || (x.Sign() == 0 && y.Sign() == 0) {
		return point{inf: true}
	}
	var p point
	limbs(x, p.c[:4])
	limbs(y, p.c[4:])
	return p
}

func (p *point) coords() (*big.Int, *big.Int) {
	if p.inf {
		return new(big.Int), new(big.Int)
	}
	return fromLimbs(p.c[:4]), fromLimbs(p.c[4:])
}

func limbs(v *big.Int, out []uint64) {
	for i := range out {
		out[i] = 0
	}
	for i, w := range v.Bits() {
		if i < len(out) {
			out[i] = uint64(w)
		}
	}
}

func fromLimbs(l []uint64) *big.Int { return bigFromLimbs(l...) }

// add sets p = p + q.
func (p *point) add(q *point) {
	switch {
	case q.inf:
	case p.inf:
		*p = *q
	case p.c[0] == q.c[0] && p.c[1] == q.c[1] && p.c[2] == q.c[2] && p.c[3] == q.c[3]:
		if p.c[4] == q.c[4] && p.c[5] == q.c[5] && p.c[6] == q.c[6] && p.c[7] == q.c[7] {
			precompiles.Secp256k1Dbl(&p.c)
		} else {
			*p = point{inf: true}
		}
	default:
		precompiles.Secp256k1Add(&p.c, &q.c)
	}
}

func (ziskCurve) Add(x1, y1, x2, y2 *big.Int) (*big.Int, *big.Int) {
	p, q := toPoint(x1, y1), toPoint(x2, y2)
	p.add(&q)
	return p.coords()
}

func (ziskCurve) Double(x1, y1 *big.Int) (*big.Int, *big.Int) {
	p := toPoint(x1, y1)
	if !p.inf {
		precompiles.Secp256k1Dbl(&p.c)
	}
	return p.coords()
}

// scalarMult returns k * p by double-and-add, k a big-endian scalar.
func scalarMult(p point, k []byte) point {
	acc := point{inf: true}
	for _, b := range k {
		for bit := 7; bit >= 0; bit-- {
			if !acc.inf {
				precompiles.Secp256k1Dbl(&acc.c)
			}
			if b>>uint(bit)&1 == 1 {
				acc.add(&p)
			}
		}
	}
	return acc
}

func (ziskCurve) ScalarMult(x1, y1 *big.Int, k []byte) (*big.Int, *big.Int) {
	r := scalarMult(toPoint(x1, y1), k)
	return r.coords()
}

func (c ziskCurve) ScalarBaseMult(k []byte) (*big.Int, *big.Int) {
	return c.ScalarMult(secp256k1Gx, secp256k1Gy, k)
}

// Marshal converts a point given as (x, y) into a byte slice.
func (ziskCurve) Marshal(x, y *big.Int) []byte {
	ret := make([]byte, 65)
	ret[0] = 4 // uncompressed point
	x.FillBytes(ret[1:33])
	y.FillBytes(ret[33:65])
	return ret
}

// Unmarshal converts a point, serialised by Marshal, into an x, y pair. On
// error, x = nil.
func (ziskCurve) Unmarshal(data []byte) (x, y *big.Int) {
	if len(data) != 65 || data[0] != 4 {
		return nil, nil
	}
	x = new(big.Int).SetBytes(data[1:33])
	y = new(big.Int).SetBytes(data[33:])
	return
}

var errNoSigningOnZisk = errors.New("crypto: signing is not available on ZisK, a guest only verifies")

// Sign is not available: a ZisK guest verifies signatures, it does not make
// them.
func Sign(hash []byte, prv *ecdsa.PrivateKey) ([]byte, error) {
	return nil, errNoSigningOnZisk
}

// DecompressPubkey parses a public key in the 33-byte compressed format.
func DecompressPubkey(pubkey []byte) (*ecdsa.PublicKey, error) {
	if len(pubkey) != 33 || (pubkey[0] != 2 && pubkey[0] != 3) {
		return nil, errors.New("invalid compressed public key")
	}
	x := new(big.Int).SetBytes(pubkey[1:])
	if x.Cmp(secp256k1P) >= 0 {
		return nil, errInvalidPubkey
	}
	// y = ±sqrt(x³ + 7); p ≡ 3 (mod 4), so sqrt(a) = a^((p+1)/4).
	rhs := new(big.Int).Mul(x, x)
	rhs.Mul(rhs, x)
	rhs.Add(rhs, secp256k1B)
	rhs.Mod(rhs, secp256k1P)
	y := new(big.Int).Exp(rhs, secp256k1SqrtExp, secp256k1P)
	if new(big.Int).Exp(y, big.NewInt(2), secp256k1P).Cmp(rhs) != 0 {
		return nil, errInvalidPubkey
	}
	if y.Bit(0) != uint(pubkey[0]&1) {
		y.Sub(secp256k1P, y)
	}
	return &ecdsa.PublicKey{Curve: S256(), X: x, Y: y}, nil
}

// secp256k1SqrtExp is (p + 1) / 4, the exponent of a square root in Fp.
var secp256k1SqrtExp = bigFromLimbs(0xFFFFFFFFBFFFFF0C, 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF, 0x3FFFFFFFFFFFFFFF)

// CompressPubkey encodes a public key to the 33-byte compressed format.
func CompressPubkey(pubkey *ecdsa.PublicKey) []byte {
	out := make([]byte, 33)
	out[0] = byte(2 + pubkey.Y.Bit(0))
	pubkey.X.FillBytes(out[1:])
	return out
}
