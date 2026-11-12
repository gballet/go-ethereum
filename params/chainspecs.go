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

package params

import (
	"embed"
	"encoding/json"
	"fmt"
	"math/big"
)

//go:generate go run gen_chainspecs.go
//go:generate go run gen_system_codes.go

// The chain specs are the JSON files under chainspecs/, kept as the source of
// truth, and used in the form of the Go literals gen_chainspecs.go generates
// from them (chainspecs_gen.go): decoding four JSON files through reflection
// at package init costs every program linking this package some 18 million
// instructions, which matters to a zkVM guest.

//go:embed chainspecs
var chainspecs embed.FS

// readChainSpec returns the spec at filename: its generated literal, or, when
// the literal is missing (gen_chainspecs.go itself runs in that state), the
// decoded JSON file.
func readChainSpec(filename string) *ChainConfig {
	if spec, ok := chainSpecs[filename]; ok {
		return spec
	}
	return decodeChainSpec(filename)
}

// decodeChainSpec decodes the JSON file at filename; TestChainspecsGenerated
// compares its result with the generated literal.
func decodeChainSpec(filename string) *ChainConfig {
	f, err := chainspecs.Open(filename)
	if err != nil {
		panic(fmt.Sprintf("Could not open chainspec for %s: %v", filename, err))
	}
	defer f.Close()
	decoder := json.NewDecoder(f)
	spec := &ChainConfig{}
	err = decoder.Decode(&spec)
	if err != nil {
		panic(fmt.Sprintf("Could not parse chainspec for %s: %v", filename, err))
	}
	return spec
}

var BloatnetChainConfig = readChainSpec("chainspecs/bloatnet.json")

// mustParseBig is for the generated literals of values beyond int64.
func mustParseBig(s string) *big.Int {
	v, ok := new(big.Int).SetString(s, 10)
	if !ok {
		panic("invalid big integer literal " + s)
	}
	return v
}
