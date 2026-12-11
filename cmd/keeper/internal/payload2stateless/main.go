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

// payload2stateless turns the RLP payloads that cmd/fetchpayload writes
// into the stateless input that the zkVM guests of the execution clients
// take (see internal/statelessinput): the same block and the same witness,
// for the keeper and for the others.
//
//	payload2stateless [-zisk] [-o directory] payload.rlp...
//
// For each payload it writes a file of the same name with the extension
// .ssz, or .bin with -zisk: the input as ZisK takes it, after its length as
// a little-endian uint64 and padded with zeros to a multiple of 8.
package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/ethereum/go-ethereum/cmd/keeper/internal/statelessinput"
	"github.com/ethereum/go-ethereum/core/stateless"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/rlp"
)

// payload is what cmd/fetchpayload writes, and what the keeper takes as its
// other input.
type payload struct {
	ChainID uint64
	Block   *types.Block
	Witness *stateless.ExtWitness
}

func main() {
	var (
		zisk = flag.Bool("zisk", false, "write the input as ZisK takes it: length, input, padding")
		dir  = flag.String("o", "", "directory of the files written (default: that of each payload)")
	)
	flag.Parse()
	if flag.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "usage: payload2stateless [-zisk] [-o directory] payload.rlp...")
		os.Exit(2)
	}
	for _, name := range flag.Args() {
		out, err := convert(name, *zisk, *dir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", name, err)
			os.Exit(1)
		}
		fmt.Println(out)
	}
}

func convert(name string, zisk bool, dir string) (string, error) {
	enc, err := os.ReadFile(name)
	if err != nil {
		return "", err
	}
	var p payload
	if err := rlp.DecodeBytes(enc, &p); err != nil {
		return "", err
	}
	config, err := chainConfig(p.ChainID)
	if err != nil {
		return "", err
	}
	input, err := statelessinput.FromBlock(config, p.Block, p.Witness)
	if err != nil {
		return "", err
	}
	ext := ".ssz"
	if zisk {
		ext = ".bin"
		framed := binary.LittleEndian.AppendUint64(make([]byte, 0, len(input)+16), uint64(len(input)))
		framed = append(framed, input...)
		input = append(framed, make([]byte, -len(framed)&7)...)
	}
	out := strings.TrimSuffix(name, filepath.Ext(name)) + ext
	if dir != "" {
		out = filepath.Join(dir, filepath.Base(out))
	}
	return out, os.WriteFile(out, input, 0644)
}

// chainConfig returns the configuration of the chain that the block of a
// payload is of: what tells the fork of the block, whose schema the input
// has.
func chainConfig(chainID uint64) (*params.ChainConfig, error) {
	for _, config := range []*params.ChainConfig{params.MainnetChainConfig, params.SepoliaChainConfig, params.HoodiChainConfig} {
		if config.ChainID.Uint64() == chainID {
			return config, nil
		}
	}
	return nil, fmt.Errorf("unsupported chain ID: %d", chainID)
}
