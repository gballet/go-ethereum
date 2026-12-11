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

package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
)

// statelessFixture is what a fixture of the execution specifications says of
// the stateless guest: for every block of every test, the guest's input and
// the output it must have. A blockchain_test has its blocks in "blocks", a
// blockchain_test_engine in "engineNewPayloads".
type statelessFixture map[string]struct {
	Blocks   []statelessFixtureBlock `json:"blocks"`
	Payloads []statelessFixtureBlock `json:"engineNewPayloads"`
}

type statelessFixtureBlock struct {
	Input  *hexutil.Bytes `json:"statelessInputBytes"`
	Output *hexutil.Bytes `json:"statelessOutputBytes"`
}

// TestStatelessFixtures runs the stateless guest on every block of the
// fixtures in the directory that $KEEPER_STATELESS_FIXTURES names: those of a
// tests-zkevm release of ethereum/execution-specs, or a part of them. With
// $KEEPER_STATELESS_FAILURES set, the inputs whose output is not the expected
// one are written to the directory it names.
func TestStatelessFixtures(t *testing.T) {
	dir := os.Getenv("KEEPER_STATELESS_FIXTURES")
	if dir == "" {
		t.Skip("KEEPER_STATELESS_FIXTURES is not set")
	}
	var files []string
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && d.Name() == ".meta" {
			return filepath.SkipDir
		}
		if !d.IsDir() && strings.HasSuffix(path, ".json") {
			files = append(files, path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	var blocks, valid, failed atomic.Int64
	t.Run("fixtures", func(t *testing.T) {
		for _, file := range files {
			name, _ := filepath.Rel(dir, file)
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				data, err := os.ReadFile(file)
				if err != nil {
					t.Fatal(err)
				}
				var fixture statelessFixture
				if err := json.Unmarshal(data, &fixture); err != nil {
					t.Fatal(err)
				}
				for test, content := range fixture {
					for i, block := range append(content.Blocks, content.Payloads...) {
						if block.Input == nil {
							continue
						}
						if block.Output == nil {
							t.Errorf("%s, block %d: input without output", test, i)
							continue
						}
						blocks.Add(1)
						output, err := runStatelessGuest(*block.Input)
						if output[32] == 1 {
							valid.Add(1)
						}
						if bytes.Equal(output[:], *block.Output) {
							continue
						}
						failed.Add(1)
						t.Errorf("%s, block %d:\n  output   %x\n  expected %x\n  the guest says: %v", test, i, output, []byte(*block.Output), err)
						if out := os.Getenv("KEEPER_STATELESS_FAILURES"); out != "" {
							base := filepath.Join(out, strings.NewReplacer("/", "_", " ", "_").Replace(test)+"_"+string(rune('0'+i%10)))
							os.WriteFile(base+".input", *block.Input, 0644)
							os.WriteFile(base+".expected", *block.Output, 0644)
						}
					}
				}
			})
		}
	})
	t.Logf("%d files, %d blocks, %d of them valid for the guest, %d with another output than expected", len(files), blocks.Load(), valid.Load(), failed.Load())
}

// TestStatelessGuest runs the stateless guest on two inputs of the fixtures
// of the execution specifications (tests-zkevm@v21.0.7), and on what they
// become when they are tampered with: testdata/stateless/valid.input is the
// block of witness_codes_call_precompile for the precompile at address 1,
// invalid.input that of validation_headers_empty_block_missing_mandatory_parent.
func TestStatelessGuest(t *testing.T) {
	read := func(name string) []byte {
		data, err := os.ReadFile(filepath.Join("testdata", "stateless", name))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	valid, validOutput := read("valid.input"), read("valid.output")
	output, err := runStatelessGuest(valid)
	if err != nil || !bytes.Equal(output[:], validOutput) {
		t.Fatalf("valid input: output %x, want %x, error %v", output, validOutput, err)
	}
	if output[common.HashLength] != 1 {
		t.Fatalf("valid input: expected output %x is not that of a valid block", validOutput)
	}
	// An input that is well-formed and whose block is not valid: the root of
	// the payload, and no more.
	output, err = runStatelessGuest(read("invalid.input"))
	if want := read("invalid.output"); err == nil || !bytes.Equal(output[:], want) {
		t.Errorf("invalid input: output %x, want %x, error %v", output, want, err)
	}
	failed := bytes.Clone(validOutput)
	failed[common.HashLength] = 0

	// The last byte of the input is the last of the parent's header, which
	// is then no longer the parent.
	tampered := bytes.Clone(valid)
	tampered[len(tampered)-1] ^= 1
	if output, err = runStatelessGuest(tampered); err == nil || !bytes.Equal(output[:], failed) {
		t.Errorf("tampered parent header: output %x, want %x, error %v", output, failed, err)
	}
	// The chain identifier is not part of the payload: the root is the same,
	// and the output says which chain the block was validated for.
	tampered = bytes.Clone(valid)
	binary.LittleEndian.PutUint64(tampered[schemaSize+8:], 0x0102030405060708)
	output, _ = runStatelessGuest(tampered)
	if !bytes.Equal(output[:common.HashLength], validOutput[:common.HashLength]) {
		t.Errorf("other chain: root %x, want %x", output[:common.HashLength], validOutput[:common.HashLength])
	}
	if id := binary.LittleEndian.Uint64(output[common.HashLength+1:]); id != 0x0102030405060708 {
		t.Errorf("other chain: output for chain %#x", id)
	}
	// An input that is not one has the output that nothing else has.
	for name, input := range map[string][]byte{
		"empty":             nil,
		"schema alone":      valid[:schemaSize],
		"cut short":         valid[:schemaSize+20],
		"of another schema": append([]byte{0x15, 0x02}, valid[schemaSize:]...),
		"of another fork":   append([]byte{0x16, 0x01}, valid[schemaSize:]...),
		"without schema":    valid[schemaSize:],
	} {
		if output, err = runStatelessGuest(input); err == nil || output != [statelessResultSize]byte{} {
			t.Errorf("input %s: output %x, error %v", name, output, err)
		}
	}
}
