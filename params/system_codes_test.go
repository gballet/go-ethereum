// Copyright 2015 The go-ethereum Authors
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
	"bytes"
	"encoding/hex"
	"os"
	"regexp"
	"strings"
	"testing"
)

// TestSystemCodesGenerated checks system_codes_gen.go against the hex strings
// of gen_system_codes.go.
func TestSystemCodesGenerated(t *testing.T) {
	src, err := os.ReadFile("gen_system_codes.go")
	if err != nil {
		t.Fatal(err)
	}
	have := map[string][]byte{
		"beaconRootsCode":          BeaconRootsCode,
		"historyStorageCode":       HistoryStorageCode,
		"withdrawalQueueCode":      WithdrawalQueueCode,
		"consolidationQueueCode":   ConsolidationQueueCode,
		"builderDepositCode":       BuilderDepositCode,
		"builderExitCode":          BuilderExitCode,
		"deterministicFactoryCode": DeterministicFactoryCode,
	}
	re := regexp.MustCompile(`\{"(\w+)", "(0x)?([0-9a-fA-F]+)"\}`)
	seen := 0
	for _, m := range re.FindAllStringSubmatch(string(src), -1) {
		want, err := hex.DecodeString(strings.TrimPrefix(m[3], "0x"))
		if err != nil {
			t.Fatal(err)
		}
		got, ok := have[m[1]]
		if !ok {
			t.Fatalf("%s: no variable", m[1])
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s: generated literal is stale (run go generate)", m[1])
		}
		seen++
	}
	if seen != len(have) {
		t.Fatalf("%d codes in the generator, %d variables", seen, len(have))
	}
}
