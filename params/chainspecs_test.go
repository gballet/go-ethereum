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
	"encoding/json"
	"io/fs"
	"testing"
)

// TestChainspecsGenerated checks that chainspecs_gen.go holds exactly what
// decoding chainspecs/*.json gives, and that every file has a literal.
func TestChainspecsGenerated(t *testing.T) {
	files, err := fs.Glob(chainspecs, "chainspecs/*.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != len(chainSpecs) {
		t.Fatalf("%d spec files, %d generated literals: run go generate", len(files), len(chainSpecs))
	}
	for _, file := range files {
		generated, ok := chainSpecs[file]
		if !ok {
			t.Fatalf("%s has no generated literal: run go generate", file)
		}
		want, err := json.Marshal(decodeChainSpec(file))
		if err != nil {
			t.Fatal(err)
		}
		got, err := json.Marshal(generated)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(want) {
			t.Errorf("%s: generated literal is stale (run go generate):\n got %s\nwant %s", file, got, want)
		}
	}
}
