// Copyright 2025 The go-ethereum Authors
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

// This program writes the file that -overlay takes, for the files of the Go
// tree that this directory replaces in a zkVM guest built for wasm, and prints
// its name:
//
//	GOEXPERIMENT=nosizespecializedmalloc GOOS=wasip1 GOARCH=wasm go build -tags zisk,zkvm \
//	    -gcflags=all=-d=softfloat -overlay "$(go run ./_overlay/gen.go)" .
//
// Every instruction a guest executes is proven, and these two are executed
// by every access to a map whose key is an address or a hash:
//
//   - equal_wasm.s: memequal compares 8 bytes per iteration, not one. The
//     stock loop is twelve instructions a byte.
//   - runtime_hash32.go: the hash of byte keys, for wasm, takes 16 bytes per
//     round and has no loop for keys of 20 and 32 bytes. The hashes of 4- and
//     8-byte keys follow, since the runtime expects them to agree with it.
//
// The runtime is written for many threads and a collector, and a guest has
// neither:
//
//   - runtime_malloc.go: an object is the next bytes of a chunk, and is never
//     freed. The collector is off in the keeper, and the stock allocator
//     spends 600 instructions an object on size classes, spans and bitmaps
//     that only serve it. GOEXPERIMENT=nosizespecializedmalloc goes with it:
//     without it the compiler calls allocators that reach this one the long
//     way, which still works. Finalizers never run, as they never do with
//     the collector off.
//   - atomic_wasm.go, sync_atomic_doc.go, sync_atomic_doc_64.go and
//     sync_atomic_asm.s: an atomic operation, which wasm does with a plain
//     one, is inlined instead of being one function call from the runtime
//     and two from sync/atomic. With it go the fast paths of Mutex and Pool.
//   - memmove_wasm.s: memmove takes its arguments from the stack.
//
// And the compiler takes the bytes of a big-endian word one at a time, having
// no instruction that reverses them:
//
//   - encoding_binary.go and internal_byteorder.go: a word is one load, or
//     one store, and a reversal in registers. The riscv64 guest has the two
//     as well, for both byte orders: there the compiler does not load a word
//     that may be unaligned, which a zkVM does like any other.
//
// One is there for what the module holds, not for what it executes: a ZisK
// built without its float library refuses a module with a floating-point
// instruction, and with -gcflags=all=-d=softfloat the compiler emits none.
//
//   - math_floor_asm.go: math does not use its assembly for Floor, Ceil and
//     Trunc, the floating-point instructions of the Go tree that are left.
//
// And one is there for a precompile of the zkVM:
//
//   - sha256block_wasm.go: the block function of SHA-256 is ZisK's
//     instruction for it, so that every digest of the program takes it: the
//     SHA-256 precompile of the EVM, the hash of a block's requests, the
//     versioned hash of a blob. The riscv64 guest has sha256block_riscv64.s
//     for the same.
//
// The standard library's own tests are the check of a replacement, with a
// toolchain that has them, a WASI runtime, and GOROOT/lib/wasm in PATH:
//
//	export GOOS=wasip1 GOARCH=wasm GOWASIRUNTIME=wazero
//	go test -overlay "$overlay" bytes strings maps internal/runtime/maps
//	go test -overlay "$overlay" -short -run 'Map|Hash|Smhasher|Equal' runtime
//
// (Without -short, TestSmhasherText, TestSmhasherCyclic and
// TestSmhasherSmallKeys of the runtime count the collisions of a 64-bit hash
// and fail on wasm, where it has 32 bits, with or without the overlay.)
//
// A replacement is the whole file, so it is only good for the file it was
// made from: one whose original is not the one recorded here (another Go
// release changed it, or moved it) is left out, with a note on stderr, and the
// build takes the toolchain's.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// replacements are the files of this directory, the files of GOROOT/src they
// replace, and the SHA-256 of the latter as of go1.27.4 (equal_wasm.s: go1.26
// too).
var replacements = []struct{ file, replaces, original string }{
	{"equal_wasm.s", "internal/bytealg/equal_wasm.s", "8a787f06c90247e22e998f3f84a5f5fd1ce4ce45f592abffa4481474d7a807c2"},
	{"runtime_hash32.go", "internal/runtime/maps/runtime_hash32.go", "a3fa2f06f19c5307cd110f507bc19aa8eb7674c7aee8cdb55bf0824c9bee0650"},
	{"math_floor_asm.go", "math/floor_asm.go", "8f537d2f130c98357554f7b7aca14c5dfa89614e76c8a10cfdf0bdfba8056afd"},
	{"runtime_malloc.go", "runtime/malloc.go", "69e2dc64c34699e7fb8dcaae3eafd396834f42755ef3ad0b1e287ae43198bcea"},
	{"atomic_wasm.go", "internal/runtime/atomic/atomic_wasm.go", "6a8b09d287d9e093c71f1ff8379d9d408b3f2fa190468d219b1e509a73d924f4"},
	{"sync_atomic_doc.go", "sync/atomic/doc.go", "e558512a6b1e65679c5fb7576927785391bbf3ff23685f9c35ab60fa609eda6c"},
	{"sync_atomic_doc_64.go", "sync/atomic/doc_64.go", "0434f660a650bc6a1eaf9b8c48205ed0ce8c18b53001e949dde7662d04bde9ea"},
	{"sync_atomic_asm.s", "sync/atomic/asm.s", "0d82e9b2a1e68008568b03a6eda89769a33d141beac22d20124e89e951d452d4"},
	{"memmove_wasm.s", "runtime/memmove_wasm.s", "1f5cc91a77bc47b2d7bafab90df1ab24e950d1315e1e14243f2d23ab1a726bac"},
	{"encoding_binary.go", "encoding/binary/binary.go", "fc4fab16ee184c5eaafb75c2e2b8728c9dd04228f96ec8d394c9d3110f9c91df"},
	{"internal_byteorder.go", "internal/byteorder/byteorder.go", "c31dade373ba9a6970fdec0943cdf95b2a8ae1f0e057fdd581e50165aca26fbb"},
	{"sha256block_wasm.go", "crypto/internal/fips140/sha256/sha256block_noasm.go", "b481697aa528de27d61b405f4cdc5f5ab262c0a64d291a6d8e17ecf2e6f0793d"},
}

func main() {
	out, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		fatal(err)
	}
	goroot := strings.TrimSpace(string(out))
	if out, err = exec.Command("go", "env", "GOMODCACHE").Output(); err != nil {
		fatal(err)
	}
	// A toolchain that the go command downloaded lives in the module cache,
	// where it lets nothing be replaced.
	replaceable := !strings.HasPrefix(goroot, strings.TrimSpace(string(out))+string(filepath.Separator))
	if !replaceable {
		fmt.Fprintf(os.Stderr, "overlay: %s is in the module cache, where go build replaces no file: install that release to build with the overlay\n", goroot)
	}
	_, self, _, _ := runtime.Caller(0)
	dir := filepath.Dir(self)

	overlay := struct{ Replace map[string]string }{make(map[string]string)}
	for _, r := range replacements {
		if !replaceable {
			break
		}
		original := filepath.Join(goroot, "src", filepath.FromSlash(r.replaces))
		content, err := os.ReadFile(original)
		if err != nil {
			fmt.Fprintf(os.Stderr, "overlay: %s is not in this toolchain, not replaced\n", r.replaces)
			continue
		}
		if sum := sha256.Sum256(content); hex.EncodeToString(sum[:]) != r.original {
			fmt.Fprintf(os.Stderr, "overlay: %s is not the file %s was made from, not replaced\n", r.replaces, r.file)
			continue
		}
		overlay.Replace[original] = filepath.Join(dir, r.file)
	}
	enc, err := json.Marshal(overlay)
	if err != nil {
		fatal(err)
	}
	// One file per toolchain and per set of replacements: builds that run
	// at the same time write the same thing.
	sum := sha256.Sum256(enc)
	name := filepath.Join(os.TempDir(), "keeper-overlay-"+hex.EncodeToString(sum[:8])+".json")
	if err := os.WriteFile(name, enc, 0o644); err != nil {
		fatal(err)
	}
	fmt.Println(name)
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "overlay:", err)
	os.Exit(1)
}
