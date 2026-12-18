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
	"testing"

	"github.com/ethereum/go-ethereum/common"
)

// sszTestBytes returns n bytes that no 32 of which are alike.
func sszTestBytes(n int) []byte {
	data := make([]byte, n)
	for i := range data {
		data[i] = byte(i % 251)
	}
	return data
}

// sszTestHashes returns n chunks, each a byte repeated: the one after the
// chunk's index modulo mod.
func sszTestHashes(n, mod int) []common.Hash {
	hashes := make([]common.Hash, n)
	for i := range hashes {
		hashes[i] = common.Hash(bytes.Repeat([]byte{byte(i%mod + 1)}, common.HashLength))
	}
	return hashes
}

// TestSSZRoots checks the roots against those of the library that the
// execution specifications compute theirs with (eth-remerkleable 0.1.31).
func TestSSZRoots(t *testing.T) {
	check := func(name string, have common.Hash, want string) {
		t.Helper()
		if have != common.HexToHash(want) {
			t.Errorf("%s: root %x, want %s", name, have, want)
		}
	}
	// ProgressiveByteList: around the sizes at which a tree of 1, 4 and 16
	// chunks is full.
	for n, want := range map[int]string{
		0:    "f5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b",
		1:    "e832d263aaa8f9417d9f45a702834f6961ee7b15ad4d3d27f2b0f4fe79d33031",
		31:   "f61288058d4c106ffe81545ba11e23c5e5b97a4cc5f0bbe03b2983cdc6a02ec4",
		32:   "c96b7e311178900fb54e96a5b7f0d6776024018bb48f7eeaa0d9bb2fd6066a8d",
		33:   "43cd474d3b097438f5185868b2d6622d73ef7fa200719864508c0f3f24854cf2",
		160:  "98b87fafb12cfec4e79a31e73eff183c4f3e05d47fc9f70c3ccfc73af80cfcbe",
		161:  "078c011197ebff63d41d23b4eb7233af5c5477c2dcb721210a4468f7169919a9",
		672:  "5db6369b0cc026b2581a092e7346e954491d794547ed27f190d6cc42ea9bf771",
		673:  "eaa87bad13081655c15bcb59e7aadb8cfd72f5f7cd04ae67878a93ff00d76358",
		5000: "cca71280dc0f7e4100d02ee3cc922a8f375e4675f2e14ab8c79c13d60cdce24f",
	} {
		check("progressive byte list", sszProgressiveBytesRoot(sszTestBytes(n)), want)
	}
	// ProgressiveList[Bytes32].
	for n, want := range map[int]string{
		0:   "f5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b",
		1:   "a21da97c8a597221c87c9ea5ecdfbd860fcd52fd6fb5b001723f6437856c8df1",
		2:   "9a4badc45a45e9dd4b131c2c1aaff8a054527d8db40d2a7cd07e8f0f02a8232b",
		5:   "183886e81b2e887d5960b2fa49b3464eabee62ec55ff5e6ee6f7e0495d8a01d1",
		6:   "690beb7f075e2dc91699aa3ee9354687772923889ce755458cb405ae95e34055",
		21:  "93589633f10a1e8fe51bef0481731c7c19d7a87269127b6c6a19720668ee47da",
		22:  "e79bdcda4e58dd09c4b855964e1f1c01c99e215b6e01602f5302763effaf8637",
		100: "f5da1aa534b3e3d78ba96d2d473f9a301cd452bfbb4d5767230ce6402627103b",
	} {
		check("progressive list", sszProgressiveListRoot(sszTestHashes(n, 256)), want)
	}
	// List[Bytes32, 4096], as the versioned hashes are.
	for n, want := range map[int]string{
		0:    "dba9671bac9513c9482f1416a53aabd2c6ce90d5a5f865ce5a55c775325c9136",
		1:    "dfb7be7a3c1451a3b02611329502c076736f3b9ae797594ef4f734f972951f02",
		3:    "b5ec493b2b5c6cdeb64114062ee9f9ba96317d75db44b0c652179e6dfea08e15",
		4096: "c884cc4e89fbd48d617a3d0a48b8ae7f37d35622f1148a3d131f09145197589b",
	} {
		root := sszMixIn(sszMerkleize(sszTestHashes(n, 255), sszDepth(maxVersionedHashes)), uint64(n))
		check("list of 4096", root, want)
	}
	// ByteList[32], as the extra data is.
	for n, want := range map[int]string{
		0:  "f5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b",
		5:  "d41326a1b02038c2f878ea127079777ec2a0a8dd94bea0a189336b04d3421535",
		32: "d1fe638391d3ea81f192505cef1b81ec87821b255c6ec8896e399a7a4cc8413e",
	} {
		check("byte list", sszByteListRoot(sszTestBytes(n), maxExtraDataSize), want)
	}
	// Byte vectors: an address, a public key, a signature, a bloom filter.
	for n, want := range map[int]string{
		20:  "000102030405060708090a0b0c0d0e0f10111213000000000000000000000000",
		48:  "b976c9abe97b4f03d7e4058246713687379d2718a829ab66e2a93aa924e43c1d",
		96:  "17c8d5caa3d7162e8dada90de6e741783f3d73736498c11eba34974fbf5464f3",
		256: "ef32292dc87921a1e0af49e325874bf6fe78f97b189a663d0c84f0b16a7da50a",
	} {
		check("byte vector", sszBytesRoot(sszTestBytes(n)), want)
	}
	// A Withdrawal: index 1, validator index 2, an address, amount 3.
	withdrawal := binary.LittleEndian.AppendUint64(nil, 1)
	withdrawal = binary.LittleEndian.AppendUint64(withdrawal, 2)
	withdrawal = append(withdrawal, sszTestBytes(common.AddressLength)...)
	withdrawal = binary.LittleEndian.AppendUint64(withdrawal, 3)
	check("container", sszFixedContainerRoot(withdrawal, withdrawalFields), "d5d05c21e75c5379fc2848fea98a46ecb93f2ad1754d97ac9552fe6858b008b5")

	// A progressive container of an integer, a hash, a progressive byte
	// list, an integer and a progressive list of hashes.
	check("progressive container", sszProgressiveContainerRoot(
		sszUint64(7),
		common.Hash(bytes.Repeat([]byte{9}, common.HashLength)),
		sszProgressiveBytesRoot(sszTestBytes(40)),
		sszUint64(11),
		sszProgressiveListRoot(sszTestHashes(2, 256)),
	), "a28f09a0388aa2ea0698e6e923630576f01bfd09bbd3f9b254b8b2396d38212c")
}

// TestSSZDecoding checks what the decoders refuse.
func TestSSZDecoding(t *testing.T) {
	offsets := func(values ...uint32) (enc []byte) {
		for _, v := range values {
			enc = binary.LittleEndian.AppendUint32(enc, v)
		}
		return enc
	}
	// A container of two variable-size fields around an integer of 4 bytes:
	// 12 bytes, then the fields.
	fields := func(enc []byte) ([][]byte, error) { return sszFields(enc, 12, 0, 8) }
	if got, err := fields(append(offsets(12, 0xffffffff, 14), 1, 2, 3, 4, 5)); err != nil || !bytes.Equal(got[0], []byte{1, 2}) || !bytes.Equal(got[1], []byte{3, 4, 5}) {
		t.Errorf("container: fields %x, error %v", got, err)
	}
	if got, err := fields(offsets(12, 0, 12)); err != nil || len(got[0]) != 0 || len(got[1]) != 0 {
		t.Errorf("container of empty fields: fields %x, error %v", got, err)
	}
	for name, enc := range map[string][]byte{
		"shorter than its fixed part":         offsets(12, 0),
		"first offset inside the fixed part":  append(offsets(8, 0, 12), 1),
		"first offset after the fixed part":   append(offsets(13, 0, 13), 1),
		"offsets that go back":                append(offsets(12, 0, 11), 1),
		"offset beyond the end":               append(offsets(12, 0, 14), 1),
		"first offset beyond the end, at max": append(offsets(12, 0, 0xffffffff), 1),
	} {
		if got, err := fields(enc); err == nil {
			t.Errorf("container %s: fields %x", name, got)
		}
	}
	// A list of variable-size elements.
	if got, err := sszList(append(offsets(12, 12, 14), 1, 2, 3), 3); err != nil || len(got) != 3 || len(got[0]) != 0 || !bytes.Equal(got[1], []byte{1, 2}) || !bytes.Equal(got[2], []byte{3}) {
		t.Errorf("list: elements %x, error %v", got, err)
	}
	if got, err := sszList(nil, 3); err != nil || len(got) != 0 {
		t.Errorf("empty list: elements %x, error %v", got, err)
	}
	for name, enc := range map[string][]byte{
		"shorter than an offset":          {4, 0, 0},
		"without elements, but not empty": append(offsets(0), 1),
		"offsets not whole":               append(offsets(6), 1, 2),
		"first offset beyond the end":     offsets(8),
		"offsets that go back":            append(offsets(8, 7), 1),
		"offset beyond the end":           append(offsets(8, 10), 1),
		"more elements than its limit":    offsets(16, 16, 16, 16),
	} {
		if got, err := sszList(enc, 3); err == nil {
			t.Errorf("list %s: elements %x", name, got)
		}
	}
	if _, err := sszByteLists(append(offsets(4), 1, 2, 3), 0, 2); err == nil {
		t.Errorf("list of byte lists: element beyond its limit accepted")
	}
	// A list of fixed-size elements.
	if n, err := sszCount(make([]byte, 96), 32, 3); err != nil || n != 3 {
		t.Errorf("list of 3 hashes: %d elements, error %v", n, err)
	}
	if _, err := sszCount(make([]byte, 95), 32, 3); err == nil {
		t.Errorf("list of hashes: element that is not whole accepted")
	}
	if _, err := sszCount(make([]byte, 128), 32, 3); err == nil {
		t.Errorf("list of hashes: more elements than its limit accepted")
	}
}

// TestSSZZeroRoots checks the roots of the empty trees, which are written
// out, against what they are the hashes of.
func TestSSZZeroRoots(t *testing.T) {
	if zeroRoots[0] != (common.Hash{}) {
		t.Errorf("depth 0: root %x, want zero", zeroRoots[0])
	}
	for d := 1; d < len(zeroRoots); d++ {
		if want := sszHashPair(&zeroRoots[d-1], &zeroRoots[d-1]); zeroRoots[d] != want {
			t.Errorf("depth %d: root %x, want %x", d, zeroRoots[d], want)
		}
	}
}
