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
	"encoding/binary"
	"errors"

	"github.com/ethereum/go-ethereum/common"
)

// The SSZ that a stateless input is made of, read in place: what is decoded
// is slices of the input. Only what that input needs is here, and its root is
// computed from the encoding, without a tree of typed values in between.
//
// Besides the containers and lists of the consensus specification there are
// the progressive ones, of EIP-7495 and EIP-7916. They serialize as the
// others do, and differ in their root: their chunks are not the leaves of one
// tree of a depth that the type's limit fixes, but of a chain of trees of 1,
// 4, 16... leaves, each hashed with the root of what follows it.

var errSSZ = errors.New("invalid SSZ encoding")

// sszOffsetSize is the size of the offset that stands for a variable-size
// field in the fixed part of a container, or for an element at the start of
// a list of variable-size elements.
const sszOffsetSize = 4

// sszFields returns the variable-size fields of a container, in the order of
// their offsets. The fixed part of the container is fixed bytes long, and at
// has the position of each offset in it. The first field starts where the
// fixed part ends, each one ends where the next starts, and the last one
// where the container does.
func sszFields(enc []byte, fixed int, at ...int) ([][]byte, error) {
	if len(enc) < fixed {
		return nil, errSSZ
	}
	var (
		fields = make([][]byte, len(at))
		start  = uint64(fixed)
	)
	if uint64(binary.LittleEndian.Uint32(enc[at[0]:])) != start {
		return nil, errSSZ
	}
	for i := range at {
		end := uint64(len(enc))
		if i+1 < len(at) {
			end = uint64(binary.LittleEndian.Uint32(enc[at[i+1]:]))
		}
		if end < start || end > uint64(len(enc)) {
			return nil, errSSZ
		}
		fields[i] = enc[start:end]
		start = end
	}
	return fields, nil
}

// sszList returns the elements of a list of variable-size elements, of which
// there are limit at most (no limit if it is 0): the offsets of the elements,
// then the elements.
func sszList(enc []byte, limit int) ([][]byte, error) {
	if len(enc) == 0 {
		return nil, nil
	}
	if len(enc) < sszOffsetSize {
		return nil, errSSZ
	}
	// The first element starts where the offsets end, which tells how many
	// there are.
	first := uint64(binary.LittleEndian.Uint32(enc))
	if first == 0 || first%sszOffsetSize != 0 || first > uint64(len(enc)) {
		return nil, errSSZ
	}
	count := int(first / sszOffsetSize)
	if limit != 0 && count > limit {
		return nil, errSSZ
	}
	var (
		elems = make([][]byte, count)
		start = first
	)
	for i := range elems {
		end := uint64(len(enc))
		if i+1 < count {
			end = uint64(binary.LittleEndian.Uint32(enc[(i+1)*sszOffsetSize:]))
		}
		if end < start || end > uint64(len(enc)) {
			return nil, errSSZ
		}
		elems[i] = enc[start:end]
		start = end
	}
	return elems, nil
}

// sszByteLists is sszList for a list of byte lists of at most size bytes.
func sszByteLists(enc []byte, limit, size int) ([][]byte, error) {
	elems, err := sszList(enc, limit)
	if err != nil {
		return nil, err
	}
	for _, elem := range elems {
		if len(elem) > size {
			return nil, errSSZ
		}
	}
	return elems, nil
}

// sszCount returns the number of elements of a list of elements of size
// bytes each, of which there are limit at most (no limit if it is 0).
func sszCount(enc []byte, size, limit int) (int, error) {
	if len(enc)%size != 0 {
		return 0, errSSZ
	}
	count := len(enc) / size
	if limit != 0 && count > limit {
		return 0, errSSZ
	}
	return count, nil
}

// zeroRoots[d] is the root of a tree of depth d whose leaves are all zero.
var zeroRoots = func() (roots [40]common.Hash) {
	for d := 1; d < len(roots); d++ {
		roots[d] = sszHashPair(&roots[d-1], &roots[d-1])
	}
	return roots
}()

// sszHashPair returns the node above the two given ones.
func sszHashPair(left, right *common.Hash) common.Hash {
	var pair [2 * common.HashLength]byte
	copy(pair[:], left[:])
	copy(pair[common.HashLength:], right[:])
	return sha256Sum(pair[:])
}

// sszMerkleize returns the root of the tree of the given depth whose first
// leaves are the chunks and whose other leaves are zero. It uses the chunks
// as its scratch space.
func sszMerkleize(chunks []common.Hash, depth int) common.Hash {
	if len(chunks) == 0 {
		return zeroRoots[depth]
	}
	for d := 0; d < depth; d++ {
		n := len(chunks)
		for i := 0; i+1 < n; i += 2 {
			chunks[i/2] = sszHashPair(&chunks[i], &chunks[i+1])
		}
		if n%2 == 1 {
			chunks[n/2] = sszHashPair(&chunks[n-1], &zeroRoots[d])
		}
		chunks = chunks[:(n+1)/2]
	}
	return chunks[0]
}

// sszDepth returns the depth of the smallest tree with n leaves or more.
func sszDepth(n int) int {
	depth := 0
	for 1<<depth < n {
		depth++
	}
	return depth
}

// sszMerkleizeProgressive returns the progressive root of the chunks: that of
// the first one, of the next 4, of the next 16 and so on, each tree hashed
// with the root of the chunks after it, which is zero when there are none. It
// uses the chunks as its scratch space.
func sszMerkleizeProgressive(chunks []common.Hash) common.Hash {
	// The trees first, as the root of the chunks after a tree is needed to
	// hash it with: subtrees[i] is the root of the tree of depth 2i.
	var (
		subtrees [20]common.Hash
		n        int
	)
	for depth := 0; len(chunks) > 0; depth, n = depth+2, n+1 {
		size := min(1<<depth, len(chunks))
		subtrees[n] = sszMerkleize(chunks[:size], depth)
		chunks = chunks[size:]
	}
	var root common.Hash
	for i := n - 1; i >= 0; i-- {
		root = sszHashPair(&subtrees[i], &root)
	}
	return root
}

// sszMixIn returns the root of a list or of a progressive container: that of
// its chunks, hashed with the list's length or with the bits of the
// container's active fields.
func sszMixIn(root common.Hash, mix uint64) common.Hash {
	var chunk common.Hash
	binary.LittleEndian.PutUint64(chunk[:], mix)
	return sszHashPair(&root, &chunk)
}

// sszPack returns the chunks that the bytes fill, the last one padded with
// zeros.
func sszPack(data []byte) []common.Hash {
	chunks := make([]common.Hash, (len(data)+common.HashLength-1)/common.HashLength)
	for i := range chunks {
		copy(chunks[i][:], data[i*common.HashLength:])
	}
	return chunks
}

// sszUint64 returns the root of an integer of 64 bits: itself, in a chunk.
func sszUint64(v uint64) (chunk common.Hash) {
	binary.LittleEndian.PutUint64(chunk[:], v)
	return chunk
}

// sszBytesRoot returns the root of a vector of bytes.
func sszBytesRoot(data []byte) common.Hash {
	chunks := sszPack(data)
	return sszMerkleize(chunks, sszDepth(len(chunks)))
}

// sszByteListRoot returns the root of a list of at most limit bytes.
func sszByteListRoot(data []byte, limit int) common.Hash {
	depth := sszDepth((limit + common.HashLength - 1) / common.HashLength)
	return sszMixIn(sszMerkleize(sszPack(data), depth), uint64(len(data)))
}

// sszProgressiveBytesRoot returns the root of a progressive list of bytes.
func sszProgressiveBytesRoot(data []byte) common.Hash {
	return sszMixIn(sszMerkleizeProgressive(sszPack(data)), uint64(len(data)))
}

// sszProgressiveListRoot returns the root of a progressive list, from the
// roots of its elements.
func sszProgressiveListRoot(elems []common.Hash) common.Hash {
	n := uint64(len(elems))
	return sszMixIn(sszMerkleizeProgressive(elems), n)
}

// sszContainerRoot returns the root of a container, from the roots of its
// fields.
func sszContainerRoot(fields ...common.Hash) common.Hash {
	return sszMerkleize(fields, sszDepth(len(fields)))
}

// sszProgressiveContainerRoot returns the root of a progressive container
// whose fields are all active, from their roots. There are 64 of them at
// most.
func sszProgressiveContainerRoot(fields ...common.Hash) common.Hash {
	active := uint64(1)<<len(fields) - 1
	return sszMixIn(sszMerkleizeProgressive(fields), active)
}

// sszChunk returns the root of an integer or of a vector of 32 bytes at most:
// its encoding, padded with zeros.
func sszChunk(data []byte) (chunk common.Hash) {
	copy(chunk[:], data)
	return chunk
}

// sszFixedContainerRoot returns the root of a container whose fields are all
// integers and byte vectors, of the given sizes.
func sszFixedContainerRoot(enc []byte, sizes []int) common.Hash {
	var fields [8]common.Hash
	for i, size := range sizes {
		if size <= common.HashLength {
			fields[i] = sszChunk(enc[:size])
		} else {
			fields[i] = sszBytesRoot(enc[:size])
		}
		enc = enc[size:]
	}
	return sszMerkleize(fields[:len(sizes)], sszDepth(len(sizes)))
}
