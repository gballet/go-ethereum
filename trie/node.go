// Copyright 2014 The go-ethereum Authors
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

package trie

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/rlp"
)

var indices = []string{"0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "a", "b", "c", "d", "e", "f", "[17]"}

type node interface {
	cache() (hashNode, bool)
	encode(w rlp.EncoderBuffer)
	fstring(string) string
}

type (
	fullNode struct {
		Children [17]node // Actual trie node data to encode/decode (needs custom encoder)
		flags    nodeFlag
	}
	shortNode struct {
		Key   []byte
		Val   node
		flags nodeFlag
	}
	hashNode  []byte
	valueNode []byte

	// fullnodeEncoder is a type used exclusively for encoding fullNode.
	// Briefly instantiating a fullnodeEncoder and initializing with
	// existing slices is less memory intense than using the fullNode type.
	fullnodeEncoder struct {
		Children [17][]byte
	}

	// extNodeEncoder is a type used exclusively for encoding extension node.
	// Briefly instantiating a extNodeEncoder and initializing with existing
	// slices is less memory intense than using the shortNode type.
	extNodeEncoder struct {
		Key []byte
		Val []byte
	}

	// leafNodeEncoder is a type used exclusively for encoding leaf node.
	leafNodeEncoder struct {
		Key []byte
		Val []byte
	}
)

// EncodeRLP encodes a full node into the consensus RLP format.
func (n *fullNode) EncodeRLP(w io.Writer) error {
	eb := rlp.NewEncoderBuffer(w)
	n.encode(eb)
	return eb.Flush()
}

// nodeFlag contains caching-related metadata about a node.
type nodeFlag struct {
	hash  hashNode // cached hash of the node (may be nil)
	raw   rawNode  // the encoding a full node was read with, in a zkVM guest
	dirty bool     // whether the node has changes that must be written to the database
}

func (n nodeFlag) copy() nodeFlag {
	return nodeFlag{
		hash:  common.CopyBytes(n.hash),
		dirty: n.dirty,
	}
}

func (n *fullNode) cache() (hashNode, bool)  { return n.flags.hash, n.flags.dirty }
func (n *shortNode) cache() (hashNode, bool) { return n.flags.hash, n.flags.dirty }
func (n hashNode) cache() (hashNode, bool)   { return nil, true }
func (n valueNode) cache() (hashNode, bool)  { return nil, true }

// Pretty printing.
func (n *fullNode) String() string  { return n.fstring("") }
func (n *shortNode) String() string { return n.fstring("") }
func (n hashNode) String() string   { return n.fstring("") }
func (n valueNode) String() string  { return n.fstring("") }

func (n *fullNode) fstring(ind string) string {
	resp := fmt.Sprintf("[\n%s  ", ind)
	for i, node := range &n.Children {
		if node == nil {
			resp += fmt.Sprintf("%s: <nil> ", indices[i])
		} else {
			resp += fmt.Sprintf("%s: %v", indices[i], node.fstring(ind+"  "))
		}
	}
	return resp + fmt.Sprintf("\n%s] ", ind)
}

func (n *shortNode) fstring(ind string) string {
	return fmt.Sprintf("{%x: %v} ", n.Key, n.Val.fstring(ind+"  "))
}
func (n hashNode) fstring(ind string) string {
	return fmt.Sprintf("<%x> ", []byte(n))
}
func (n valueNode) fstring(ind string) string {
	return fmt.Sprintf("%x ", []byte(n))
}

// mustDecodeNode is a wrapper of decodeNode and panic if any error is encountered.
func mustDecodeNode(hash, buf []byte) node {
	n, err := decodeNode(hash, buf)
	if err != nil {
		panic(fmt.Sprintf("node %x: %v", hash, err))
	}
	return n
}

// mustDecodeNodeUnsafe is a wrapper of decodeNodeUnsafe and panic if any error is
// encountered.
func mustDecodeNodeUnsafe(hash, buf []byte) node {
	n, err := decodeNodeUnsafe(hash, buf)
	if err != nil {
		panic(fmt.Sprintf("node %x: %v", hash, err))
	}
	return n
}

// decodeNode parses the RLP encoding of a trie node. It will deep-copy the passed
// byte slice for decoding, so it's safe to modify the byte slice afterwards. The-
// decode performance of this function is not optimal, but it is suitable for most
// scenarios with low performance requirements and hard to determine whether the
// byte slice be modified or not.
func decodeNode(hash, buf []byte) (node, error) {
	return decodeNodeUnsafe(hash, common.CopyBytes(buf))
}

// decodeNodeUnsafe parses the RLP encoding of a trie node. The passed byte slice
// will be directly referenced by node without bytes deep copy, so the input MUST
// not be changed after.
func decodeNodeUnsafe(hash, buf []byte) (node, error) {
	if len(buf) == 0 {
		return nil, io.ErrUnexpectedEOF
	}
	elems, after, err := rlp.SplitList(buf)
	if err != nil {
		return nil, fmt.Errorf("decode error: %v", err)
	}
	// A short node is a list of two elements, a full node one of seventeen:
	// whether a third follows the second tells them apart, and the decoders
	// validate the elements as they take them. Counting the seventeen up
	// front would split every element twice.
	first, err := rlpItemLen(elems)
	if err != nil {
		return nil, fmt.Errorf("invalid node list: %v", err)
	}
	second, err := rlpItemLen(elems[first:])
	if err != nil {
		return nil, fmt.Errorf("invalid node list: %v", err)
	}
	if first+second == len(elems) {
		n, err := decodeShort(hash, elems)
		return n, wrapError(err, "short")
	}
	n, err := decodeFull(hash, elems)
	if err == nil && hash != nil {
		n.flags.raw = rawOf(buf[:len(buf)-len(after)])
	}
	return n, wrapError(err, "full")
}

func decodeShort(hash, elems []byte) (node, error) {
	kbuf, rest, err := rlp.SplitString(elems)
	if err != nil {
		return nil, err
	}
	flag := nodeFlag{hash: hash}
	key := compactToHex(kbuf)
	if hasTerm(key) {
		// value node
		val, _, err := rlp.SplitString(rest)
		if err != nil {
			return nil, fmt.Errorf("invalid value node: %v", err)
		}
		n := newShortNode()
		*n = shortNode{key, valueNode(val), flag}
		return n, nil
	}
	r, _, err := decodeRef(rest, nil, 0)
	if err != nil {
		return nil, wrapError(err, "val")
	}
	n := newShortNode()
	*n = shortNode{key, r, flag}
	return n, nil
}

func decodeFull(hash, elems []byte) (*fullNode, error) {
	n := newFullNode()
	n.flags = nodeFlag{hash: hash}
	// Nearly every child is an empty slot (one byte) or a hash (33). Those
	// are taken in a loop of their own, up to the first child that is
	// neither: a loop that calls nothing, so that what it works on stays in
	// registers. On a zkVM that is 27 instructions a child, and 39 with a
	// call anywhere in the loop.
	var (
		refs = makeChildRefs()
		i    = 0
		off  = 0
	)
	for ; i < 16 && off < len(elems); i++ {
		kind := elems[off]
		if kind == 0x80 {
			off++
			continue
		}
		if kind != byte(0x80+hashLen) || len(elems)-off <= hashLen {
			break
		}
		refs.put(&n.Children[i], i, elems[off+1:off+1+hashLen])
		off += 1 + hashLen
	}
	elems = elems[off:]
	// The embedded nodes, the malformed, and what follows them.
	for rest := refs; i < 16; i++ {
		cld, after, err := decodeRef(elems, &rest, i)
		if err != nil {
			return n, wrapError(err, fmt.Sprintf("[%d]", i))
		}
		n.Children[i], elems = cld, after
	}
	val, rest, err := rlp.SplitString(elems)
	if err != nil {
		return n, err
	}
	if len(rest) > 0 {
		return n, errors.New("invalid number of list elements")
	}
	if len(val) > 0 {
		n.Children[16] = valueNode(val)
	}
	return n, nil
}

const hashLen = len(common.Hash{})

// hashRef boxes a hash reference, through refs when it is a full node's.
func hashRef(hash []byte, refs *childRefs, i int) node {
	if refs != nil {
		return refs.ref(i, hash)
	}
	return hashNode(hash)
}

// decodeRef decodes a child reference. A hash reference of child i of a full
// node is boxed through refs (see childRefs); refs is nil for a short node's
// child.
func decodeRef(buf []byte, refs *childRefs, i int) (node, []byte, error) {
	// Nearly every reference is an empty slot or a hash; those two need no
	// general RLP split.
	if len(buf) > 0 {
		switch buf[0] {
		case 0x80: // the empty string
			return nil, buf[1:], nil
		case byte(0x80 + hashLen): // a 32-byte string
			if len(buf) > hashLen {
				return hashRef(buf[1:hashLen+1], refs, i), buf[hashLen+1:], nil
			}
		}
	}
	kind, val, rest, err := rlp.Split(buf)
	if err != nil {
		return nil, buf, err
	}
	switch {
	case kind == rlp.List:
		// 'embedded' node reference. The encoding must be smaller
		// than a hash in order to be valid.
		if size := len(buf) - len(rest); size >= hashLen {
			err := fmt.Errorf("oversized embedded node (size is %d bytes, want size < %d)", size, hashLen)
			return nil, buf, err
		}
		// The buffer content has already been copied or is safe to use;
		// no additional copy is required.
		n, err := decodeNodeUnsafe(nil, buf)
		return n, rest, err
	case kind == rlp.String && len(val) == 0:
		// empty node
		return nil, rest, nil
	case kind == rlp.String && len(val) == 32:
		return hashRef(val, refs, i), rest, nil
	default:
		return nil, nil, fmt.Errorf("invalid RLP string size %d (want 0 or 32)", len(val))
	}
}

// decodeNodeElements parses the RLP encoding of a trie node and returns all the
// elements in raw byte format.
//
// For full node, it returns a slice of 17 elements;
// For short node, it returns a slice of 2 elements;
func decodeNodeElements(buf []byte) ([][]byte, error) {
	if len(buf) == 0 {
		return nil, io.ErrUnexpectedEOF
	}
	return rlp.SplitListValues(buf)
}

// encodeNodeElements encodes the provided node elements into a rlp list.
func encodeNodeElements(elements [][]byte) ([]byte, error) {
	if len(elements) != 2 && len(elements) != 17 {
		return nil, fmt.Errorf("invalid number of elements: %d", len(elements))
	}
	return rlp.MergeListValues(elements)
}

// NodeDifference accepts two RLP-encoding nodes and figures out the difference
// between them.
//
// An error is returned if any of the provided blob is nil, or the type of nodes
// are different.
func NodeDifference(oldvalue []byte, newvalue []byte) (int, []int, [][]byte, error) {
	oldElems, err := decodeNodeElements(oldvalue)
	if err != nil {
		return 0, nil, nil, err
	}
	newElems, err := decodeNodeElements(newvalue)
	if err != nil {
		return 0, nil, nil, err
	}
	if len(oldElems) != len(newElems) {
		return 0, nil, nil, fmt.Errorf("different node type, old elements: %d, new elements: %d", len(oldElems), len(newElems))
	}
	var (
		indices = make([]int, 0, len(oldElems))
		diff    = make([][]byte, 0, len(oldElems))
	)
	for i := 0; i < len(oldElems); i++ {
		if !bytes.Equal(oldElems[i], newElems[i]) {
			indices = append(indices, i)
			diff = append(diff, oldElems[i])
		}
	}
	return len(oldElems), indices, diff, nil
}

// ReassembleNode accepts a RLP-encoding node along with a set of mutations,
// applying the modification diffs according to the indices and re-assemble.
func ReassembleNode(blob []byte, mutations [][][]byte, indices [][]int) ([]byte, error) {
	if len(mutations) == 0 && len(indices) == 0 {
		return blob, nil
	}
	elements, err := decodeNodeElements(blob)
	if err != nil {
		return nil, err
	}
	for i := 0; i < len(mutations); i++ {
		for j, pos := range indices[i] {
			elements[pos] = mutations[i][j]
		}
	}
	return encodeNodeElements(elements)
}

// wraps a decoding error with information about the path to the
// invalid child node (for debugging encoding issues).
type decodeError struct {
	what  error
	stack []string
}

func wrapError(err error, ctx string) error {
	if err == nil {
		return nil
	}
	if decErr, ok := err.(*decodeError); ok {
		decErr.stack = append(decErr.stack, ctx)
		return decErr
	}
	return &decodeError{err, []string{ctx}}
}

func (err *decodeError) Error() string {
	return fmt.Sprintf("%v (decode path: %s)", err.what, strings.Join(err.stack, "<-"))
}

// MountPartitionRoot folds the leading nibble n back into the root of a
// partition subtree that was built with that nibble stripped (see
// PartialStackTrie). It returns the node, and its hash, that becomes the
// canonical trie root when partition n turns out to be the only populated
// partition, so the top-level branch collapses into the subtree itself.
//
// The subtree root blob is one of:
//
//   - a branch: the canonical root is an extension carrying the single nibble
//     n. The branch is embedded if short enough and referenced by hash otherwise.
//
//   - a short node (extension or leaf): its hex key is extended from [k...] to
//     [n, k...], preserving the leaf terminator if present, and the child/value
//     element is reused verbatim.
//
// isOrphaned reports whether a short node was folded into the parent. A branch
// retains its position at [n] and needs separate persistence if referenced by hash.
func MountPartitionRoot(blob []byte, n byte) (hash common.Hash, writeBlob []byte, isOrphaned bool, err error) {
	elems, err := decodeNodeElements(blob)
	if err != nil {
		return common.Hash{}, nil, false, fmt.Errorf("decode partition root: %w", err)
	}
	switch len(elems) {
	case 17:
		// Branch root: wrap it in an extension carrying the single nibble n.
		keyRLP, err := rlp.EncodeToBytes(hexToCompact([]byte{n}))
		if err != nil {
			return common.Hash{}, nil, false, fmt.Errorf("encode extension key: %w", err)
		}
		childRLP := blob
		if len(blob) >= common.HashLength {
			childRLP, err = rlp.EncodeToBytes(crypto.Keccak256(blob))
			if err != nil {
				return common.Hash{}, nil, false, fmt.Errorf("encode child ref: %w", err)
			}
		}
		writeBlob, err = encodeNodeElements([][]byte{keyRLP, childRLP})
		if err != nil {
			return common.Hash{}, nil, false, fmt.Errorf("encode extension node: %w", err)
		}
		return crypto.Keccak256Hash(writeBlob), writeBlob, false, nil

	case 2:
		// Short node (extension/leaf): prepend n to its hex key. compactToHex
		// retains the leaf terminator, so hexToCompact restores the right type.
		compactKey, _, err := rlp.SplitString(elems[0])
		if err != nil {
			return common.Hash{}, nil, false, fmt.Errorf("parse compact key: %w", err)
		}
		hex := append([]byte{n}, compactToHex(compactKey)...)
		keyRLP, err := rlp.EncodeToBytes(hexToCompact(hex))
		if err != nil {
			return common.Hash{}, nil, false, fmt.Errorf("encode mounted key: %w", err)
		}
		writeBlob, err = encodeNodeElements([][]byte{keyRLP, elems[1]})
		if err != nil {
			return common.Hash{}, nil, false, fmt.Errorf("encode mounted node: %w", err)
		}
		return crypto.Keccak256Hash(writeBlob), writeBlob, true, nil

	default:
		return common.Hash{}, nil, false, fmt.Errorf("unexpected partition root element count: %d", len(elems))
	}
}

// AssembleBranch constructs a fullNode (17-slot branch) from the given
// children and returns its RLP encoding and 32-byte hash.
func AssembleBranch(children [17][]byte) ([]byte, common.Hash, error) {
	fn := &fullnodeEncoder{Children: children}
	blob := fn.appendTo(nil)
	return blob, crypto.Keccak256Hash(blob), nil
}
