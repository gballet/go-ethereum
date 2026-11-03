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

//go:build zkvm

package trie

import "unsafe"

// Putting a slice into an interface allocates a cell for its header, and a
// decoded full node does that for each of its up to sixteen hash references:
// in the keeper's example block, 1,035 such allocations were a tenth of the
// instructions spent executing the block, at some 3,700 each. A zkVM guest
// instead keeps the sixteen headers of a decoded full node in one array and
// builds the interface values by hand, pointing at the array's cells: Go's
// interface value is a (type, data pointer) pair, and the data pointer may
// address any heap cell holding the value. The garbage collector, which is
// disabled in the guest anyway, handles an interior pointer like any other.
type childRefs struct {
	refs *[16]hashNode
}

func (c *childRefs) ref(i int, val []byte) node {
	if c.refs == nil {
		c.refs = new([16]hashNode)
	}
	c.refs[i] = hashNode(val)
	return boxHashNode(&c.refs[i])
}

// iface is the runtime layout of a non-empty interface value.
type iface struct {
	tab  unsafe.Pointer
	data unsafe.Pointer
}

// hashNodeTab is the type word of a node interface holding a hashNode.
var hashNodeTab = func() unsafe.Pointer {
	var n node = hashNode(make([]byte, 1))
	return (*iface)(unsafe.Pointer(&n)).tab
}()

// boxHashNode returns a node interface holding *p, without copying the
// header to a new cell.
func boxHashNode(p *hashNode) node {
	var n node
	*(*iface)(unsafe.Pointer(&n)) = iface{tab: hashNodeTab, data: unsafe.Pointer(p)}
	return n
}
