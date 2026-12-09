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

//go:build !zkvm

package vm

// newAnalysis returns the JUMPDESTs of code: all of them, found by reading
// the code once. A node keeps the analysis of the contracts it runs block
// after block.
func newAnalysis(code []byte) BitVec { return codeBitmap(code) }

// check has nothing to add to an analysis that is complete.
func (bits BitVec) check(code []byte, pos uint64) bool { return false }
