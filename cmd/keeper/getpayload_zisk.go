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

//go:build zisk && !riscv64 && !tinygo.riscv64

package main

import (
	"fmt"
	"io"
	"os"
)

// maxPayload bounds the buffer a payload's header can ask for.
const maxPayload = 1 << 30

// getInput reads the input from stdin.
//
// An RLP-encoded Payload is one RLP list, so its first bytes give its size
// and the buffer is allocated once, at that size. A buffer that grows, as
// io.ReadAll's does, copies the payload so far at every doubling, and one
// large enough for any payload costs a zkVM more to allocate than a small
// payload to decode. Nothing in a stateless input tells its size: it is read
// to the end of stdin.
func getInput() []byte {
	var header [9]byte // the tag and up to 8 bytes of length
	n, err := io.ReadFull(os.Stdin, header[:])
	if err != nil && err != io.ErrUnexpectedEOF && err != io.EOF {
		readFailed(err)
	}
	if n == 0 || header[0] < 0xc0 {
		return readAll(header[:n])
	}
	size, ok := listSize(header[:n])
	if !ok || size < uint64(n) {
		// A list that ends within these bytes: what follows it, if
		// anything, is not part of the payload.
		return header[:n]
	}
	if size > maxPayload {
		readFailed(fmt.Errorf("payload of %d bytes", size))
	}
	data := make([]byte, size)
	copy(data, header[:n])
	m, err := io.ReadFull(os.Stdin, data[n:])
	if err != nil && err != io.ErrUnexpectedEOF && err != io.EOF {
		readFailed(err)
	}
	return data[:n+m] // short if the input is: the decoder reports it
}

// readAll returns start and what stdin still has, in a buffer that doubles
// when it is full.
func readAll(start []byte) []byte {
	data := make([]byte, len(start), 1<<16)
	copy(data, start)
	for {
		if len(data) == cap(data) {
			grown := make([]byte, len(data), 2*cap(data))
			copy(grown, data)
			data = grown
		}
		n, err := os.Stdin.Read(data[len(data):cap(data)])
		data = data[:len(data)+n]
		if err == io.EOF {
			return data
		}
		if err != nil {
			readFailed(err)
		}
	}
}

// writeOutput writes the program's public output: for a wasm module on ZisK,
// what it writes to stdout.
func writeOutput(data []byte) {
	os.Stdout.Write(data)
}

// listSize returns the encoded size of the RLP list that b starts with, from
// its header alone.
func listSize(b []byte) (size uint64, ok bool) {
	if len(b) == 0 || b[0] < 0xc0 {
		return 0, false
	}
	if b[0] < 0xf8 {
		return 1 + uint64(b[0]-0xc0), true
	}
	lenlen := int(b[0] - 0xf7)
	if len(b) < 1+lenlen {
		return 0, false
	}
	for _, d := range b[1 : 1+lenlen] {
		size = size<<8 | uint64(d)
	}
	if size > maxPayload {
		return size, true // more than any payload, and no overflow below
	}
	return 1 + uint64(lenlen) + size, true
}

func readFailed(err error) {
	fmt.Fprintf(os.Stderr, "failed to read input: %v\n", err)
	os.Exit(14)
}
