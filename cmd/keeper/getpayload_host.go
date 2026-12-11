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

//go:build !example && !ziren && !wasm && !womir && !zisk
// +build !example,!ziren,!wasm,!womir,!zisk

package main

import (
	"fmt"
	"io"
	"os"
)

// getInput is the input of the keeper when no platform-specific build tag is
// set, which is when it is built as a program for the machine it is built
// on: what it reads from stdin.
func getInput() []byte {
	input, err := io.ReadAll(os.Stdin)
	if err != nil {
		fmt.Fprintln(os.Stderr, "reading the input:", err)
		os.Exit(14)
	}
	return input
}

// writeOutput writes the output of the program to stdout.
func writeOutput(data []byte) {
	os.Stdout.Write(data)
}
