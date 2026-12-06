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

//go:build go1.27

// A zkVM guest parses the GODEBUG defaults at start-up, and a setting on the
// list costs it some 80,000 instructions. The list holds the settings that
// changed after the Go version of the go.mod, at their old values; none is
// one the keeper uses, so the baseline is the toolchain's and the list is
// empty. A baseline newer than the toolchain is ignored, hence one file per
// toolchain: a new Go release needs a new one to keep the list empty.
//
//go:debug default=go1.27
package main
