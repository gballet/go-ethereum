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

//go:build zisk

package main

import (
	"github.com/0xPolygonHermez/zisk/ziskasm/lang/go"
	"github.com/ethereum/go-ethereum/common"
)

// sha256Sum returns the SHA-256 digest of data, with ZisK's accelerator: the
// root of a stateless input's payload request takes a digest for every 32
// bytes of it or so.
func sha256Sum(data []byte) common.Hash {
	return zkvm.Sha256(data)
}
