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

// Package cpuid stands in for github.com/klauspost/cpuid/v2 in the keeper
// (see the replace directive in its go.mod). The real package detects the
// processor at initialisation and registers command line flags, which costs a
// zkVM guest 30,000 instructions on every run and links the flag package in.
// Its one user in the keeper is blake3, which asks whether the processor has
// the vector extensions its assembly needs: a zkVM has none, so no feature is
// reported and blake3 takes its portable code.
package cpuid

// FeatureID is the ID of a processor feature.
type FeatureID int

// The features blake3 asks about.
const (
	AVX2 FeatureID = iota + 1
	SSE4
)

// CPUInfo describes the processor.
type CPUInfo struct{}

// CPU is the processor the program runs on.
var CPU CPUInfo

// Has reports whether the processor has a feature: it has none.
func (CPUInfo) Has(FeatureID) bool { return false }
