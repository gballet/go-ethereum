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

package log

// A zkVM guest has no operator to raise the verbosity of a file for, and
// compiling Vmodule's patterns is the only reason the log package links the
// regular-expression engine, whose tables cost a guest at start-up. Under
// the zkvm tag a Vmodule rule compiles to a matcher that matches no file:
// Vmodule keeps its API and leaves the verbosity as Verbosity set it.
func compileFilePattern(filePattern string) fileMatcher {
	return noFile{}
}

type noFile struct{}

func (noFile) MatchString(string) bool { return false }
