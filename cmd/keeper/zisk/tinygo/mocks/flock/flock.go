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

// Package flock stands in for github.com/gofrs/flock in a TinyGo build of the
// keeper for ZisK. TinyGo builds a bare-metal target as GOOS=linux, where the
// real package reaches for golang.org/x/sys/unix and its system calls, which
// TinyGo rejects. Only the chain freezer locks a file, and the keeper, which
// executes a block from a witness, opens none: a lock is never granted.
package flock

import "errors"

var errNoFileSystem = errors.New("flock: no file system")

// Flock is a file lock that cannot be taken.
type Flock struct {
	path string
}

// New returns the lock of the file at path.
func New(path string) *Flock { return &Flock{path: path} }

// Path returns the path of the lock file.
func (f *Flock) Path() string { return f.path }

// TryLock fails: there is no file system.
func (f *Flock) TryLock() (bool, error) { return false, errNoFileSystem }

// TryRLock fails: there is no file system.
func (f *Flock) TryRLock() (bool, error) { return false, errNoFileSystem }

// Unlock releases a lock that was never taken.
func (f *Flock) Unlock() error { return nil }
