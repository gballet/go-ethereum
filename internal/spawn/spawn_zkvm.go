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

// Package spawn runs the independent tasks of a work group on goroutines,
// except in a zkVM guest, which runs them inline: the guest is single-threaded,
// so a goroutine adds only its scheduling and a fresh stack to grow (each
// growth copies the stack and walks every frame, hundreds of thousands of
// instructions), and the tasks are independent, so running them one after the
// other on the caller's stack gives the same result.
package spawn

import "golang.org/x/sync/errgroup"

// Go runs f now and hands its error, if any, to g for Wait to report.
func Go(g *errgroup.Group, f func() error) {
	if err := f(); err != nil {
		g.Go(func() error { return err })
	}
}
