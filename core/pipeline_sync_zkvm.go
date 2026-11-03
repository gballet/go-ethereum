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

package core

import "sync"

// pipelineRunner runs the digest pipeline's stages when their result is
// joined: a zkVM guest is single-threaded, so nothing is gained by computing
// alongside execution and a goroutine costs its scheduling and a stack to
// grow. The receipts have all been fed by the time they are joined, and the
// access list must be fed before it is joined, as its join documents.
type pipelineRunner struct {
	receipts, accessList sync.Once
}

func (*pipelineRunner) start(p *digestPipeline) {}

func (r *pipelineRunner) joinReceipts(p *digestPipeline) {
	r.receipts.Do(p.runReceipts)
}

func (r *pipelineRunner) joinAccessList(p *digestPipeline) {
	r.receipts.Do(p.runReceipts)
	r.accessList.Do(p.runAccessList)
}
