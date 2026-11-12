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

// Package fastcache stands in for github.com/VictoriaMetrics/fastcache in the
// keeper (see the replace directive in its go.mod). The real package's
// initialisation compiles a regular expression (which links the regexp
// engine and the Unicode tables, a couple of million zkVM instructions of
// init between them) and its Cache allocates 32 KiB buckets; the keeper
// executes one block from a witness and opens every database with a clean
// cache of zero bytes, so no cache is ever asked for anything but a miss. This
// Cache keeps nothing: Get and Has report a miss, Set and Del do nothing.
package fastcache

// Stats represents cache stats.
type Stats struct {
	GetCalls     uint64
	SetCalls     uint64
	Misses       uint64
	Collisions   uint64
	Corruptions  uint64
	EntriesCount uint64
	BytesSize    uint64
	MaxBytesSize uint64
	BigStats     BigStats
}

// BigStats contains stats for GetBig/SetBig methods.
type BigStats struct {
	GetBigCalls            uint64
	SetBigCalls            uint64
	TooBigKeyErrors        uint64
	InvalidMetavalueErrors uint64
	InvalidValueLenErrors  uint64
	InvalidValueHashErrors uint64
}

// Reset resets s.
func (s *Stats) Reset() { *s = Stats{} }

// Cache is a cache that holds nothing.
type Cache struct{}

// New returns a cache that will hold nothing; maxBytes is ignored.
func New(maxBytes int) *Cache { return &Cache{} }

// LoadFromFileOrNew returns a new, empty cache.
func LoadFromFileOrNew(filePath string, maxBytes int) *Cache { return New(maxBytes) }

func (c *Cache) Set(k, v []byte)                     {}
func (c *Cache) Get(dst, k []byte) []byte            { return dst }
func (c *Cache) HasGet(dst, k []byte) ([]byte, bool) { return dst, false }
func (c *Cache) Has(k []byte) bool                   { return false }
func (c *Cache) Del(k []byte)                        {}
func (c *Cache) Reset()                              {}
func (c *Cache) UpdateStats(s *Stats)                {}
func (c *Cache) SetBig(k, v []byte)                  {}
func (c *Cache) GetBig(dst, k []byte) []byte         { return dst }
func (c *Cache) SaveToFile(filePath string) error    { return nil }
func (c *Cache) SaveToFileConcurrent(filePath string, concurrency int) error {
	return nil
}
