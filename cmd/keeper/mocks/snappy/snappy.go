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

// Package snappy stands in for github.com/golang/snappy in the keeper (see
// the replace directive in its go.mod). The real package builds a CRC-32C
// table at initialisation, which costs a zkVM guest 0.65 M instructions on
// every run; the keeper, which executes a block from a witness held in
// memory, never touches the freezer or the era files that compress with it.
// Nothing here compresses: every operation reports ErrUnsupported, so a code
// path that reaches it fails loudly rather than producing bad data.
package snappy

import (
	"errors"
	"io"
)

var (
	// ErrCorrupt reports that the input is invalid.
	ErrCorrupt = errors.New("snappy: corrupt input")
	// ErrTooLarge reports that the uncompressed length is too large.
	ErrTooLarge = errors.New("snappy: decoded block is too large")
	// ErrUnsupported reports that the input isn't supported.
	ErrUnsupported = errors.New("snappy: unsupported input (the keeper does not compress)")
)

// DecodedLen reports the length of the decoded block.
func DecodedLen(src []byte) (int, error) { return 0, ErrUnsupported }

// Decode returns the decoded form of src.
func Decode(dst, src []byte) ([]byte, error) { return nil, ErrUnsupported }

// Encode returns the encoded form of src.
func Encode(dst, src []byte) []byte { panic(ErrUnsupported) }

// MaxEncodedLen returns the maximum length of a snappy block.
func MaxEncodedLen(srcLen int) int { return srcLen }

// Reader is an io.Reader that can read Snappy-compressed bytes.
type Reader struct{}

// NewReader returns a new Reader that decompresses from r.
func NewReader(r io.Reader) *Reader { return &Reader{} }

func (r *Reader) Reset(reader io.Reader)     {}
func (r *Reader) Read(p []byte) (int, error) { return 0, ErrUnsupported }
func (r *Reader) ReadByte() (byte, error)    { return 0, ErrUnsupported }

// Writer is an io.Writer that can write Snappy-compressed bytes.
type Writer struct{}

// NewWriter returns a new Writer that compresses to w.
func NewWriter(w io.Writer) *Writer { return &Writer{} }

// NewBufferedWriter returns a new Writer that compresses to w, using the
// framing format.
func NewBufferedWriter(w io.Writer) *Writer { return &Writer{} }

func (w *Writer) Reset(writer io.Writer)      {}
func (w *Writer) Write(p []byte) (int, error) { return 0, ErrUnsupported }
func (w *Writer) Flush() error                { return ErrUnsupported }
func (w *Writer) Close() error                { return ErrUnsupported }
