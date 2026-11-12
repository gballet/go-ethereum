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

//go:build !zkvm

package log

import (
	"regexp"
	"strings"
)

// compileFilePattern turns a Vmodule rule's file pattern (a literal file name
// or a "glob" of path components, see Vmodule) into a regular expression over
// the callsite's file path.
func compileFilePattern(filePattern string) fileMatcher {
	matcher := ".*"
	for _, comp := range strings.Split(filePattern, "/") {
		if comp == "*" {
			matcher += "(/.*)?"
		} else if comp != "" {
			matcher += "/" + regexp.QuoteMeta(comp)
		}
	}
	if !strings.HasSuffix(filePattern, ".go") {
		matcher += "/[^/]+\\.go"
	}
	matcher = matcher + "$"

	re, _ := regexp.Compile(matcher)
	return re
}
