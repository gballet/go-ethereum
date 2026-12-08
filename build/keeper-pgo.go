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

//go:build none

// This program turns CPU profiles into the PGO profile of a zkVM guest: a list
// of call sites to inline.
//
// A guest pays for a function call with sixty instructions or more, however
// little the callee does, so what a profile is worth to it is the inlining of
// the calls it makes most. The compiler reads a profile as call edges (caller,
// line offset in the caller, callee) with weights, and treats as hot the edges
// that make up the top 99% of the weight. This program extracts the edges of
// its inputs the way the compiler does, keeps those seen in at least -min of
// 100,000 samples (every edge of the -all profile), and writes each with the
// same weight, over a tail of edges that match nothing and hold the cutoff
// below them: what core/vm/gen does for the interpreter's dispatch. The result
// is small, has no timings in it, and says which call sites it is about.
//
// A call site is known by its line offset in its function: the profile goes
// stale as the sources change, a call site at a time, and loses that inlining
// without a word. Capture it again when the keeper's step count drifts.
//
// Usage: go run build/keeper-pgo.go -o cmd/keeper/default.pgo [-min 5] [-all cmd/geth/default.pgo] cpu.pprof...
package main

import (
	"flag"
	"fmt"
	"os"
	"regexp"
	"sort"

	"github.com/google/pprof/profile"
)

type edge struct {
	caller, callee string
	offset         int64 // call site line - caller start line
}

type fn struct {
	name, file string
	start      int64
}

func edges(name string, weights map[edge]int64, fns map[string]fn, drop *regexp.Regexp) (samples int64) {
	f, err := os.Open(name)
	if err != nil {
		fatal(err)
	}
	p, err := profile.Parse(f)
	f.Close()
	if err != nil {
		fatal(err)
	}
	value := -1
	for i, s := range p.SampleType {
		if (s.Type == "samples" && s.Unit == "count") || (s.Type == "cpu" && s.Unit == "nanoseconds") {
			value = i
			break
		}
	}
	if value < 0 {
		fatal(fmt.Errorf("%s: no samples/count or cpu/nanoseconds", name))
	}
	type frame struct {
		f    *profile.Function
		line int64
	}
	for _, s := range p.Sample {
		var stack []frame // leaf first
		for _, l := range s.Location {
			for _, ln := range l.Line { // innermost inlined frame first
				if ln.Function != nil {
					stack = append(stack, frame{ln.Function, ln.Line})
				}
			}
		}
		if len(stack) > 0 && drop != nil && drop.MatchString(stack[0].f.Name) {
			continue
		}
		samples += s.Value[value]
		seen := make(map[edge]bool)
		for i := 0; i+1 < len(stack); i++ {
			callee, caller := stack[i], stack[i+1]
			e := edge{caller.f.Name, callee.f.Name, caller.line - caller.f.StartLine}
			fns[caller.f.Name] = fn{caller.f.Name, caller.f.Filename, caller.f.StartLine}
			if _, ok := fns[callee.f.Name]; !ok {
				fns[callee.f.Name] = fn{callee.f.Name, callee.f.Filename, callee.f.StartLine}
			}
			if !seen[e] {
				seen[e] = true
				weights[e] += s.Value[value]
			}
		}
	}
	return samples
}

func main() {
	var (
		out  = flag.String("o", "default.pgo", "output")
		min  = flag.Float64("min", 5, "keep the edges with at least this many samples per 100,000")
		all  = flag.String("all", "", "a profile whose edges are all kept (core/vm/gen's, of the interpreter's dispatch)")
		drop = flag.String("drop", "", "ignore samples whose leaf function matches this regexp")
		list = flag.Bool("list", false, "print the edges kept")
	)
	flag.Parse()
	var dropRE *regexp.Regexp
	if *drop != "" {
		dropRE = regexp.MustCompile(*drop)
	}
	fns := make(map[string]fn)
	hot := make(map[edge]int64)
	if *all != "" {
		edges(*all, hot, fns, nil)
	}
	fixed := len(hot)
	for _, name := range flag.Args() {
		weights := make(map[edge]int64)
		total := edges(name, weights, fns, dropRE)
		kept := 0
		for e, w := range weights {
			if float64(w)*100000/float64(total) >= *min {
				if _, ok := hot[e]; !ok {
					hot[e] = w
					kept++
				}
			}
		}
		fmt.Fprintf(os.Stderr, "%s: %d samples, %d edges, %d kept\n", name, total, len(weights), kept)
	}
	sorted := make([]edge, 0, len(hot))
	for e := range hot {
		sorted = append(sorted, e)
	}
	sort.Slice(sorted, func(i, j int) bool {
		a, b := sorted[i], sorted[j]
		if a.caller != b.caller {
			return a.caller < b.caller
		}
		if a.offset != b.offset {
			return a.offset < b.offset
		}
		return a.callee < b.callee
	})

	p := &profile.Profile{
		SampleType: []*profile.ValueType{{Type: "samples", Unit: "count"}, {Type: "cpu", Unit: "nanoseconds"}},
		PeriodType: &profile.ValueType{Type: "cpu", Unit: "nanoseconds"},
		Period:     1,
	}
	var (
		id      uint64
		funcs   = make(map[string]*profile.Function)
		funcFor = func(name string) *profile.Function {
			if f, ok := funcs[name]; ok {
				return f
			}
			id++
			info := fns[name]
			start := info.start
			if start <= 0 {
				start = 1
			}
			f := &profile.Function{ID: id, Name: name, SystemName: name, Filename: info.file, StartLine: start}
			funcs[name] = f
			p.Function = append(p.Function, f)
			return f
		}
		loc = func(f *profile.Function, line int64) *profile.Location {
			id++
			l := &profile.Location{ID: id, Line: []profile.Line{{Function: f, Line: line}}}
			p.Location = append(p.Location, l)
			return l
		}
	)
	const weight = 1 << 20
	var first *profile.Location
	for _, e := range sorted {
		caller, callee := funcFor(e.caller), funcFor(e.callee)
		leaf := loc(callee, callee.StartLine)
		if first == nil {
			first = leaf
		}
		p.Sample = append(p.Sample, &profile.Sample{
			Location: []*profile.Location{leaf, loc(caller, caller.StartLine+e.offset)},
			Value:    []int64{weight, weight},
		})
		if *list {
			fmt.Printf("%s\t+%d\t%s\t%d\n", e.caller, e.offset, e.callee, hot[e])
		}
	}
	// The tail: 2% of the weight on call sites that do not exist.
	if len(sorted) > 0 {
		tail := len(sorted)*11/10 + 10
		tailWeight := int64(weight) * int64(len(sorted)) * 2 / 100 / int64(tail)
		if tailWeight < 1 {
			tailWeight = 1
		}
		nowhere := funcFor(sorted[0].caller)
		for i := range tail {
			p.Sample = append(p.Sample, &profile.Sample{
				Location: []*profile.Location{first, loc(nowhere, nowhere.StartLine+1_000_000+int64(i))},
				Value:    []int64{tailWeight, tailWeight},
			})
		}
	}
	f, err := os.Create(*out)
	if err != nil {
		fatal(err)
	}
	if err := p.Write(f); err != nil {
		fatal(err)
	}
	f.Close()
	st, _ := os.Stat(*out)
	fmt.Fprintf(os.Stderr, "%s: %d edges (%d from -all), %d bytes\n", *out, len(sorted), fixed, st.Size())
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
