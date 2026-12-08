// Copyright 2011 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build !race

#include "textflag.h"

// This file replaces sync/atomic/asm.s of the Go tree in a build of the keeper
// for a zkVM: it has no function left, as doc.go and doc_64.go have them in
// Go. It is there because a package with no assembly may not declare a
// function without a body, and the three functions that store a pointer are
// still the runtime's.
