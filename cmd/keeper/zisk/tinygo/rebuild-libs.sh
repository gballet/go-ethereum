#!/bin/sh
# TinyGo 0.44 builds its support libraries (compiler-rt, picolibc) for every riscv64 target
# with a hard-coded -march=rv64gc and the default (medlow) code model, whatever the target's
# features and code-model say. On ZisK that gives compressed instructions (not decoded by
# default) and, with soft float, absolute relocations that cannot reach code at 0x90000000.
# This rebuilds both libraries with TinyGo's own clang and the flags the zisk target needs,
# and leaves them in $1 in the layout of TinyGo's cache, to be copied over it.
set -eu
out=$1
work=$(mktemp -d)
cd "$work"
printf 'package main\n\nfunc main() { println(1.5) }\n' > main.go
printf 'module m\n\ngo 1.26\n' > go.mod
export HOME="$work/home"
mkdir -p "$HOME" "$out"
# The link fails (that is the point); the libraries are built and cached before it.
tinygo build -x -target=zisk -o "$work/a.elf" . > x.log 2>&1 || true
for lib in compiler-rt picolibc; do
	cache=$(ls -d "$HOME"/.cache/tinygo/$lib-riscv64-unknown-none-*/)
	grep "^clang .*build-lib-$lib/" x.log > cmds
	objdir=$(sed -n "s|.* -o \(/[^ ]*/build-lib-$lib\)/[^ ]* .*|\1|p" cmds | head -1)
	sed -n "s|.* -o \(/[^ ]*/build-lib-$lib/[^ ]*\) .*|\1|p" cmds | xargs -n 50 dirname | sort -u | xargs mkdir -p
	sed -e 's/^clang /tinygo clang /' -e 's/ -march=rv64gc / -march=rv64ima_zicsr -mcmodel=medany /' cmds > run.sh
	grep -q -- '-mcmodel=medany' run.sh
	sh -e run.sh
	rm -f "$cache/lib.a"
	find "$objdir" -name '*.o' | sort | xargs ar rcs "$cache/lib.a"
	echo "$lib: $(wc -l < cmds) objects rebuilt"
	cp -a "$cache" "$out/"
done
rm -rf "$work"
