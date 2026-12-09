#!/bin/sh
# Builds the Go compiler for a guest that loads and stores unaligned words,
# and prints its path, for toolexec.sh to run in place of the toolchain's:
#
#     ZISK_COMPILE=$(zisk/gocompile.sh) GOOS=openbsd GOARCH=riscv64 ... go build \
#         -toolexec "$PWD/zisk/toolexec.sh" ...
#
# The riscv64 compiler assumes that a word may only be loaded from an address
# that its type aligns. An address or a hash is an array of bytes, aligned to
# one: the compiler copies and zeroes such a value a byte at a time, 76
# instructions for a hash, and assembles a word read from a byte slice out of
# eight loads. One instruction in four that the keeper executes is a load or
# a store of one byte. ZisK loads a word from any address.
#
# The compiler is that of the toolchain in use, built from its sources with two
# changes to cmd/compile/internal/ssa, both for riscv64 only:
#
#   - rewriteRISCV64.go: the rules that move and zero memory take every type
#     to be aligned to a word, and so use the widest loads and stores;
#   - config.go: unaligned loads are allowed, which lets the compiler turn the
#     loads of the bytes of a word into the load of the word, and their
#     reversal for a big-endian one into REV8 where GORISCV64 has it.
#
# The two files are those of Go 1.27.4, which build/checksums.txt pins. With
# another release this stops: build without ZISK_COMPILE, which costs steps
# and nothing else, until the changes are checked against the new files.
#
# GO is the go command (default: go). The compiler is kept in the build cache
# (or ZISK_COMPILE_DIR), by the hash of what it is made from.
set -eu

go=${GO:-go}
ssa=$("$go" env GOROOT)/src/cmd/compile/internal/ssa
rewrite=$ssa/rewriteRISCV64.go
config=$ssa/config.go

sum() { sha256sum "$1" | cut -d' ' -f1; }
if [ "$(sum "$rewrite")" != 8e86eb736d70dca48bbe1a1f9c36f9dd66628ece7fae3255abe360c2bea019c5 ] ||
	[ "$(sum "$config")" != 064c69f9217f704adf726980edb6cb7fd1fda99a9204f573db54a620ba891746 ]; then
	echo "gocompile.sh: $ssa is not that of Go 1.27.4" >&2
	exit 1
fi

id=$(cat "$rewrite" "$config" "$0" | sha256sum | cut -c1-16)
dir=${ZISK_COMPILE_DIR:-$("$go" env GOCACHE)/zisk-compile}/$id
if [ ! -x "$dir/compile" ]; then
	mkdir -p "$(dirname "$dir")"
	tmp=$(mktemp -d "$dir.XXXXXX")
	trap 'rm -rf "$tmp"' EXIT

	sed 's/t\.Alignment()/wordAlignment(t)/g' "$rewrite" >"$tmp/rewriteRISCV64.go"
	cat >>"$tmp/rewriteRISCV64.go" <<'EOF'

// wordAlignment is the alignment that the rules for moving and zeroing memory
// take a type to have: that of a word, whatever the type. The target loads and
// stores unaligned words.
func wordAlignment(t *types.Type) int64 { return 8 }
EOF
	awk '
		/^import \($/ { print; print "\t\"internal/buildcfg\""; next }
		/^\tcase "riscv64":$/ { riscv = 1 }
		{ print }
		riscv && /^\t\tc\.hasGReg = true$/ {
			print "\t\t// The target loads and stores unaligned words."
			print "\t\tc.unalignedOK = true"
			print "\t\tc.haveBswap64 = buildcfg.GORISCV64 >= 22"
			print "\t\tc.haveBswap32 = buildcfg.GORISCV64 >= 22"
			print "\t\tc.haveBswap16 = buildcfg.GORISCV64 >= 22"
			riscv = 0
			done = 1
		}
		END { if (!done) exit 1 }
	' "$config" >"$tmp/config.go"
	if [ "$(grep -c 'wordAlignment(t)' "$tmp/rewriteRISCV64.go")" != 44 ]; then
		echo "gocompile.sh: unexpected rules in $rewrite" >&2
		exit 1
	fi
	printf '{"Replace":{"%s":"%s","%s":"%s"}}\n' "$rewrite" "$tmp/rewriteRISCV64.go" "$config" "$tmp/config.go" >"$tmp/overlay.json"

	# The compiler runs on the host: none of the settings of the guest's
	# build apply to its own.
	(cd "$tmp" && env -u GOOS -u GOARCH -u GORISCV64 -u GOEXPERIMENT -u GOFLAGS -u CC GOWORK=off CGO_ENABLED=0 \
		"$go" build -trimpath -overlay "$tmp/overlay.json" -o "$tmp/compile" cmd/compile) >&2

	if mkdir "$dir" 2>/dev/null; then
		mv "$tmp/compile" "$dir/compile"
	fi
fi
echo "$dir/compile"
