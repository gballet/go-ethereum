#!/bin/sh
# go build -toolexec wrapper that makes the final link external, going through
# extld.sh. The go command itself refuses -linkmode=external without cgo, but
# cmd/link supports it and is all we need: runtime/cgo is not linked in.
#
# With ZISK_COMPILE set, to the compiler that gocompile.sh builds, it also
# compiles with that one.
#
# Usage: GOOS=openbsd GOARCH=riscv64 CGO_ENABLED=0 go build -tags zisk \
#            -toolexec "$PWD/cmd/keeper/zisk/toolexec.sh" ./cmd/keeper
set -eu

here=$(cd "$(dirname "$0")" && pwd)
tool=$1
shift

if [ "$(basename "$tool")" = compile ] && [ -n "${ZISK_COMPILE:-}" ]; then
	for arg; do
		if [ "$arg" = -V=full ]; then
			# What the go command identifies the compiler by: the two must
			# not share the packages that either has compiled.
			echo "$("$ZISK_COMPILE" "$@") zisk-compile=$(cksum <"$ZISK_COMPILE" | cut -d' ' -f1)"
			exit
		fi
	done
	exec "$ZISK_COMPILE" "$@"
fi
if [ "$(basename "$tool")" != link ]; then
	exec "$tool" "$@"
fi
for arg; do
	if [ "$arg" = -V=full ]; then
		# The go command identifies the linker by this output when deciding
		# whether a binary is up to date. Mix in the shim and the choice of
		# libc so that changing either causes a relink.
		shim=$({
			cat "$here/crt0.S" "$here/switch.S" "$here/libc.c" "$here/libc_fast.c" \
				"$here/zisk.ld" "$here/extld.sh"
			echo "${ZISK_LIBC:-fast}" "${ZISK_FLOAT:-hard}"
		} | cksum)
		echo "$("$tool" "$@") zisk-shim=${shim%% *}"
		exit
	fi
done

# Flags must precede the package archive, which is the last argument, and come
# after the go command's own -extld so that they take precedence.
orig=$#
n=$#
for arg; do
	n=$((n - 1))
	if [ $n -eq 0 ]; then
		set -- "$@" -linkmode=external -extld="$here/extld.sh"
	fi
	set -- "$@" "$arg"
done
shift "$orig"
exec "$tool" "$@"
