#!/bin/sh
# External linker invoked by cmd/link (see toolexec.sh). Instead of linking
# against OpenBSD's libc, it builds the libc shim and startup code in this
# directory and statically links them with the Go object, using the ZisK
# memory layout.
#
# The C compiler and linker are zig's (clang and lld), which cross-compile
# without a dedicated toolchain. ZIG selects the zig binary (default: zig).
#
# ZISK_LIBC selects the libc. "fast" (the default) is libc_fast.c. "guarded" is
# libc.c, which puts a guard page after the backed part of each sparse table
# of the Go runtime and checks them at exit, for some 100,000 steps.
#
# ZISK_FLOAT=soft is for a program built with -gcflags=all=-d=softfloat, which
# has no floating-point instruction and runs on a ZisK without its float
# library: the context switch then leaves the floating-point registers alone,
# which nothing writes. "hard" (the default) is switch.S as it is.
set -eu

# Keep the object files in the positional parameters, dropping the flags meant
# for a regular C linker.
out=
n=$#
while [ "$n" -gt 0 ]; do
	arg=$1
	shift
	n=$((n - 1))
	case $arg in
	-o)
		out=$1
		shift
		n=$((n - 1))
		;;
	*.o) set -- "$@" "$arg" ;;
	# cmd/link probes the compiler for supported flags by building a
	# trivial C file; report every such flag as unsupported.
	*.c) exit 1 ;;
	esac
done
if [ -z "$out" ] || [ $# -eq 0 ]; then
	echo "extld.sh: unexpected invocation" >&2
	exit 1
fi

here=$(cd "$(dirname "$0")" && pwd)
zig=${ZIG:-zig}
case ${ZISK_LIBC:-fast} in
guarded) libc=libc.c ;;
fast) libc=libc_fast.c ;;
*)
	echo "extld.sh: ZISK_LIBC must be guarded or fast, not $ZISK_LIBC" >&2
	exit 1
	;;
esac
objdir=$(mktemp -d)
trap 'rm -rf "$objdir"' EXIT
case ${ZISK_FLOAT:-hard} in
hard) cp "$here/switch.S" "$objdir/switch.S" ;;
soft) sed '/^[[:space:]]*f[ls]d[[:space:]]/d' "$here/switch.S" >"$objdir/switch.S" ;;
*)
	echo "extld.sh: ZISK_FLOAT must be hard or soft, not $ZISK_FLOAT" >&2
	exit 1
	;;
esac

# Keep zig's caches out of $HOME, which may not be writable (e.g. in package
# build sandboxes).
export ZIG_GLOBAL_CACHE_DIR="${ZIG_GLOBAL_CACHE_DIR:-$objdir/zig-cache}"
export ZIG_LOCAL_CACHE_DIR="${ZIG_LOCAL_CACHE_DIR:-$objdir/zig-cache}"

# No A extension: the guest is to hold no atomic instruction (see gocompile.sh).
cflags="-target riscv64-freestanding-none -mcpu=generic_rv64+m+f+d -mabi=lp64d
	-mcmodel=medany -O2 -Wall -Werror -ffreestanding -fno-builtin
	-fno-stack-protector -fno-pic -fno-asynchronous-unwind-tables -fno-unwind-tables
	-nostdlib"
for src in "$here/crt0.S" "$objdir/switch.S" "$here/$libc"; do
	obj=${src##*/}
	"$zig" cc $cflags -c "$src" -o "$objdir/${obj%.*}.o"
done

# --discard-locals drops the .L0 labels cmd/link puts on every auipc for its
# relocations: they are typed as functions, and a profiler (ziskemu -S) takes
# each for one, cutting the real functions in pieces.
"$zig" ld.lld -static --no-relax --discard-locals -T "$here/zisk.ld" -o "$out" \
	"$objdir/crt0.o" "$@" "$objdir/switch.o" "$objdir/${libc%.*}.o"
