// Copyright 2016 The go-ethereum Authors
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
// +build none

/*
The ci command is called from Continuous Integration scripts.

Usage: go run build/ci.go <command> <command flags/arguments>

Available commands are:

	lint           -- runs certain pre-selected linters
	check_generate -- verifies that 'go generate' and 'go mod tidy' do not produce changes
	check_baddeps  -- verifies that certain dependencies are avoided

	install    [ -arch architecture ] [ -cc compiler ] [ packages... ] -- builds packages and executables
	test       [ -coverage ] [ packages... ]                           -- runs the tests

	keeper     [ -dlgo ] [ -cachedir dir ]
	keeper-archive [ -signer key-envvar ] [ -signify key-envvar ] [ -upload dest ]

	archive    [ -arch architecture ] [ -type zip|tar ] [ -signer key-envvar ] [ -signify key-envvar ] [ -upload dest ] -- archives build artifacts
	importkeys                                                                                  -- imports signing keys from env
	debsrc     [ -signer key-id ] [ -upload dest ]                                              -- creates a debian source package
	rpmsrc     [ -packager name ] [ -upload copr-project ]                                      -- creates a source RPM for Fedora
	nsis                                                                                        -- creates a Windows NSIS installer
	purge      [ -store blobstore ] [ -days threshold ]                                         -- purges old archives from the blobstore

For all commands, -n prevents execution of external programs (dry run mode).
*/
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto/signify"
	"github.com/ethereum/go-ethereum/internal/build"
	"github.com/ethereum/go-ethereum/internal/cp"
	"github.com/ethereum/go-ethereum/internal/download"
	"github.com/ethereum/go-ethereum/internal/version"
)

var (
	goModules = []string{
		".",
		"./cmd/keeper",
	}

	// Files that end up in the geth-alltools*.zip archive (and the NSIS installer
	// dev-tools section). Order matches the historical layout produced by ci.go.
	allToolsBinaries = []string{"abigen", "evm", "geth", "rlpdump"}

	// Keeper build targets with their configurations
	keeperTargets = []struct {
		Name     string
		GOOS     string
		GOARCH   string
		CC       string
		Tags     string
		Toolexec string   // go build -toolexec program, relative to cmd/keeper
		Flags    []string // additional go build flags
		Zig      bool     // whether the build uses zig, passed in $ZIG
		Compiler string   // program that builds the Go compiler of the build, passed in $ZISK_COMPILE; relative to cmd/keeper
		// Files of the Go tree to build with a replacement (go build -overlay).
		Overlay []overlayFile
		Env     map[string]string
	}{
		{
			Name:   "ziren",
			GOOS:   "linux",
			GOARCH: "mipsle",
			// enable when cgo works
			// CC:     "mipsel-linux-gnu-gcc",
			Tags: "ziren,zkvm",
			Env:  map[string]string{"GOMIPS": "softfloat", "CGO_ENABLED": "0"},
		},
		{
			Name:   "womir",
			GOOS:   "wasip1",
			GOARCH: "wasm",
			Tags:   "womir,zkvm",
		},
		{
			Name:   "zisk",
			GOOS:   "wasip1",
			GOARCH: "wasm",
			Tags:   "zisk,zkvm",
			// No floating-point instruction: ZisK only takes a module that
			// has one when built with its float library, which it is not by
			// default. The compiler calls the runtime's soft-float routines
			// instead, and math does not use its assembly.
			Flags: []string{"-gcflags=all=-d=softfloat"},
			Overlay: []overlayFile{
				{"src/math/floor_asm.go", "_overlay/math_floor_asm.go", "8f537d2f130c98357554f7b7aca14c5dfa89614e76c8a10cfdf0bdfba8056afd"},
				// memequal and the hash of byte keys a word at a time.
				{"src/internal/bytealg/equal_wasm.s", "_overlay/equal_wasm.s", "8a787f06c90247e22e998f3f84a5f5fd1ce4ce45f592abffa4481474d7a807c2"},
				{"src/internal/runtime/maps/runtime_hash32.go", "_overlay/runtime_hash32.go", "a3fa2f06f19c5307cd110f507bc19aa8eb7674c7aee8cdb55bf0824c9bee0650"},
				// An allocator that never frees, atomic operations that are
				// inlined, and memmove without locals: see _overlay/gen.go.
				{"src/runtime/malloc.go", "_overlay/runtime_malloc.go", "69e2dc64c34699e7fb8dcaae3eafd396834f42755ef3ad0b1e287ae43198bcea"},
				{"src/internal/runtime/atomic/atomic_wasm.go", "_overlay/atomic_wasm.go", "6a8b09d287d9e093c71f1ff8379d9d408b3f2fa190468d219b1e509a73d924f4"},
				{"src/sync/atomic/doc.go", "_overlay/sync_atomic_doc.go", "e558512a6b1e65679c5fb7576927785391bbf3ff23685f9c35ab60fa609eda6c"},
				{"src/sync/atomic/doc_64.go", "_overlay/sync_atomic_doc_64.go", "0434f660a650bc6a1eaf9b8c48205ed0ce8c18b53001e949dde7662d04bde9ea"},
				{"src/sync/atomic/asm.s", "_overlay/sync_atomic_asm.s", "0d82e9b2a1e68008568b03a6eda89769a33d141beac22d20124e89e951d452d4"},
				{"src/runtime/memmove_wasm.s", "_overlay/memmove_wasm.s", "1f5cc91a77bc47b2d7bafab90df1ab24e950d1315e1e14243f2d23ab1a726bac"},
				// A big-endian word in one load, reversed.
				{"src/encoding/binary/binary.go", "_overlay/encoding_binary.go", "fc4fab16ee184c5eaafb75c2e2b8728c9dd04228f96ec8d394c9d3110f9c91df"},
				{"src/internal/byteorder/byteorder.go", "_overlay/internal_byteorder.go", "c31dade373ba9a6970fdec0943cdf95b2a8ae1f0e057fdd581e50165aca26fbb"},
				// SHA-256 on ZisK's precompile, whatever package hashes.
				{"src/crypto/internal/fips140/sha256/sha256block_noasm.go", "_overlay/sha256block_wasm.go", "b481697aa528de27d61b405f4cdc5f5ab262c0a64d291a6d8e17ecf2e6f0793d"},
			},
			// The allocator of the overlay is mallocgc: the compiler is not
			// to call the size-specialized ones.
			Env: map[string]string{"GOEXPERIMENT": "nosizespecializedmalloc"},
		},
		{
			Name:   "wasm-js",
			GOOS:   "js",
			GOARCH: "wasm",
			Tags:   "zkvm",
		},
		{
			Name:   "wasm-wasi",
			GOOS:   "wasip1",
			GOARCH: "wasm",
			Tags:   "zkvm",
		},
		{
			// The zisk target as a RISC-V program instead of a wasm module. ZisK
			// has no operating system: the program is linked against a libc for
			// the zkvm instead of OpenBSD's, built and linked with zig. See
			// cmd/keeper/zisk.
			Name:     "zisk-riscv64",
			GOOS:     "openbsd",
			GOARCH:   "riscv64",
			Tags:     "zisk,zkvm",
			Toolexec: "zisk/toolexec.sh",
			// The riscv64 compiler copies an address or a hash a byte at a
			// time, as an unaligned load may trap. Not on ZisK. And it does
			// an atomic operation with the instructions of the A extension,
			// which a guest, having one thread, has no use for.
			Compiler: "zisk/gocompile.sh",
			// ZisK does not decode compressed instructions by default, and Go
			// emits them since 1.26. Nor does it decode floating-point ones
			// without its float library: the compiler calls the runtime's
			// soft-float routines instead (softfloat), and the assembly of the
			// Go tree that has such instructions is replaced below.
			Flags: []string{"-gcflags=all=-d=compressinstructions=0,softfloat", "-asmflags=all=-d=compressinstructions=0"},
			Zig:   true,
			Overlay: []overlayFile{
				// The runtime's memmove on ZisK's instruction for it.
				{"src/runtime/memmove_riscv64.s", "zisk/memmove_riscv64.s", "a40d9599366924f1973daf98a434f1ce95e7a7b5a2507fab6d7cb6d7ca19ab70"},
				// memequal and the hash of byte keys a word at a time, whatever
				// the alignment.
				{"src/internal/bytealg/equal_riscv64.s", "_overlay/equal_riscv64.s", "888d820d7354636c77fb1664ac31411c513131d9f525e6fbecf71128f1faeb91"},
				{"src/internal/runtime/maps/runtime_alg.go", "_overlay/runtime_alg.go", "67587da3e7b8800883b3db62e51e860e9476cb75ca07888a2e3bf752a95c9209"},
				// Soft float. No argument is passed in a floating-point
				// register, which reflect and the runtime must know as the
				// compiler does; the runtime's assembly does not save those
				// registers; math does not use its assembly.
				{"src/internal/abi/abi_riscv64.go", "_overlay/abi_riscv64.go", "a78754f8bc530de03d91d47ab8b452a2b7a16cf5c0333fb4f170adcd3254caaa"},
				{"src/runtime/asm_riscv64.s", "_overlay/runtime_asm_riscv64.s", "7316afb635132afd99f898e5efbffd9ebb1a6f1547b6566b528eefa05eb329c8"},
				{"src/runtime/preempt_riscv64.s", "_overlay/runtime_preempt_riscv64.s", "b686ea77290e2504a71ab9775d43a87ff3d5c5a8481b520b448bf5f9829680df"},
				{"src/runtime/sys_openbsd_riscv64.s", "_overlay/runtime_sys_openbsd_riscv64.s", "f6268c2f583e74e4068968432fa17f04363770edff72598d367749a79b4a2f0b"},
				{"src/reflect/float32reg_riscv64.s", "_overlay/reflect_float32reg_riscv64.s", "938f2f00c78375993ece641b9ac1992838bb1b3e1b3ef1a9cdf24f5d993031a3"},
				{"src/math/floor_asm.go", "_overlay/math_floor_asm.go", "8f537d2f130c98357554f7b7aca14c5dfa89614e76c8a10cfdf0bdfba8056afd"},
				{"src/math/dim_asm.go", "_overlay/math_dim_asm.go", "15b346a46f5926bb90b54de6c6c3de73c55b4ad462ab69ed168f23ae1c1470f0"},
				{"src/math/exp_asm.go", "_overlay/math_exp_asm.go", "d875febc7bf7e17cdcfc7ddf2174fb705a6411bfa11706a8f36a7591a56665b5"},
				{"src/math/exp2_asm.go", "_overlay/math_exp2_asm.go", "9c390b720152b2aef8b91fb7f1eaf0a9d50d2f27abd0e85ee6b1d9a69d7e2607"},
				// Atomic operations without the instructions of the A extension
				// and without FENCE, as the compiler above does its own.
				{"src/internal/runtime/atomic/atomic_riscv64.s", "_overlay/atomic_riscv64.s", "3721897326d4068047ceff15309c0c0cf683074ab5659c2cc0d440b6afeb6646"},
				{"src/runtime/atomic_riscv64.s", "_overlay/runtime_atomic_riscv64.s", "eaa8246a2685a43c5068e81b59f4effb8767da1a67a2b88c9968034cb6aba6ed"},
				// An allocator that never frees: see _overlay/gen.go.
				{"src/runtime/malloc.go", "_overlay/runtime_malloc.go", "69e2dc64c34699e7fb8dcaae3eafd396834f42755ef3ad0b1e287ae43198bcea"},
				// A word in one load or store, which the compiler does a
				// byte at a time on riscv64.
				{"src/encoding/binary/binary.go", "_overlay/encoding_binary.go", "fc4fab16ee184c5eaafb75c2e2b8728c9dd04228f96ec8d394c9d3110f9c91df"},
				{"src/internal/byteorder/byteorder.go", "_overlay/internal_byteorder.go", "c31dade373ba9a6970fdec0943cdf95b2a8ae1f0e057fdd581e50165aca26fbb"},
				// SHA-256 on ZisK's precompile, whatever package hashes.
				{"src/crypto/internal/fips140/sha256/sha256block_riscv64.s", "_overlay/sha256block_riscv64.s", "5b2d828f24ef41d7de1da4d6debdacaf5f30711d490199e815172851588f58e7"},
			},
			// rva22u64 lets the compiler use the Zba, Zbb and Zbs extensions,
			// which ZisK decodes. ZISK_FLOAT=soft makes the libc's context
			// switch leave the floating-point registers alone. The allocator
			// of the overlay is mallocgc: the compiler is not to call the
			// size-specialized ones.
			Env: map[string]string{"CGO_ENABLED": "0", "GORISCV64": "rva22u64", "ZISK_FLOAT": "soft", "GOEXPERIMENT": "nosizespecializedmalloc"},
		},
		{
			Name: "example",
			Tags: "example",
		},
	}

	// A distro package is created for all executables listed here.
	distroExecutables = []distroExecutable{
		{
			BinaryName:  "abigen",
			Description: "Source code generator to convert Ethereum contract definitions into easy to use, compile-time type-safe Go packages.",
		},
		{
			BinaryName:  "evm",
			Description: "Developer utility version of the EVM (Ethereum Virtual Machine) that is capable of running bytecode snippets within a configurable environment and execution mode.",
		},
		{
			BinaryName:  "geth",
			Description: "Ethereum CLI client.",
		},
		{
			BinaryName:  "rlpdump",
			Description: "Developer utility tool that prints RLP structures.",
		},
	}

	// The metapackage produced for every packaging format we support.
	ethereumPackage = distroPackage{
		Name:        "ethereum",
		Version:     version.Semantic,
		Executables: distroExecutables,
	}

	// Debian meta packages to build and push to Ubuntu PPA
	debPackages = []distroPackage{
		ethereumPackage,
	}

	// RPM meta packages to build and push to Fedora COPR
	rpmPackages = []distroPackage{
		ethereumPackage,
	}

	// Distros for which packages are created
	debDistros = []string{
		"xenial",   // 16.04, EOL: 04/2026
		"bionic",   // 18.04, EOL: 04/2028
		"focal",    // 20.04, EOL: 04/2030
		"jammy",    // 22.04, EOL: 04/2032
		"noble",    // 24.04, EOL: 04/2034
		"resolute", // 26.04, EOL: 04/2036
	}

	// COPR chroots the source RPM is built for. The builder Go is shipped in the
	// source package, so the only requirement on a chroot is a Go able to
	// bootstrap it; releases are dropped from this list once COPR retires them.
	fedoraChroots = []string{
		"fedora-43-x86_64",
		"fedora-43-aarch64",
		"fedora-43-riscv64",
		"fedora-44-x86_64",
		"fedora-44-aarch64",
		"fedora-44-riscv64",
		"fedora-45-x86_64",
		"fedora-45-aarch64",
		"fedora-45-riscv64",
		"fedora-rawhide-x86_64",
		"fedora-rawhide-aarch64",
		"fedora-rawhide-riscv64",
	}

	// This is where the tests should be unpacked.
	executionSpecTestsDir = "tests/spec-tests"
)

var GOBIN, _ = filepath.Abs(filepath.Join("build", "bin"))

// executablePath returns the path to a built binary in GOBIN, applying the
// platform-specific extension for the given target OS.
func executablePath(name, targetOS string) string {
	if targetOS == "windows" {
		name += ".exe"
	}
	return filepath.Join(GOBIN, name)
}

// gethArchiveFiles returns the file list for the geth-{platform}-{ver}.zip
// archive, with binary paths resolved for the target OS.
func gethArchiveFiles(targetOS string) []string {
	return []string{
		"COPYING",
		executablePath("geth", targetOS),
	}
}

// allToolsArchiveFiles returns the file list for the
// geth-alltools-{platform}-{ver}.zip archive, with binary paths resolved for
// the target OS.
func allToolsArchiveFiles(targetOS string) []string {
	files := []string{"COPYING"}
	for _, name := range allToolsBinaries {
		files = append(files, executablePath(name, targetOS))
	}
	return files
}

func main() {
	log.SetFlags(log.Lshortfile)

	if !common.FileExist(filepath.Join("build", "ci.go")) {
		log.Fatal("this script must be run from the root of the repository")
	}
	if len(os.Args) < 2 {
		log.Fatal("need subcommand as first argument")
	}
	switch os.Args[1] {
	case "install":
		doInstall(os.Args[2:])
	case "test":
		doTest(os.Args[2:])
	case "lint":
		doLint(os.Args[2:])
	case "check_generate":
		doCheckGenerate()
	case "check_baddeps":
		doCheckBadDeps()
	case "archive":
		doArchive(os.Args[2:])
	case "dockerx":
		doDockerBuildx(os.Args[2:])
	case "debsrc":
		doDebianSource(os.Args[2:])
	case "rpmsrc":
		doRPMSource(os.Args[2:])
	case "nsis":
		doWindowsInstaller(os.Args[2:])
	case "purge":
		doPurge(os.Args[2:])
	case "sanitycheck":
		doSanityCheck()
	case "keeper":
		doInstallKeeper(os.Args[2:])
	case "keeper-archive":
		doKeeperArchive(os.Args[2:])
	default:
		log.Fatal("unknown command ", os.Args[1])
	}
}

// Compiling

func doInstall(cmdline []string) {
	var (
		dlgo       = flag.Bool("dlgo", false, "Download Go and build with it")
		targetOS   = flag.String("os", runtime.GOOS, "Target OS to cross build for")
		arch       = flag.String("arch", "", "Architecture to cross build for")
		cc         = flag.String("cc", "", "C compiler to cross build with")
		staticlink = flag.Bool("static", false, "Create statically-linked executable")
	)
	flag.CommandLine.Parse(cmdline)
	env := build.Env()

	// Configure the toolchain.
	tc := build.GoToolchain{GOOS: *targetOS, GOARCH: *arch, CC: *cc}
	if *dlgo {
		csdb := download.MustLoadChecksums("build/checksums.txt")
		tc.Root = build.DownloadGo(csdb)
	}
	// Disable CLI markdown doc generation in release builds.
	buildTags := []string{"urfave_cli_no_docs"}

	// Enable linking the CKZG library since we can make it work with additional flags.
	if env.UbuntuVersion != "trusty" {
		buildTags = append(buildTags, "ckzg")
	}

	// Configure the build.
	gobuild := tc.Go("build", buildFlags(env, *staticlink, buildTags, *targetOS)...)

	// Show packages during build.
	gobuild.Args = append(gobuild.Args, "-v")

	// Now we choose what we're even building.
	// Default: collect all 'main' packages in cmd/ and build those.
	packages := flag.Args()
	if len(packages) == 0 {
		packages = build.FindMainPackages(&tc, "./cmd/...")
	}

	// Do the build!
	for _, pkg := range packages {
		args := slices.Clone(gobuild.Args)
		args = append(args, "-o", executablePath(path.Base(pkg), *targetOS))
		args = append(args, pkg)
		build.MustRun(&exec.Cmd{Path: gobuild.Path, Args: args, Env: gobuild.Env})
	}
}

// doInstallKeeper builds keeper binaries for all supported targets.
func doInstallKeeper(cmdline []string) {
	var (
		dlgo     = flag.Bool("dlgo", false, "Download Go and build with it")
		cachedir = flag.String("cachedir", "./build/cache", "directory for caching downloads")
	)

	flag.CommandLine.Parse(cmdline)
	env := build.Env()

	// Configure the toolchain.
	tc := build.GoToolchain{}
	if *dlgo {
		csdb := download.MustLoadChecksums("build/checksums.txt")
		tc.Root = build.DownloadGo(csdb)
	}

	var zig string // downloaded on first use
	for _, target := range keeperTargets {
		log.Printf("Building keeper-%s", target.Name)

		// Configure the build.
		tc.GOARCH = target.GOARCH
		tc.GOOS = target.GOOS
		tc.CC = target.CC
		// An empty GOOS means "build for the host OS"; thread that through to
		// buildFlags so platform-specific linker flags are picked correctly.
		targetOS := target.GOOS
		if targetOS == "" {
			targetOS = runtime.GOOS
		}
		gobuild := tc.Go("build", buildFlags(env, true, []string{target.Tags}, targetOS)...)
		gobuild.Dir = "./cmd/keeper"
		gobuild.Args = append(gobuild.Args, "-v")
		if target.Toolexec != "" {
			toolexec, err := filepath.Abs(filepath.Join(gobuild.Dir, target.Toolexec))
			if err != nil {
				log.Fatal(err)
			}
			gobuild.Args = append(gobuild.Args, "-toolexec", toolexec)
		}
		gobuild.Args = append(gobuild.Args, target.Flags...)
		if target.Zig {
			if zig == "" {
				zig = downloadZig(*cachedir)
			}
			gobuild.Env = append(gobuild.Env, "ZIG="+zig)
		}
		if target.Compiler != "" {
			// The compiler is built by the toolchain of the build, for the host.
			cmd := exec.Command(filepath.Join(gobuild.Dir, target.Compiler))
			cmd.Env = append(os.Environ(), "GO="+gobuild.Path)
			cmd.Stderr = os.Stderr
			compiler, err := cmd.Output()
			if err != nil {
				log.Fatalf("%s: %v", target.Compiler, err)
			}
			gobuild.Env = append(gobuild.Env, "ZISK_COMPILE="+strings.TrimSpace(string(compiler)))
		}
		var overlay string
		if len(target.Overlay) > 0 {
			overlay = writeOverlay(tc.Root, gobuild.Dir, target.Overlay)
			gobuild.Args = append(gobuild.Args, "-overlay", overlay)
		}

		for key, value := range target.Env {
			gobuild.Env = append(gobuild.Env, key+"="+value)
		}
		outputName := fmt.Sprintf("keeper-%s", target.Name)

		args := slices.Clone(gobuild.Args)
		args = append(args, "-o", executablePath(outputName, targetOS))
		args = append(args, ".")
		build.MustRun(&exec.Cmd{Path: gobuild.Path, Args: args, Env: gobuild.Env, Dir: gobuild.Dir})
		if overlay != "" {
			os.Remove(overlay)
		}
	}
}

// overlayFile is a file of the Go tree that a keeper target builds with a
// replacement.
type overlayFile struct {
	std      string // path of the file, relative to GOROOT
	file     string // path of its replacement, relative to cmd/keeper
	original string // SHA-256 of the file the replacement was made from
}

// writeOverlay writes a go build -overlay file that replaces files of the Go
// tree at goroot with files of dir, and returns its path. A replacement is the
// whole file, so it is only good for the file it was made from: when the
// toolchain has another, the build takes the toolchain's.
func writeOverlay(goroot, dir string, files []overlayFile) string {
	replace := make(map[string]string)
	for _, f := range files {
		std := filepath.Join(goroot, f.std)
		if content, err := os.ReadFile(std); err != nil {
			log.Printf("overlay: %s is not in this toolchain, not replaced", f.std)
			continue
		} else if sum := sha256.Sum256(content); hex.EncodeToString(sum[:]) != f.original {
			log.Printf("overlay: %s is not the file %s was made from, not replaced", f.std, f.file)
			continue
		}
		abs, err := filepath.Abs(filepath.Join(dir, f.file))
		if err != nil {
			log.Fatal(err)
		}
		replace[std] = abs
	}
	data, err := json.Marshal(map[string]any{"Replace": replace})
	if err != nil {
		log.Fatal(err)
	}
	f, err := os.CreateTemp("", "keeper-overlay-*.json")
	if err != nil {
		log.Fatal(err)
	}
	defer f.Close()
	if _, err := f.Write(data); err != nil {
		log.Fatal(err)
	}
	return f.Name()
}

// downloadZig downloads and unpacks zig, used as C compiler and linker by some
// keeper targets. It returns the absolute path of the zig executable.
func downloadZig(cachedir string) string {
	csdb := download.MustLoadChecksums("build/checksums.txt")
	version, err := csdb.FindVersion("zig")
	if err != nil {
		log.Fatal(err)
	}
	arch := map[string]string{"amd64": "x86_64", "arm64": "aarch64", "riscv64": "riscv64"}[runtime.GOARCH]
	osname := map[string]string{"linux": "linux", "darwin": "macos", "freebsd": "freebsd"}[runtime.GOOS]
	if arch == "" || osname == "" {
		log.Fatalf("no zig release for %s/%s", runtime.GOOS, runtime.GOARCH)
	}
	base := fmt.Sprintf("zig-%s-%s-%s", arch, osname, version)
	archivePath := filepath.Join(cachedir, base+".tar.xz")
	if err := csdb.DownloadFileFromKnownURL(archivePath); err != nil {
		log.Fatal(err)
	}
	// build.ExtractArchive does not handle xz, the only format zig is
	// released in for these platforms.
	build.MustRunCommand("tar", "-xJf", archivePath, "-C", cachedir)
	zig, err := filepath.Abs(filepath.Join(cachedir, base, "zig"))
	if err != nil {
		log.Fatal(err)
	}
	return zig
}

// buildFlags returns the go tool flags for building. targetOS is the OS we
// are producing binaries for.
func buildFlags(env build.Environment, staticLinking bool, buildTags []string, targetOS string) (flags []string) {
	var ld []string
	// See https://github.com/golang/go/issues/33772#issuecomment-528176001
	// We need to set --buildid to the linker here, and also pass --build-id to the
	// cgo-linker further down.
	ld = append(ld, "--buildid=none")
	if env.Commit != "" {
		ld = append(ld, "-X", "github.com/ethereum/go-ethereum/internal/version.gitCommit="+env.Commit)
		ld = append(ld, "-X", "github.com/ethereum/go-ethereum/internal/version.gitDate="+env.Date)
	}
	// Strip DWARF on darwin. This used to be required for certain things,
	// and there is no downside to this, so we just keep doing it.
	if targetOS == "darwin" {
		ld = append(ld, "-s")
	}
	if targetOS == "linux" {
		// Enforce the stacksize to 8M, which is the case on most platforms apart from
		// alpine Linux.
		// See https://sourceware.org/binutils/docs-2.23.1/ld/Options.html#Options
		// regarding the options --build-id=none and --strip-all. It is needed for
		// reproducible builds; removing references to temporary files in C-land, and
		// making build-id reproducibly absent.
		extld := []string{"-Wl,-z,stack-size=0x800000,--build-id=none,--strip-all"}
		if staticLinking {
			extld = append(extld, "-static")
			// Under static linking, use of certain glibc features must be
			// disabled to avoid shared library dependencies.
			buildTags = append(buildTags, "osusergo", "netgo")
		}
		ld = append(ld, "-extldflags", "'"+strings.Join(extld, " ")+"'")
	}
	// TODO(gballet): revisit after the input api has been defined
	if runtime.GOARCH == "wasm" {
		ld = append(ld, "-gcflags=all=-d=softfloat")
	}
	if len(ld) > 0 {
		flags = append(flags, "-ldflags", strings.Join(ld, " "))
	}
	if len(buildTags) > 0 {
		flags = append(flags, "-tags", strings.Join(buildTags, ","))
	}
	// We use -trimpath to avoid leaking local paths into the built executables.
	flags = append(flags, "-trimpath")
	return flags
}

// Running The Tests
//
// "tests" also includes static analysis tools such as vet.

func doTest(cmdline []string) {
	var (
		dlgo     = flag.Bool("dlgo", false, "Download Go and build with it")
		arch     = flag.String("arch", "", "Run tests for given architecture")
		cc       = flag.String("cc", "", "Sets C compiler binary")
		coverage = flag.Bool("coverage", false, "Whether to record code coverage")
		verbose  = flag.Bool("v", false, "Whether to log verbosely")
		race     = flag.Bool("race", false, "Execute the race detector")
		short    = flag.Bool("short", false, "Pass the 'short'-flag to go test")
		cachedir = flag.String("cachedir", "./build/cache", "directory for caching downloads")
		threads  = flag.Int("p", 1, "Number of CPU threads to use for testing")
	)
	flag.CommandLine.Parse(cmdline)

	// Load checksums file (needed for both spec tests and dlgo)
	csdb := download.MustLoadChecksums("build/checksums.txt")

	// Get test fixtures.
	if !*short {
		downloadSpecTestFixtures(csdb, *cachedir)
	}

	// Configure the toolchain.
	tc := build.GoToolchain{GOARCH: *arch, CC: *cc}
	if *dlgo {
		tc.Root = build.DownloadGo(csdb)
	}

	gotest := tc.Go("test")

	// CI needs a bit more time for the statetests (default 45m).
	gotest.Args = append(gotest.Args, "-timeout=45m")

	// Enable CKZG backend in CI.
	gotest.Args = append(gotest.Args, "-tags=ckzg")

	// Enable integration-tests
	gotest.Args = append(gotest.Args, "-tags=integrationtests")

	// Test a single package at a time. CI builders are slow
	// and some tests run into timeouts under load.
	gotest.Args = append(gotest.Args, "-p", fmt.Sprintf("%d", *threads))
	if *coverage {
		gotest.Args = append(gotest.Args, "-covermode=atomic", "-cover")
	}
	if *verbose {
		gotest.Args = append(gotest.Args, "-v")
	}
	if *race {
		gotest.Args = append(gotest.Args, "-race")
	}
	if *short {
		gotest.Args = append(gotest.Args, "-short")
	}

	packages := flag.CommandLine.Args()
	if len(packages) > 0 {
		gotest.Args = append(gotest.Args, packages...)
		build.MustRun(gotest)
		return
	}

	// No packages specified, run all tests for all modules.
	gotest.Args = append(gotest.Args, "./...")
	for _, mod := range goModules {
		test := *gotest
		test.Dir = mod
		build.MustRun(&test)
	}
}

// downloadSpecTestFixtures downloads and extracts the execution-spec-tests fixtures.
func downloadSpecTestFixtures(csdb *download.ChecksumDB, cachedir string) string {
	ext := ".tar.gz"
	base := "fixtures"
	archivePath := filepath.Join(cachedir, base+ext)
	if err := csdb.DownloadFileFromKnownURL(archivePath); err != nil {
		log.Fatal(err)
	}
	if err := build.ExtractArchive(archivePath, executionSpecTestsDir); err != nil {
		log.Fatal(err)
	}
	return filepath.Join(cachedir, base)
}

// doCheckGenerate ensures that re-generating generated files does not cause
// any mutations in the source file tree.
func doCheckGenerate() {
	var (
		cachedir = flag.String("cachedir", "./build/cache", "directory for caching binaries.")
		tc       = new(build.GoToolchain)
	)

	// Run any go generate steps we might be missing
	var (
		protocPath      = downloadProtoc(*cachedir)
		protocGenGoPath = downloadProtocGenGo(*cachedir)
	)
	pathList := []string{filepath.Join(protocPath, "bin"), protocGenGoPath, os.Getenv("PATH")}

	excludes := []string{"tests/testdata", "build/cache", ".git"}
	for i := range excludes {
		excludes[i] = filepath.FromSlash(excludes[i])
	}

	for _, mod := range goModules {
		// Compute the origin hashes of all the files
		hashes, err := build.HashFolder(mod, excludes)
		if err != nil {
			log.Fatal("Error computing hashes", "err", err)
		}

		c := tc.Go("generate", "./...")
		c.Env = append(c.Env, "PATH="+strings.Join(pathList, string(os.PathListSeparator)))
		c.Dir = mod
		build.MustRun(c)
		// Check if generate file hashes have changed
		generated, err := build.HashFolder(mod, excludes)
		if err != nil {
			log.Fatalf("Error re-computing hashes: %v", err)
		}
		updates := build.DiffHashes(hashes, generated)
		for _, file := range updates {
			log.Printf("File changed: %s", file)
		}
		if len(updates) != 0 {
			log.Fatal("One or more generated files were updated by running 'go generate ./...'")
		}
	}
	fmt.Println("No stale files detected.")

	// Run go mod tidy check.
	for _, mod := range goModules {
		tidy := tc.Go("mod", "tidy", "-diff")
		tidy.Dir = mod
		build.MustRun(tidy)
	}
	fmt.Println("No untidy module files detected.")
}

// doCheckBadDeps verifies whether certain unintended dependencies between some
// packages leak into the codebase due to a refactor. This is not an exhaustive
// list, rather something we build up over time at sensitive places.
func doCheckBadDeps() {
	baddeps := [][2]string{
		// Rawdb tends to be a dumping ground for db utils, sometimes leaking the db itself
		{"github.com/ethereum/go-ethereum/core/rawdb", "github.com/ethereum/go-ethereum/ethdb/leveldb"},
		{"github.com/ethereum/go-ethereum/core/rawdb", "github.com/ethereum/go-ethereum/ethdb/pebbledb"},
	}
	tc := new(build.GoToolchain)

	var failed bool
	for _, rule := range baddeps {
		out, err := tc.Go("list", "-deps", rule[0]).CombinedOutput()
		if err != nil {
			log.Fatalf("Failed to list '%s' dependencies: %v", rule[0], err)
		}
		for _, line := range strings.Split(string(out), "\n") {
			if strings.TrimSpace(line) == rule[1] {
				log.Printf("Found bad dependency '%s' -> '%s'", rule[0], rule[1])
				failed = true
			}
		}
	}
	if failed {
		log.Fatalf("Bad dependencies detected.")
	}
	fmt.Println("No bad dependencies detected.")
}

// doLint runs golangci-lint on requested packages.
func doLint(cmdline []string) {
	var (
		cachedir = flag.String("cachedir", "./build/cache", "directory for caching golangci-lint binary.")
	)
	flag.CommandLine.Parse(cmdline)

	linter := downloadLinter(*cachedir)
	linter, err := filepath.Abs(linter)
	if err != nil {
		log.Fatal(err)
	}
	config, err := filepath.Abs(".golangci.yml")
	if err != nil {
		log.Fatal(err)
	}

	lflags := []string{"run", "--config", config}
	packages := flag.CommandLine.Args()
	if len(packages) > 0 {
		build.MustRunCommandWithOutput(linter, append(lflags, packages...)...)
	} else {
		// Run for all modules in workspace.
		for _, mod := range goModules {
			args := append(lflags, "./...")
			lintcmd := exec.Command(linter, args...)
			lintcmd.Dir = mod
			build.MustRunWithOutput(lintcmd)
		}
	}
	fmt.Println("You have achieved perfection.")
}

// downloadLinter downloads and unpacks golangci-lint.
func downloadLinter(cachedir string) string {
	csdb := download.MustLoadChecksums("build/checksums.txt")
	version, err := csdb.FindVersion("golangci")
	if err != nil {
		log.Fatal(err)
	}
	arch := runtime.GOARCH
	ext := ".tar.gz"
	if runtime.GOOS == "windows" {
		ext = ".zip"
	}
	if arch == "arm" {
		arch += "v" + os.Getenv("GOARM")
	}
	base := fmt.Sprintf("golangci-lint-%s-%s-%s", version, runtime.GOOS, arch)
	archivePath := filepath.Join(cachedir, base+ext)
	if err := csdb.DownloadFileFromKnownURL(archivePath); err != nil {
		log.Fatal(err)
	}
	if err := build.ExtractArchive(archivePath, cachedir); err != nil {
		log.Fatal(err)
	}
	return filepath.Join(cachedir, base, "golangci-lint")
}

// protocArchiveBaseName returns the name of the protoc archive file for
// the current system, stripped of version and file suffix.
func protocArchiveBaseName() (string, error) {
	switch runtime.GOOS + "-" + runtime.GOARCH {
	case "windows-amd64":
		return "win64", nil
	case "windows-386":
		return "win32", nil
	case "linux-arm64":
		return "linux-aarch_64", nil
	case "linux-386":
		return "linux-x86_32", nil
	case "linux-amd64":
		return "linux-x86_64", nil
	case "darwin-arm64":
		return "osx-aarch_64", nil
	case "darwin-amd64":
		return "osx-x86_64", nil
	default:
		return "", fmt.Errorf("no prebuilt release of protoc available for this system (os: %s, arch: %s)", runtime.GOOS, runtime.GOARCH)
	}
}

// downloadProtocGenGo downloads protoc-gen-go, which is used by protoc
// in the generate command.  It returns the full path of the directory
// containing the 'protoc-gen-go' executable.
func downloadProtocGenGo(cachedir string) string {
	csdb := download.MustLoadChecksums("build/checksums.txt")
	version, err := csdb.FindVersion("protoc-gen-go")
	if err != nil {
		log.Fatal(err)
	}
	baseName := fmt.Sprintf("protoc-gen-go.v%s.%s.%s", version, runtime.GOOS, runtime.GOARCH)
	archiveName := baseName
	if runtime.GOOS == "windows" {
		archiveName += ".zip"
	} else {
		archiveName += ".tar.gz"
	}

	archivePath := path.Join(cachedir, archiveName)
	if err := csdb.DownloadFileFromKnownURL(archivePath); err != nil {
		log.Fatal(err)
	}
	extractDest := filepath.Join(cachedir, baseName)
	if err := build.ExtractArchive(archivePath, extractDest); err != nil {
		log.Fatal(err)
	}
	extractDest, err = filepath.Abs(extractDest)
	if err != nil {
		log.Fatal("error resolving absolute path for protoc", "err", err)
	}
	return extractDest
}

// downloadProtoc downloads the prebuilt protoc binary used to lint generated
// files as a CI step.  It returns the full path to the directory containing
// the protoc executable.
func downloadProtoc(cachedir string) string {
	csdb := download.MustLoadChecksums("build/checksums.txt")
	version, err := csdb.FindVersion("protoc")
	if err != nil {
		log.Fatal(err)
	}
	baseName, err := protocArchiveBaseName()
	if err != nil {
		log.Fatal(err)
	}

	fileName := fmt.Sprintf("protoc-%s-%s", version, baseName)
	archiveFileName := fileName + ".zip"
	archivePath := filepath.Join(cachedir, archiveFileName)
	if err := csdb.DownloadFileFromKnownURL(archivePath); err != nil {
		log.Fatal(err)
	}
	extractDest := filepath.Join(cachedir, fileName)
	if err := build.ExtractArchive(archivePath, extractDest); err != nil {
		log.Fatal(err)
	}
	extractDest, err = filepath.Abs(extractDest)
	if err != nil {
		log.Fatal("error resolving absolute path for protoc", "err", err)
	}
	return extractDest
}

// Release Packaging
func doArchive(cmdline []string) {
	var (
		targetOS = flag.String("os", runtime.GOOS, "Target OS the binaries were built for")
		arch     = flag.String("arch", runtime.GOARCH, "Architecture cross packaging")
		atype    = flag.String("type", "zip", "Type of archive to write (zip|tar)")
		signer   = flag.String("signer", "", `Environment variable holding the signing key (e.g. LINUX_SIGNING_KEY)`)
		signify  = flag.String("signify", "", `Environment variable holding the signify key (e.g. LINUX_SIGNIFY_KEY)`)
		upload   = flag.String("upload", "", `Destination to upload the archives (usually "gethstore/builds")`)
		ext      string
	)
	flag.CommandLine.Parse(cmdline)
	switch *atype {
	case "zip":
		ext = ".zip"
	case "tar":
		ext = ".tar.gz"
	default:
		log.Fatal("unknown archive type: ", atype)
	}

	var (
		env      = build.Env()
		basegeth = archiveBasename(*targetOS, *arch, version.Archive(env.Commit))
		geth     = "geth-" + basegeth + ext
		alltools = "geth-alltools-" + basegeth + ext
	)
	maybeSkipArchive(env)
	if err := build.WriteArchive(geth, gethArchiveFiles(*targetOS)); err != nil {
		log.Fatal(err)
	}
	if err := build.WriteArchive(alltools, allToolsArchiveFiles(*targetOS)); err != nil {
		log.Fatal(err)
	}
	for _, archive := range []string{geth, alltools} {
		if err := archiveUpload(archive, *upload, *signer, *signify); err != nil {
			log.Fatal(err)
		}
	}
}

func doKeeperArchive(cmdline []string) {
	var (
		signer  = flag.String("signer", "", `Environment variable holding the signing key (e.g. LINUX_SIGNING_KEY)`)
		signify = flag.String("signify", "", `Environment variable holding the signify key (e.g. LINUX_SIGNIFY_KEY)`)
		upload  = flag.String("upload", "", `Destination to upload the archives (usually "gethstore/builds")`)
	)
	flag.CommandLine.Parse(cmdline)

	var (
		env    = build.Env()
		vsn    = version.Archive(env.Commit)
		keeper = "keeper-" + vsn + ".tar.gz"
	)
	maybeSkipArchive(env)
	files := []string{"COPYING"}
	for _, target := range keeperTargets {
		targetOS := target.GOOS
		if targetOS == "" {
			targetOS = runtime.GOOS
		}
		files = append(files, executablePath(fmt.Sprintf("keeper-%s", target.Name), targetOS))
	}
	if err := build.WriteArchive(keeper, files); err != nil {
		log.Fatal(err)
	}
	if err := archiveUpload(keeper, *upload, *signer, *signify); err != nil {
		log.Fatal(err)
	}
}

func archiveBasename(targetOS, arch, archiveVersion string) string {
	platform := targetOS + "-" + arch
	if arch == "arm" {
		platform += os.Getenv("GOARM")
	}
	if arch == "android" {
		platform = "android-all"
	}
	if arch == "ios" {
		platform = "ios-all"
	}
	return platform + "-" + archiveVersion
}

func archiveUpload(archive string, blobstore string, signer string, signifyVar string) error {
	// If signing was requested, generate the signature files
	if signer != "" {
		key := getenvBase64(signer)
		if err := build.PGPSignFile(archive, archive+".asc", string(key)); err != nil {
			return err
		}
	}
	if signifyVar != "" {
		key := os.Getenv(signifyVar)
		untrustedComment := "verify with geth-release.pub"
		trustedComment := fmt.Sprintf("%s (%s)", archive, time.Now().UTC().Format(time.RFC1123))
		if err := signify.SignFile(archive, archive+".sig", key, untrustedComment, trustedComment); err != nil {
			return err
		}
	}
	// If uploading to Azure was requested, push the archive possibly with its signature
	if blobstore != "" {
		auth := build.AzureBlobstoreConfig{
			Account:   strings.Split(blobstore, "/")[0],
			Token:     os.Getenv("AZURE_BLOBSTORE_TOKEN"),
			Container: strings.SplitN(blobstore, "/", 2)[1],
		}
		if err := build.AzureBlobstoreUpload(archive, filepath.Base(archive), auth); err != nil {
			return err
		}
		if signer != "" {
			if err := build.AzureBlobstoreUpload(archive+".asc", filepath.Base(archive+".asc"), auth); err != nil {
				return err
			}
		}
		if signifyVar != "" {
			if err := build.AzureBlobstoreUpload(archive+".sig", filepath.Base(archive+".sig"), auth); err != nil {
				return err
			}
		}
	}
	return nil
}

// skips archiving for some build configurations.
func maybeSkipArchive(env build.Environment) {
	if env.IsPullRequest {
		log.Printf("skipping archive creation because this is a PR build")
		os.Exit(0)
	}
	if env.Branch != "master" && !strings.HasPrefix(env.Tag, "v1.") {
		log.Printf("skipping archive creation because branch %q, tag %q is not on the inclusion list", env.Branch, env.Tag)
		os.Exit(0)
	}
}

// Builds the docker images and optionally uploads them to Docker Hub.
func doDockerBuildx(cmdline []string) {
	var (
		platform = flag.String("platform", "", `Push a multi-arch docker image for the specified architectures (usually "linux/amd64,linux/arm64")`)
		hubImage = flag.String("hub", "ethereum/client-go", `Where to upload the docker image`)
		upload   = flag.Bool("upload", false, `Whether to trigger upload`)
	)
	flag.CommandLine.Parse(cmdline)

	// Skip building and pushing docker images for PR builds
	env := build.Env()
	maybeSkipArchive(env)

	// Retrieve the upload credentials and authenticate
	user := getenvBase64("DOCKER_HUB_USERNAME")
	pass := getenvBase64("DOCKER_HUB_PASSWORD")

	if len(user) > 0 && len(pass) > 0 {
		auther := exec.Command("docker", "login", "-u", string(user), "--password-stdin")
		auther.Stdin = bytes.NewReader(pass)
		build.MustRun(auther)
	}
	// Retrieve the version infos to build and push to the following paths:
	//  - ethereum/client-go:latest                            - Pushes to the master branch, Geth only
	//  - ethereum/client-go:stable                            - Version tag publish on GitHub, Geth only
	//  - ethereum/client-go:alltools-latest                   - Pushes to the master branch, Geth & tools
	//  - ethereum/client-go:alltools-stable                   - Version tag publish on GitHub, Geth & tools
	//  - ethereum/client-go:release-<major>.<minor>           - Version tag publish on GitHub, Geth only
	//  - ethereum/client-go:alltools-release-<major>.<minor>  - Version tag publish on GitHub, Geth & tools
	//  - ethereum/client-go:v<major>.<minor>.<patch>          - Version tag publish on GitHub, Geth only
	//  - ethereum/client-go:alltools-v<major>.<minor>.<patch> - Version tag publish on GitHub, Geth & tools
	var tags []string

	switch {
	case env.Branch == "master":
		tags = []string{"latest"}
	case strings.HasPrefix(env.Tag, "v1."):
		tags = []string{"stable", fmt.Sprintf("release-%v", version.Family), "v" + version.Semantic}
	}
	// Need to create a mult-arch builder
	check := exec.Command("docker", "buildx", "inspect", "multi-arch-builder")
	if check.Run() != nil {
		build.MustRunCommand("docker", "buildx", "create", "--use", "--name", "multi-arch-builder", "--platform", *platform)
	}

	for _, spec := range []struct {
		file string
		base string
	}{
		{file: "Dockerfile", base: fmt.Sprintf("%s:", *hubImage)},
		{file: "Dockerfile.alltools", base: fmt.Sprintf("%s:alltools-", *hubImage)},
	} {
		for _, tag := range tags { // latest, stable etc
			gethImage := fmt.Sprintf("%s%s", spec.base, tag)
			cmd := exec.Command("docker", "buildx", "build",
				"--build-arg", "COMMIT="+env.Commit,
				"--build-arg", "VERSION="+version.WithMeta,
				"--build-arg", "BUILDNUM="+env.Buildnum,
				"--tag", gethImage,
				"--platform", *platform,
				"--file", spec.file,
			)
			if *upload {
				cmd.Args = append(cmd.Args, "--push")
			}
			cmd.Args = append(cmd.Args, ".")
			build.MustRun(cmd)
		}
	}
}

// Debian Packaging
func doDebianSource(cmdline []string) {
	var (
		cachedir = flag.String("cachedir", "./build/cache", `Filesystem path to cache the downloaded Go bundles at`)
		signer   = flag.String("signer", "", `Signing key name, also used as package author`)
		upload   = flag.String("upload", "", `Where to upload the source package (usually "ethereum/ethereum")`)
		sshUser  = flag.String("sftp-user", "", `Username for SFTP upload (usually "geth-ci")`)
		workdir  = flag.String("workdir", "", `Output directory for packages (uses temp dir if unset)`)
		now      = time.Now()
	)
	flag.CommandLine.Parse(cmdline)
	*workdir = makeWorkdir(*workdir)
	env := build.Env()
	tc := new(build.GoToolchain)
	maybeSkipArchive(env)

	// Import the signing key.
	if key := getenvBase64("PPA_SIGNING_KEY"); len(key) > 0 {
		gpg := exec.Command("gpg", "--import")
		gpg.Stdin = bytes.NewReader(key)
		build.MustRun(gpg)
	}
	// Download and verify the Go source packages.
	var (
		gobootbundles = downloadGoBootstrapSources(*cachedir)
		gobundle      = downloadGoSources(*cachedir)
	)
	// Download all the dependencies needed to build the sources and run the ci script
	srcdepfetch := tc.Go("mod", "download")
	srcdepfetch.Env = append(srcdepfetch.Env, "GOPATH="+filepath.Join(*workdir, "modgopath"))
	build.MustRun(srcdepfetch)

	cidepfetch := tc.Go("run", "./build/ci.go")
	cidepfetch.Env = append(cidepfetch.Env, "GOPATH="+filepath.Join(*workdir, "modgopath"))
	cidepfetch.Run() // Command fails, don't care, we only need the deps to start it

	// Create Debian packages and upload them. Each distro is independent, so a
	// failure in one must not stop the others.
	var failed []string
	for _, pkg := range debPackages {
		for _, distro := range debDistros {
			target := fmt.Sprintf("%s/%s", pkg.Name, distro)
			err := retry(debianBuildAttempts, func(attempt int) error {
				if attempt > 1 {
					log.Printf("Retrying %s (attempt %d/%d)", target, attempt, debianBuildAttempts)
				}
				return buildDebianPackage(*workdir, distro, *signer, *upload, *sshUser, env, now, pkg, gobootbundles, gobundle)
			})
			if err != nil {
				log.Printf("FAILED %s: %v", target, err)
				failed = append(failed, target)
				continue
			}
			log.Printf("Done %s", target)
		}
	}
	if len(failed) > 0 {
		log.Fatalf("%d of %d debian packages failed: %s", len(failed), len(debPackages)*len(debDistros), strings.Join(failed, ", "))
	}
}

// debianBuildAttempts is how many times a single distro's package is built before
// giving up on it.
const debianBuildAttempts = 3

// retry runs fn until it succeeds or the attempts are exhausted, pausing between
// tries. The attempt number is passed in so callers can report progress. The
// error from the last attempt is returned.
func retry(attempts int, fn func(attempt int) error) error {
	var err error
	for i := 1; i <= attempts; i++ {
		if err = fn(i); err == nil {
			return nil
		}
		if i < attempts {
			log.Printf("Attempt %d/%d failed: %v", i, attempts, err)
			time.Sleep(5 * time.Second)
		}
	}
	return fmt.Errorf("all %d attempts failed, last error: %w", attempts, err)
}

// buildDebianPackage stages, builds, signs and uploads the source package for a
// single distro.
func buildDebianPackage(workdir, distro, signer, upload, sshUser string, env build.Environment, now time.Time, pkg distroPackage, gobootbundles []string, gobundle string) error {
	// Prepare the debian package with the go-ethereum sources.
	meta := newDebMetadata(distro, signer, env, now, pkg.Name, pkg.Version, pkg.Executables)
	pkgdir := stageDebianSource(workdir, meta)

	// Add bootstrapper Go source code
	for i, gobootbundle := range gobootbundles {
		if err := build.ExtractArchive(gobootbundle, pkgdir); err != nil {
			return fmt.Errorf("extracting bootstrapper Go sources: %w", err)
		}
		if err := os.Rename(filepath.Join(pkgdir, "go"), filepath.Join(pkgdir, fmt.Sprintf(".goboot-%d", i+1))); err != nil {
			return fmt.Errorf("renaming bootstrapper Go source folder: %w", err)
		}
	}
	// Add builder Go source code
	if err := build.ExtractArchive(gobundle, pkgdir); err != nil {
		return fmt.Errorf("extracting builder Go sources: %w", err)
	}
	if err := os.Rename(filepath.Join(pkgdir, "go"), filepath.Join(pkgdir, ".go")); err != nil {
		return fmt.Errorf("renaming builder Go source folder: %w", err)
	}
	// Add all dependency modules in compressed form
	os.MkdirAll(filepath.Join(pkgdir, ".mod", "cache"), 0755)
	if err := cp.CopyAll(filepath.Join(pkgdir, ".mod", "cache", "download"), filepath.Join(workdir, "modgopath", "pkg", "mod", "cache", "download")); err != nil {
		return fmt.Errorf("copying Go module dependencies: %w", err)
	}
	// Run the packaging and upload to the PPA
	debuild := exec.Command("debuild", "-S", "-sa", "-us", "-uc", "-d", "-Zxz", "-nc")
	debuild.Dir = pkgdir
	if err := build.Run(debuild); err != nil {
		return fmt.Errorf("debuild: %w", err)
	}
	var (
		basename  = fmt.Sprintf("%s_%s", meta.Name(), meta.VersionString())
		source    = filepath.Join(workdir, basename+".tar.xz")
		dsc       = filepath.Join(workdir, basename+".dsc")
		changes   = filepath.Join(workdir, basename+"_source.changes")
		buildinfo = filepath.Join(workdir, basename+"_source.buildinfo")
	)
	if signer != "" {
		if err := build.Run(exec.Command("debsign", changes)); err != nil {
			return fmt.Errorf("debsign: %w", err)
		}
	}
	if upload != "" {
		if err := ppaUpload(workdir, upload, sshUser, []string{source, dsc, changes, buildinfo}); err != nil {
			return fmt.Errorf("ppa upload: %w", err)
		}
	}
	return nil
}

// downloadGoBootstrapSources downloads the Go source tarball(s) that will be used
// to bootstrap the builder Go.
func downloadGoBootstrapSources(cachedir string) []string {
	csdb := download.MustLoadChecksums("build/checksums.txt")

	var bundles []string
	for _, booter := range []string{"ppa-builder-1.19", "ppa-builder-1.21", "ppa-builder-1.23", "ppa-builder-1.25"} {
		gobootVersion, err := csdb.FindVersion(booter)
		if err != nil {
			log.Fatal(err)
		}
		file := fmt.Sprintf("go%s.src.tar.gz", gobootVersion)
		dst := filepath.Join(cachedir, file)
		if err := csdb.DownloadFileFromKnownURL(dst); err != nil {
			log.Fatal(err)
		}
		bundles = append(bundles, dst)
	}
	return bundles
}

// downloadGoSources downloads the Go source tarball.
func downloadGoSources(cachedir string) string {
	csdb := download.MustLoadChecksums("build/checksums.txt")
	dlgoVersion, err := csdb.FindVersion("golang")
	if err != nil {
		log.Fatal(err)
	}
	file := fmt.Sprintf("go%s.src.tar.gz", dlgoVersion)
	dst := filepath.Join(cachedir, file)
	if err := csdb.DownloadFileFromKnownURL(dst); err != nil {
		log.Fatal(err)
	}
	return dst
}

// ppaUploadAttempts is how many times a single upload is tried. It is separate
// from debianBuildAttempts so that a flaky upload does not force a rebuild.
const ppaUploadAttempts = 3

func ppaUpload(workdir, ppa, sshUser string, files []string) error {
	p := strings.Split(ppa, "/")
	if len(p) != 2 {
		return fmt.Errorf("-upload PPA name %q must contain a single /", ppa)
	}
	if sshUser == "" {
		sshUser = p[0]
	}
	incomingDir := fmt.Sprintf("~%s/ubuntu/%s", p[0], p[1])
	// Create the SSH identity file if it doesn't exist.
	var idfile string
	if sshkey := getenvBase64("PPA_SSH_KEY"); len(sshkey) > 0 {
		idfile = filepath.Join(workdir, "sshkey")
		if !common.FileExist(idfile) {
			os.WriteFile(idfile, sshkey, 0600)
		}
	}
	// Upload. This doesn't always work, so retry here rather than leaning on the
	// caller's retry, which would redo the whole (slow) package build just to get
	// back to this point.
	dest := sshUser + "@ppa.launchpad.net"
	return retry(ppaUploadAttempts, func(int) error {
		return build.UploadSFTP(idfile, dest, incomingDir, files)
	})
}

func getenvBase64(variable string) []byte {
	dec, err := base64.StdEncoding.DecodeString(os.Getenv(variable))
	if err != nil {
		log.Fatal("invalid base64 " + variable)
	}
	return []byte(dec)
}

func makeWorkdir(wdflag string) string {
	var err error
	if wdflag != "" {
		err = os.MkdirAll(wdflag, 0744)
	} else {
		wdflag, err = os.MkdirTemp("", "geth-build-")
	}
	if err != nil {
		log.Fatal(err)
	}
	return wdflag
}

func isUnstableBuild(env build.Environment) bool {
	if env.Tag != "" {
		return false
	}
	return true
}

type distroPackage struct {
	Name        string             // the name of the Debian package to produce, e.g. "ethereum"
	Version     string             // the clean version of the distroPackage, e.g. 1.8.12, without any metadata
	Executables []distroExecutable // executables to be included in the package
}

type debMetadata struct {
	Env         build.Environment
	PackageName string

	// go-ethereum version being built. Note that this
	// is not the debian package version. The package version
	// is constructed by VersionString.
	Version string

	Author       string // "name <email>", also selects signing key
	Distro, Time string
	Executables  []distroExecutable
}

type distroExecutable struct {
	PackageName string
	BinaryName  string
	Description string
}

// Package returns the name of the package if present, or
// fallbacks to BinaryName
func (d distroExecutable) Package() string {
	if d.PackageName != "" {
		return d.PackageName
	}
	return d.BinaryName
}

func newDebMetadata(distro, author string, env build.Environment, t time.Time, name string, version string, exes []distroExecutable) debMetadata {
	if author == "" {
		// No signing key, use default author.
		author = "Ethereum Builds <fjl@ethereum.org>"
	}
	return debMetadata{
		PackageName: name,
		Env:         env,
		Author:      author,
		Distro:      distro,
		Version:     version,
		Time:        t.Format(time.RFC1123Z),
		Executables: exes,
	}
}

// Name returns the name of the metapackage that depends
// on all executable packages.
func (meta debMetadata) Name() string {
	if isUnstableBuild(meta.Env) {
		return meta.PackageName + "-unstable"
	}
	return meta.PackageName
}

// VersionString returns the debian version of the packages.
func (meta debMetadata) VersionString() string {
	vsn := meta.Version
	if meta.Env.Buildnum != "" {
		vsn += "+build" + meta.Env.Buildnum
	}
	if meta.Distro != "" {
		vsn += "+" + meta.Distro
	}
	return vsn
}

// ExeList returns the list of all executable packages.
func (meta debMetadata) ExeList() string {
	names := make([]string, len(meta.Executables))
	for i, e := range meta.Executables {
		names[i] = meta.ExeName(e)
	}
	return strings.Join(names, ", ")
}

// ExeName returns the package name of an executable package.
func (meta debMetadata) ExeName(exe distroExecutable) string {
	if isUnstableBuild(meta.Env) {
		return exe.Package() + "-unstable"
	}
	return exe.Package()
}

// ExeConflicts returns the content of the Conflicts field
// for executable packages.
func (meta debMetadata) ExeConflicts(exe distroExecutable) string {
	if isUnstableBuild(meta.Env) {
		// Set up the conflicts list so that the *-unstable packages
		// cannot be installed alongside the regular version.
		//
		// https://www.debian.org/doc/debian-policy/ch-relationships.html
		// is very explicit about Conflicts: and says that Breaks: should
		// be preferred and the conflicting files should be handled via
		// alternates. We might do this eventually but using a conflict is
		// easier now.
		return "ethereum, " + exe.Package()
	}
	return ""
}

func stageDebianSource(tmpdir string, meta debMetadata) (pkgdir string) {
	pkg := meta.Name() + "-" + meta.VersionString()
	pkgdir = filepath.Join(tmpdir, pkg)

	// Start from a clean directory so that staging can be repeated, which a retry
	// of the enclosing build depends on.
	if err := os.RemoveAll(pkgdir); err != nil {
		log.Fatal(err)
	}
	if err := os.Mkdir(pkgdir, 0755); err != nil {
		log.Fatal(err)
	}
	// Copy the source code.
	build.MustRunCommand("git", "checkout-index", "-a", "--prefix", pkgdir+string(filepath.Separator))

	// Put the debian build files in place.
	debian := filepath.Join(pkgdir, "debian")
	build.Render("build/deb/"+meta.PackageName+"/deb.rules", filepath.Join(debian, "rules"), 0755, meta)
	build.Render("build/deb/"+meta.PackageName+"/deb.changelog", filepath.Join(debian, "changelog"), 0644, meta)
	build.Render("build/deb/"+meta.PackageName+"/deb.control", filepath.Join(debian, "control"), 0644, meta)
	build.Render("build/deb/"+meta.PackageName+"/deb.copyright", filepath.Join(debian, "copyright"), 0644, meta)
	build.RenderString("8\n", filepath.Join(debian, "compat"), 0644, meta)
	build.RenderString("3.0 (native)\n", filepath.Join(debian, "source/format"), 0644, meta)
	for _, exe := range meta.Executables {
		install := filepath.Join(debian, meta.ExeName(exe)+".install")
		docs := filepath.Join(debian, meta.ExeName(exe)+".docs")
		build.Render("build/deb/"+meta.PackageName+"/deb.install", install, 0644, exe)
		build.Render("build/deb/"+meta.PackageName+"/deb.docs", docs, 0644, exe)
	}
	return pkgdir
}

// RPM Packaging
//
// Fedora packages are produced by handing a source RPM to COPR, which is the
// Fedora counterpart of Launchpad's PPA builders.
//
// As for the debian packages, the Go sources are shipped inside the source
// package and the builder compiles them before building go-ethereum. Fedora
// tracks Go closely enough that its system Go regularly runs ahead of what our
// dependency tree supports, so relying on it makes the packaging break every
// time Fedora rebases (Fedora 45 shipping Go 1.27 is the current example).
func doRPMSource(cmdline []string) {
	var (
		cachedir = flag.String("cachedir", "./build/cache", `Filesystem path to cache the downloaded Go bundles at`)
		packager = flag.String("packager", "", `Package author, in "name <email>" form`)
		upload   = flag.String("upload", "", `COPR project to submit the source package to`)
		chroots  = flag.String("chroots", strings.Join(fedoraChroots, ","), `Comma separated COPR chroots to build for, empty means every chroot enabled in the project`)
		wait     = flag.Bool("wait", false, `Block until the COPR builds finish instead of only submitting them`)
		workdir  = flag.String("workdir", "", `Output directory for packages (uses temp dir if unset)`)
		now      = time.Now()
	)
	flag.CommandLine.Parse(cmdline)
	*workdir = makeWorkdir(*workdir)
	env := build.Env()
	tc := new(build.GoToolchain)
	maybeSkipArchive(env)

	// Place the COPR API credentials where copr-cli looks for them.
	if *upload != "" {
		writeCoprConfig()
	}
	gobundle := downloadGoSources(*cachedir)

	modgopath := filepath.Join(*workdir, "modgopath")

	srcdepfetch := tc.Go("mod", "download")
	srcdepfetch.Env = append(srcdepfetch.Env, "GOPATH="+modgopath)
	build.MustRun(srcdepfetch)

	cidepfetch := tc.Go("run", "./build/ci.go")
	cidepfetch.Env = append(cidepfetch.Env, "GOPATH="+modgopath)
	cidepfetch.Run() // Command fails, don't care, we only need the deps to start it

	var failed []string
	for _, pkg := range rpmPackages {
		err := retry(rpmBuildAttempts, func(attempt int) error {
			if attempt > 1 {
				log.Printf("Retrying %s (attempt %d/%d)", pkg.Name, attempt, rpmBuildAttempts)
			}
			return buildRPMPackage(*workdir, modgopath, *packager, *upload, *chroots, *wait, env, now, pkg, gobundle)
		})
		if err != nil {
			log.Printf("FAILED %s: %v", pkg.Name, err)
			failed = append(failed, pkg.Name)
			continue
		}
		log.Printf("Done %s", pkg.Name)
	}
	if len(failed) > 0 {
		log.Fatalf("%d of %d rpm packages failed: %s", len(failed), len(rpmPackages), strings.Join(failed, ", "))
	}
}

const rpmBuildAttempts = 3

// buildRPMPackage stages the sources, packs them, turns the result into a source
// RPM and optionally submits it to COPR.
func buildRPMPackage(workdir, modgopath, packager, upload, chroots string, wait bool, env build.Environment, now time.Time, pkg distroPackage, gobundle string) error {
	meta := newRPMMetadata(packager, env, now, pkg)

	var (
		topdir  = filepath.Join(workdir, "rpmbuild")
		specdir = filepath.Join(topdir, "SPECS")
		srcdir  = filepath.Join(topdir, "SOURCES")
		srpmdir = filepath.Join(topdir, "SRPMS")
	)
	if err := os.RemoveAll(topdir); err != nil {
		return err
	}
	for _, dir := range []string{specdir, srcdir, srpmdir} {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return err
		}
	}
	pkgdir, err := stageRPMSource(workdir, modgopath, gobundle, meta)
	if err != nil {
		return err
	}
	tar := exec.Command("tar", "--use-compress-program", "xz -T0", "-cf", filepath.Join(srcdir, meta.SourceName()), filepath.Base(pkgdir))
	tar.Dir = workdir
	if err := build.Run(tar); err != nil {
		return fmt.Errorf("tar: %w", err)
	}
	spec := filepath.Join(specdir, meta.Name()+".spec")
	build.Render("build/rpm/"+meta.PackageName+"/rpm.spec", spec, 0644, meta)

	rpmbuild := exec.Command("rpmbuild", "-bs", "--define", "_topdir "+topdir, "--define", "dist %{nil}", spec)
	if err := build.Run(rpmbuild); err != nil {
		return fmt.Errorf("rpmbuild: %w", err)
	}
	srpms, err := filepath.Glob(filepath.Join(srpmdir, "*.src.rpm"))
	if err != nil {
		return err
	}
	if len(srpms) != 1 {
		return fmt.Errorf("expected exactly one source RPM in %s, got %d", srpmdir, len(srpms))
	}
	if upload != "" {
		return coprUpload(upload, chroots, wait, srpms[0])
	}
	return nil
}

// stageRPMSource checks the repository out into a versioned directory and adds
// the bundled Go sources and module cache to it.
func stageRPMSource(workdir, modgopath, gobundle string, meta rpmMetadata) (pkgdir string, err error) {
	pkgdir = filepath.Join(workdir, meta.Name()+"-"+meta.Version)

	if err := os.RemoveAll(pkgdir); err != nil {
		return "", err
	}
	if err := os.Mkdir(pkgdir, 0755); err != nil {
		return "", err
	}
	build.MustRunCommand("git", "checkout-index", "-a", "--prefix", pkgdir+string(filepath.Separator))

	if err := build.ExtractArchive(gobundle, pkgdir); err != nil {
		return "", fmt.Errorf("extracting builder Go sources: %w", err)
	}
	if err := os.Rename(filepath.Join(pkgdir, "go"), filepath.Join(pkgdir, ".go")); err != nil {
		return "", fmt.Errorf("renaming builder Go source folder: %w", err)
	}

	if err := os.MkdirAll(filepath.Join(pkgdir, ".mod", "cache"), 0755); err != nil {
		return "", err
	}
	if err := cp.CopyAll(filepath.Join(pkgdir, ".mod", "cache", "download"), filepath.Join(modgopath, "pkg", "mod", "cache", "download")); err != nil {
		return "", fmt.Errorf("copying Go module dependencies: %w", err)
	}
	return pkgdir, nil
}

// writeCoprConfig materializes the COPR API credentials from the environment.
// COPR_API_TOKEN holds the base64 encoded copy of the config file that the COPR
// web UI hands out at https://copr.fedorainfracloud.org/api/.
func writeCoprConfig() {
	token := getenvBase64("COPR_API_TOKEN")
	if len(token) == 0 {
		return
	}
	home, err := os.UserHomeDir()
	if err != nil {
		log.Fatal(err)
	}
	dir := filepath.Join(home, ".config")
	if err := os.MkdirAll(dir, 0700); err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "copr"), token, 0600); err != nil {
		log.Fatal(err)
	}
}

const coprUploadAttempts = 3

func coprUpload(project, chroots string, wait bool, srpm string) error {
	args := []string{"build"}
	for _, chroot := range strings.Split(chroots, ",") {
		if chroot = strings.TrimSpace(chroot); chroot != "" {
			args = append(args, "--chroot", chroot)
		}
	}
	if !wait {
		args = append(args, "--nowait")
	}
	args = append(args, project, srpm)

	return retry(coprUploadAttempts, func(int) error {
		if err := build.Run(exec.Command("copr-cli", args...)); err != nil {
			return fmt.Errorf("copr-cli build: %w", err)
		}
		return nil
	})
}

type rpmMetadata struct {
	Env         build.Environment
	PackageName string

	// go-ethereum version being built. Note that this is not the full RPM package
	// version, the release part is constructed by Release.
	Version string

	Author      string // "name <email>", ends up in the changelog
	Time        string // changelog date, in RPM's own format
	Executables []distroExecutable
}

func newRPMMetadata(author string, env build.Environment, t time.Time, pkg distroPackage) rpmMetadata {
	if author == "" {
		author = "Ethereum Builds <fjl@ethereum.org>"
	}
	return rpmMetadata{
		Env:         env,
		PackageName: pkg.Name,
		Version:     pkg.Version,
		Author:      author,
		Time:        t.UTC().Format("Mon Jan 02 2006"),
		Executables: pkg.Executables,
	}
}

// Name returns the name of the metapackage that depends on all executable
// packages.
func (meta rpmMetadata) Name() string {
	if isUnstableBuild(meta.Env) {
		return meta.PackageName + "-unstable"
	}
	return meta.PackageName
}

// Release returns the RPM release field, dist tag included. Unstable builds use
// the Fedora pre-release scheme (0.<n>.<snapshot>) so that they always sort
// below the eventual stable release carrying the same version.
func (meta rpmMetadata) Release() string {
	if !isUnstableBuild(meta.Env) {
		return "1%{?dist}"
	}
	release := "0"
	if meta.Env.Buildnum != "" {
		release += "." + meta.Env.Buildnum
	}
	if len(meta.Env.Commit) >= 8 {
		release += ".git" + meta.Env.Commit[:8]
	}
	return release + "%{?dist}"
}

// SourceName returns the file name of the tarball referenced by Source0.
func (meta rpmMetadata) SourceName() string {
	return meta.Name() + "-" + meta.Version + ".tar.xz"
}

// ExeName returns the package name of an executable package.
func (meta rpmMetadata) ExeName(exe distroExecutable) string {
	if isUnstableBuild(meta.Env) {
		return exe.Package() + "-unstable"
	}
	return exe.Package()
}

// ExeConflicts returns the content of the Conflicts field for executable
// packages. It mirrors the debian packages: the *-unstable packages cannot be
// installed alongside the regular version.
func (meta rpmMetadata) ExeConflicts(exe distroExecutable) string {
	if isUnstableBuild(meta.Env) {
		return "ethereum, " + exe.Package()
	}
	return ""
}

// Windows installer
func doWindowsInstaller(cmdline []string) {
	// Parse the flags and make skip installer generation on PRs
	var (
		arch    = flag.String("arch", runtime.GOARCH, "Architecture for cross build packaging")
		signer  = flag.String("signer", "", `Environment variable holding the signing key (e.g. WINDOWS_SIGNING_KEY)`)
		signify = flag.String("signify", "", `Environment variable holding the signify signing key (e.g. WINDOWS_SIGNIFY_KEY)`)
		upload  = flag.String("upload", "", `Destination to upload the archives (usually "gethstore/builds")`)
		workdir = flag.String("workdir", "", `Output directory for packages (uses temp dir if unset)`)
	)
	flag.CommandLine.Parse(cmdline)
	*workdir = makeWorkdir(*workdir)
	env := build.Env()
	maybeSkipArchive(env)

	// Aggregate binaries that are included in the installer.
	var (
		devTools []string
		allTools []string
		gethTool string
	)
	for _, file := range allToolsArchiveFiles("windows") {
		if file == "COPYING" { // license, copied later
			continue
		}
		allTools = append(allTools, filepath.Base(file))
		if filepath.Base(file) == "geth.exe" {
			gethTool = file
		} else {
			devTools = append(devTools, file)
		}
	}

	// Render NSIS scripts: Installer NSIS contains two installer sections,
	// first section contains the geth binary, second section holds the dev tools.
	templateData := map[string]interface{}{
		"License":  "COPYING",
		"Geth":     gethTool,
		"DevTools": devTools,
	}
	build.Render("build/nsis.geth.nsi", filepath.Join(*workdir, "geth.nsi"), 0644, nil)
	build.Render("build/nsis.install.nsh", filepath.Join(*workdir, "install.nsh"), 0644, templateData)
	build.Render("build/nsis.uninstall.nsh", filepath.Join(*workdir, "uninstall.nsh"), 0644, allTools)
	build.Render("build/nsis.pathupdate.nsh", filepath.Join(*workdir, "PathUpdate.nsh"), 0644, nil)
	build.Render("build/nsis.envvarupdate.nsh", filepath.Join(*workdir, "EnvVarUpdate.nsh"), 0644, nil)
	if err := cp.CopyFile(filepath.Join(*workdir, "SimpleFC.dll"), "build/nsis.simplefc.dll"); err != nil {
		log.Fatalf("Failed to copy SimpleFC.dll: %v", err)
	}
	if err := cp.CopyFile(filepath.Join(*workdir, "COPYING"), "COPYING"); err != nil {
		log.Fatalf("Failed to copy copyright note: %v", err)
	}
	// Build the installer. This assumes that all the needed files have been previously
	// built (don't mix building and packaging to keep cross compilation complexity to a
	// minimum).
	ver := strings.Split(version.Semantic, ".")
	if env.Commit != "" {
		ver[2] += "-" + env.Commit[:8]
	}
	installer, err := filepath.Abs("geth-" + archiveBasename("windows", *arch, version.Archive(env.Commit)) + ".exe")
	if err != nil {
		log.Fatalf("Failed to convert installer file path: %v", err)
	}
	// makensis on Windows is "makensis.exe" with /D-style defines; on Linux
	// (and other Unixes) the binary is "makensis" and accepts -D.
	makensisCmd := "makensis"
	defineFlag := "-D"
	if runtime.GOOS == "windows" {
		makensisCmd = "makensis.exe"
		defineFlag = "/D"
	}
	build.MustRunCommand(makensisCmd,
		defineFlag+"OUTPUTFILE="+installer,
		defineFlag+"MAJORVERSION="+ver[0],
		defineFlag+"MINORVERSION="+ver[1],
		defineFlag+"BUILDVERSION="+ver[2],
		defineFlag+"ARCH="+*arch,
		filepath.Join(*workdir, "geth.nsi"),
	)
	// Sign and publish installer.
	if err := archiveUpload(installer, *upload, *signer, *signify); err != nil {
		log.Fatal(err)
	}
}

// Binary distribution cleanups

func doPurge(cmdline []string) {
	var (
		store = flag.String("store", "", `Destination from where to purge archives (usually "gethstore/builds")`)
		limit = flag.Int("days", 30, `Age threshold above which to delete unstable archives`)
	)
	flag.CommandLine.Parse(cmdline)

	if env := build.Env(); !env.IsCronJob {
		log.Printf("skipping because not a cron job")
		os.Exit(0)
	}
	// Create the azure authentication and list the current archives
	auth := build.AzureBlobstoreConfig{
		Account:   strings.Split(*store, "/")[0],
		Token:     os.Getenv("AZURE_BLOBSTORE_TOKEN"),
		Container: strings.SplitN(*store, "/", 2)[1],
	}
	blobs, err := build.AzureBlobstoreList(auth)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Found %d blobs\n", len(blobs))

	// Iterate over the blobs, collect and sort all unstable builds
	for i := 0; i < len(blobs); i++ {
		if !strings.Contains(*blobs[i].Name, "unstable") {
			blobs = append(blobs[:i], blobs[i+1:]...)
			i--
		}
	}
	for i := 0; i < len(blobs); i++ {
		for j := i + 1; j < len(blobs); j++ {
			if blobs[i].Properties.LastModified.After(*blobs[j].Properties.LastModified) {
				blobs[i], blobs[j] = blobs[j], blobs[i]
			}
		}
	}
	// Filter out all archives more recent that the given threshold
	for i, blob := range blobs {
		if time.Since(*blob.Properties.LastModified) < time.Duration(*limit)*24*time.Hour {
			blobs = blobs[:i]
			break
		}
	}
	fmt.Printf("Deleting %d blobs\n", len(blobs))
	// Delete all marked as such and return
	if err := build.AzureBlobstoreDelete(auth, blobs); err != nil {
		log.Fatal(err)
	}
}

func doSanityCheck() {
	csdb := download.MustLoadChecksums("build/checksums.txt")
	csdb.DownloadAndVerifyAll()
}
