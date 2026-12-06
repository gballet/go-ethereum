//go:build zisk && tinygo.riscv64

package runtime

// The ZisK zkVM: a RISC-V machine with no interrupts, no clock and no devices
// but a write-only UART. ZisK loads the program's data and zeroes the rest of
// RAM, so there is nothing to initialize before the Go runtime.

import (
	"device/riscv"
	"runtime/volatile"
	"unsafe"
)

var ziskUART = (*volatile.Register8)(unsafe.Pointer(uintptr(0xa0400200)))

//export main
func main() {
	run()
	exit(0)
}

// handleInterrupt is what handleInterruptASM (linked into every RISC-V target)
// calls; nothing ever installs it as a trap vector.
//
//export handleInterrupt
func handleInterrupt() {
	abort()
}

func putchar(c byte) {
	ziskUART.Set(c)
}

func getchar() byte {
	return 0
}

func buffered() int {
	return 0
}

// The clock is virtual: it only advances when the program sleeps.
var ziskClock timeUnit

func ticks() timeUnit {
	return ziskClock
}

func sleepTicks(d timeUnit) {
	ziskClock += d
}

func ticksToNanoseconds(ticks timeUnit) int64 {
	return int64(ticks)
}

func nanosecondsToTicks(ns int64) timeUnit {
	return timeUnit(ns)
}

// exit ends the execution with the exit system call of ZisK.
func exit(code int) {
	riscv.AsmFull(`
		mv a0, {code}
		li a7, 93
		ecall
	`, map[string]interface{}{"code": uintptr(code)})
	for {
	}
}

func abort() {
	exit(134) // 128 + SIGABRT, as abort does in the ZisK C runtime
}
