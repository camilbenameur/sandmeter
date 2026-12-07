// Package int80 makes one system call through the 32-bit entry of x86-64,
// the int $0x80 instruction, for the tests of the seccomp package.
//
// A syscall filter that kills a process for a call made through another
// calling convention than the native one can be tested in the emulator, but
// the claim is about the kernel: only a real int $0x80 under an installed
// filter shows that the process dies. Go has no way to emit the instruction,
// so it is a few lines of assembly, here and not in the package they test, so
// that the product does not carry them. Nothing outside tests imports this
// package.
//
// The package is empty on every architecture but amd64.
package int80
