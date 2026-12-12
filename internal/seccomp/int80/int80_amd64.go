//go:build linux && amd64

package int80

// Getpid makes the system call number 20 of the 32-bit interface, which is
// getpid there, with int $0x80, and returns what the kernel left in EAX: the
// process id, or -ENOSYS (0xffffffda) when the kernel was built without the
// 32-bit emulation or has it switched off.
//
// Under a filter that kills a foreign calling convention it does not
// return.
func Getpid() uint32
