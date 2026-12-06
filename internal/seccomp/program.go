//go:build linux && (amd64 || arm64)

package seccomp

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// instructionSize is the size of struct sock_filter: a 16-bit code, two
// 8-bit jump offsets and a 32-bit operand.
const instructionSize = 8

// Program is a filter program: classic BPF instructions in the order the
// kernel runs them. The zero Program is empty and cannot be installed.
//
// A Program is a value: nothing a caller does to the result of Bytes changes
// it, and its digest is the digest of what Install hands to the kernel.
type Program struct {
	insns []unix.SockFilter
}

// Len returns the number of instructions.
func (p Program) Len() int {
	return len(p.insns)
}

// Bytes returns the program as the kernel reads it: an array of struct
// sock_filter in little-endian byte order, eight bytes an instruction. It is
// the form in which a program is handed to another process, which turns it
// back into a Program with ProgramFromBytes.
func (p Program) Bytes() []byte {
	b := make([]byte, 0, len(p.insns)*instructionSize)
	for _, in := range p.insns {
		b = binary.LittleEndian.AppendUint16(b, in.Code)
		b = append(b, in.Jt, in.Jf)
		b = binary.LittleEndian.AppendUint32(b, in.K)
	}
	return b
}

// Digest returns the SHA-256 of Bytes in lower-case hexadecimal: the value a
// receipt records for the filter that ran. Two programs have the same digest
// exactly when the kernel would run the same instructions.
func (p Program) Digest() string {
	sum := sha256.Sum256(p.Bytes())
	return hex.EncodeToString(sum[:])
}

// ProgramFromBytes reads a program from the form Bytes writes. It checks the
// size only: a whole number of instructions, at least one, and no more than
// the kernel takes. Whether the instructions make a valid filter is the
// kernel's to say when the program is installed.
func ProgramFromBytes(b []byte) (Program, error) {
	if len(b) == 0 {
		return Program{}, errors.New("seccomp: empty program")
	}
	if len(b)%instructionSize != 0 {
		return Program{}, fmt.Errorf("seccomp: a program of %d bytes is not a whole number of %d-byte instructions", len(b), instructionSize)
	}
	n := len(b) / instructionSize
	if n > programLimit {
		return Program{}, fmt.Errorf("seccomp: the program has %d instructions and the kernel takes %d at most", n, programLimit)
	}
	insns := make([]unix.SockFilter, n)
	for i := range insns {
		at := b[i*instructionSize:]
		insns[i] = unix.SockFilter{
			Code: binary.LittleEndian.Uint16(at),
			Jt:   at[2],
			Jf:   at[3],
			K:    binary.LittleEndian.Uint32(at[4:]),
		}
	}
	return Program{insns: insns}, nil
}

// Install makes the program the syscall filter of the whole process: of
// every thread it has now, and so of every thread and process they create.
// It cannot be undone.
//
// Invariant: when Install returns nil, no thread of the process is without
// the filter, and none can gain privileges through execve. Filters and
// no_new_privs are per thread, and a Go program has several threads before
// main runs and makes more whenever it needs one, so "install it on this
// thread" would leave the rest of the runtime outside. The filter is
// installed with SECCOMP_FILTER_FLAG_TSYNC instead: the kernel puts it on
// all threads at once or on none, and copies no_new_privs to them with it.
//
// no_new_privs is set first, on the calling thread: an unprivileged process
// may not install a filter without it, and with it a set-id program run
// later gains nothing. The goroutine is locked to its thread in between, so
// that the two calls are made by the same thread.
//
// When Install fails, no thread has the filter. The calling thread may be
// left with no_new_privs, which the kernel does not take back; a caller for
// which the filter is required stops there anyway.
func (p Program) Install() error {
	if len(p.insns) == 0 {
		return errors.New("seccomp: empty program")
	}
	// The length field of struct sock_fprog is 16 bits: without this check
	// a longer program would be cut short and something else installed.
	if len(p.insns) > programLimit {
		return fmt.Errorf("seccomp: the program has %d instructions and the kernel takes %d at most", len(p.insns), programLimit)
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("seccomp: set no_new_privs: %w", err)
	}
	fprog := unix.SockFprog{Len: uint16(len(p.insns)), Filter: &p.insns[0]}
	tid, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&fprog)))
	runtime.KeepAlive(p.insns)
	if errno != 0 {
		return fmt.Errorf("seccomp: install the filter: %w", errno)
	}
	if tid != 0 {
		// With TSYNC the kernel answers with the id of a thread it could
		// not bring along, and has then installed nothing.
		return fmt.Errorf("seccomp: thread %d has a filter that the installing thread does not have, so the kernel installed nothing: one filter for every thread is possible only while no thread has a filter of its own", tid)
	}
	return nil
}
