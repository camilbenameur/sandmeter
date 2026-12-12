//go:build linux && (amd64 || arm64) && !seccomp_stub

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
//
// The zero Program has no digest and returns the empty string. The hash of
// no bytes is a well-formed value that names no filter, and a receipt that
// recorded it for a command that ran with none would look as if it named one.
func (p Program) Digest() string {
	if len(p.insns) == 0 {
		return ""
	}
	sum := sha256.Sum256(p.Bytes())
	return hex.EncodeToString(sum[:])
}

// ProgramFromBytes reads a program from the form Bytes writes. It checks the
// size only: a whole number of instructions, at least one, and no more than
// the kernel takes. Whether the instructions make a valid filter is the
// kernel's to say when the program is installed, and Install refuses a
// program that is not for the running architecture or does not begin with the
// check of it.
//
// The bytes come from another process, and nothing here says they are the
// program the sender meant. A receiver that must run one particular filter
// compares Digest of the result with the digest it expects, or builds the
// program itself with Named; the starter, which records the digest in the
// receipt, is the one that knows what to expect.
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
// A program that is not for the running architecture is refused before
// anything is asked of the kernel. Its first check would otherwise kill the
// process at the next system call, far from the cause. The same check refuses
// a program that does not begin with the architecture check this package
// puts first, such as a bare allow-all filter handed over as bytes.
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
	if err := p.checkNative(); err != nil {
		return err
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

// checkNative returns an error unless the program begins with the check of
// the audit architecture of the running process, which every program of this
// package does: instruction 0 loads the architecture from the system call
// data and instruction 1 compares it with one value.
func (p Program) checkNative() error {
	native, err := archFor(runtime.GOARCH)
	if err != nil {
		return err
	}
	if len(p.insns) < 2 || p.insns[0] != load(dataArch) || p.insns[1].Code != bpfJeq {
		return errors.New("seccomp: the program does not begin with the check of the calling convention that every program of this package begins with, so it was not built here and is not installed")
	}
	if got := p.insns[1].K; got != native.audit {
		name := fmt.Sprintf("audit architecture %#x, which this package has no table for", got)
		for _, a := range arches() {
			if a.audit == got {
				name = a.goarch
			}
		}
		return fmt.Errorf("seccomp: the program is for %s and this process is %s: a filter for another architecture would kill the process at its next system call", name, native.goarch)
	}
	return nil
}
