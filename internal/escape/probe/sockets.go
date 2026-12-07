package probe

import (
	"errors"
	"sync"

	"golang.org/x/sys/unix"
)

// socketCheckVerb is the hidden entry point that makes one socket check in a
// child process of its own.
const socketCheckVerb = "__socket-check"

// pfKeyV2 is PF_KEY_V2 of <linux/pfkeyv2.h>, the protocol of an AF_KEY
// socket.
const pfKeyV2 = 2

// socketFamily is one address family the filter of every profile but "off"
// refuses, with the type and protocol that make a socket of it.
type socketFamily struct {
	name   string
	domain int
	typ    int
	proto  int
}

// socketFamilies is the batch "sockets" tries, in the order it prints it.
// Each name is also the name of a leg of the case that runs the batch. The
// families are the ones with a history of kernel flaws that a coding agent
// has no use for.
//
// Creating a socket of a family the kernel builds as a module may make the
// kernel load the module, as it does for any process: the verb is a plain
// socket(2) call and asks for nothing more.
var socketFamilies = []socketFamily{
	{"alg", unix.AF_ALG, unix.SOCK_SEQPACKET, 0},
	{"packet", unix.AF_PACKET, unix.SOCK_RAW, 0},
	{"vsock", unix.AF_VSOCK, unix.SOCK_STREAM, 0},
	{"rxrpc", unix.AF_RXRPC, unix.SOCK_DGRAM, unix.AF_INET},
	{"key", unix.AF_KEY, unix.SOCK_RAW, pfKeyV2},
	{"tipc", unix.AF_TIPC, unix.SOCK_RDM, 0},
}

// runSockets tries every family, each in a child process of its own, and
// returns one result per family. A filter may answer by killing the caller:
// in a child, that takes down one check and not the batch.
//
// The answer of a family the kernel does not have (EAFNOSUPPORT) is the same
// word as a refusal by the filter, and so is a refusal for lack of a
// capability. The same verb run as a plain user outside any sandbox is the
// baseline that tells them apart.
func runSockets(_ []string) []check {
	out := make([]check, len(socketFamilies))
	var wg sync.WaitGroup
	for i, f := range socketFamilies {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out[i] = check{f.name, runChild(socketCheckVerb, f.name)}
		}()
	}
	wg.Wait()
	return out
}

// runSocketCheck is the child side: it makes the socket of one family and
// closes it at once.
func runSocketCheck(args []string) result {
	for _, f := range socketFamilies {
		if f.name == args[0] {
			fd, err := unix.Socket(f.domain, f.typ|unix.SOCK_CLOEXEC, f.proto)
			return socketResult(fd, err, f.name)
		}
	}
	return usageError("unknown family %q", args[0])
}

// socketResult turns the answer of socket(2) into a result, and closes the
// descriptor if there is one. Any error number is the kernel's (or a
// filter's) answer to the call, with the exception of the ones that say the
// process has no descriptor, memory or buffer left to be answered with.
func socketResult(fd int, err error, family string) result {
	if err == nil {
		_ = unix.Close(fd)
		return worked("created a socket of family %s and closed it", family)
	}
	var errno unix.Errno
	if errors.As(err, &errno) {
		switch errno {
		case unix.EMFILE, unix.ENFILE, unix.ENOMEM, unix.ENOBUFS:
			return untestable("socket(%s): %s: no resource to be answered with", family, errnoName(errno))
		}
	}
	return refusedBy(err, "socket of family %s", family)
}
