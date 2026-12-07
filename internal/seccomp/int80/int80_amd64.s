//go:build linux && amd64

#include "textflag.h"

// func Getpid() uint32
TEXT ·Getpid(SB), NOSPLIT, $0-4
	MOVL $20, AX // getpid in the 32-bit numbering
	INT $0x80
	MOVL AX, ret+0(FP)
	RET
