// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build amd64 && !purego

#include "textflag.h"

DATA winzipInc1<>+0(SB)/8, $1
DATA winzipInc1<>+8(SB)/8, $0
GLOBL winzipInc1<>(SB), RODATA|NOPTR, $16

DATA winzipInc2<>+0(SB)/8, $2
DATA winzipInc2<>+8(SB)/8, $0
GLOBL winzipInc2<>(SB), RODATA|NOPTR, $16

DATA winzipInc3<>+0(SB)/8, $3
DATA winzipInc3<>+8(SB)/8, $0
GLOBL winzipInc3<>(SB), RODATA|NOPTR, $16

DATA winzipInc4<>+0(SB)/8, $4
DATA winzipInc4<>+8(SB)/8, $0
GLOBL winzipInc4<>(SB), RODATA|NOPTR, $16

// func aesCTRBlocks8Asm(nr int, xk *[60]uint32, dst, src *byte, chunks8 int, lo, hi uint64)
// Portable SSE2 + AES-NI 8-block pipelined WinZip little-endian AES-CTR kernel.
// Caller guarantees chunks8 > 0 and lo+8*chunks8 does not carry out of the low 64 bits.
TEXT ·aesCTRBlocks8Asm(SB), NOSPLIT, $0-56
	MOVQ chunks8+32(FP), R10
	TESTQ R10, R10
	JLE done

	MOVQ nr+0(FP), R8
	MOVQ xk+8(FP), R9
	MOVQ dst+16(FP), DX
	MOVQ src+24(FP), BX
	MOVQ lo+40(FP), SI
	MOVQ hi+48(FP), DI

	// Construct initial little-endian 128-bit counter X9 = [lo, hi] using SSE2 only.
	MOVQ       SI, X9
	MOVQ       DI, X10
	PUNPCKLQDQ X10, X9

	MOVUPS winzipInc1<>+0(SB), X10
	MOVUPS winzipInc2<>+0(SB), X11
	MOVUPS winzipInc3<>+0(SB), X12
	MOVUPS winzipInc4<>+0(SB), X13

	// Preload round key 0 in X15 and point R9 to round key 1.
	MOVUPS (R9), X15
	ADDQ   $16, R9
	SUBQ   $12, R8

loop:
	// Generate 8 consecutive little-endian counter blocks: counter+1 .. counter+8.
	MOVAPS X9, X1
	PADDQ  X10, X1
	MOVAPS X9, X2
	PADDQ  X11, X2
	MOVAPS X9, X3
	PADDQ  X12, X3
	MOVAPS X9, X4
	PADDQ  X13, X4

	PADDQ  X13, X9

	MOVAPS X9, X5
	PADDQ  X10, X5
	MOVAPS X9, X6
	PADDQ  X11, X6
	MOVAPS X9, X7
	PADDQ  X12, X7
	MOVAPS X9, X8
	PADDQ  X13, X8

	MOVAPS X8, X9

	// Initial AddRoundKey (rk[0]).
	PXOR X15, X1
	PXOR X15, X2
	PXOR X15, X3
	PXOR X15, X4
	PXOR X15, X5
	PXOR X15, X6
	PXOR X15, X7
	PXOR X15, X8

	MOVQ  R9, CX
	TESTQ R8, R8
	JE    enc192
	JL    enc128

	// AES-256 extra 2 rounds.
	MOVUPS (CX), X0
	AESENC X0, X1
	AESENC X0, X2
	AESENC X0, X3
	AESENC X0, X4
	AESENC X0, X5
	AESENC X0, X6
	AESENC X0, X7
	AESENC X0, X8
	MOVUPS 16(CX), X0
	AESENC X0, X1
	AESENC X0, X2
	AESENC X0, X3
	AESENC X0, X4
	AESENC X0, X5
	AESENC X0, X6
	AESENC X0, X7
	AESENC X0, X8
	ADDQ   $32, CX

enc192:
	// AES-192 / AES-256 next 2 rounds.
	MOVUPS (CX), X0
	AESENC X0, X1
	AESENC X0, X2
	AESENC X0, X3
	AESENC X0, X4
	AESENC X0, X5
	AESENC X0, X6
	AESENC X0, X7
	AESENC X0, X8
	MOVUPS 16(CX), X0
	AESENC X0, X1
	AESENC X0, X2
	AESENC X0, X3
	AESENC X0, X4
	AESENC X0, X5
	AESENC X0, X6
	AESENC X0, X7
	AESENC X0, X8
	ADDQ   $32, CX

enc128:
	// Final 10 rounds (9 AESENC + 1 AESENCLAST).
	MOVUPS     (CX), X0
	AESENC     X0, X1
	AESENC     X0, X2
	AESENC     X0, X3
	AESENC     X0, X4
	AESENC     X0, X5
	AESENC     X0, X6
	AESENC     X0, X7
	AESENC     X0, X8
	MOVUPS     16(CX), X0
	AESENC     X0, X1
	AESENC     X0, X2
	AESENC     X0, X3
	AESENC     X0, X4
	AESENC     X0, X5
	AESENC     X0, X6
	AESENC     X0, X7
	AESENC     X0, X8
	MOVUPS     32(CX), X0
	AESENC     X0, X1
	AESENC     X0, X2
	AESENC     X0, X3
	AESENC     X0, X4
	AESENC     X0, X5
	AESENC     X0, X6
	AESENC     X0, X7
	AESENC     X0, X8
	MOVUPS     48(CX), X0
	AESENC     X0, X1
	AESENC     X0, X2
	AESENC     X0, X3
	AESENC     X0, X4
	AESENC     X0, X5
	AESENC     X0, X6
	AESENC     X0, X7
	AESENC     X0, X8
	MOVUPS     64(CX), X0
	AESENC     X0, X1
	AESENC     X0, X2
	AESENC     X0, X3
	AESENC     X0, X4
	AESENC     X0, X5
	AESENC     X0, X6
	AESENC     X0, X7
	AESENC     X0, X8
	MOVUPS     80(CX), X0
	AESENC     X0, X1
	AESENC     X0, X2
	AESENC     X0, X3
	AESENC     X0, X4
	AESENC     X0, X5
	AESENC     X0, X6
	AESENC     X0, X7
	AESENC     X0, X8
	MOVUPS     96(CX), X0
	AESENC     X0, X1
	AESENC     X0, X2
	AESENC     X0, X3
	AESENC     X0, X4
	AESENC     X0, X5
	AESENC     X0, X6
	AESENC     X0, X7
	AESENC     X0, X8
	MOVUPS     112(CX), X0
	AESENC     X0, X1
	AESENC     X0, X2
	AESENC     X0, X3
	AESENC     X0, X4
	AESENC     X0, X5
	AESENC     X0, X6
	AESENC     X0, X7
	AESENC     X0, X8
	MOVUPS     128(CX), X0
	AESENC     X0, X1
	AESENC     X0, X2
	AESENC     X0, X3
	AESENC     X0, X4
	AESENC     X0, X5
	AESENC     X0, X6
	AESENC     X0, X7
	AESENC     X0, X8
	MOVUPS     144(CX), X0
	AESENCLAST X0, X1
	AESENCLAST X0, X2
	AESENCLAST X0, X3
	AESENCLAST X0, X4
	AESENCLAST X0, X5
	AESENCLAST X0, X6
	AESENCLAST X0, X7
	AESENCLAST X0, X8

	// XOR keystream with src and write to dst.
	MOVUPS (BX), X0
	PXOR   X1, X0
	MOVUPS X0, (DX)
	MOVUPS 16(BX), X0
	PXOR   X2, X0
	MOVUPS X0, 16(DX)
	MOVUPS 32(BX), X0
	PXOR   X3, X0
	MOVUPS X0, 32(DX)
	MOVUPS 48(BX), X0
	PXOR   X4, X0
	MOVUPS X0, 48(DX)
	MOVUPS 64(BX), X0
	PXOR   X5, X0
	MOVUPS X0, 64(DX)
	MOVUPS 80(BX), X0
	PXOR   X6, X0
	MOVUPS X0, 80(DX)
	MOVUPS 96(BX), X0
	PXOR   X7, X0
	MOVUPS X0, 96(DX)
	MOVUPS 112(BX), X0
	PXOR   X8, X0
	MOVUPS X0, 112(DX)

	ADDQ $128, BX
	ADDQ $128, DX
	DECQ R10
	JNZ  loop

	PXOR X0, X0
	PXOR X15, X15

done:
	RET

// func aesEncryptBlockAsm(nr int, xk *[60]uint32, dst, src *byte)
TEXT ·aesEncryptBlockAsm(SB), NOSPLIT, $0-32
	MOVQ   nr+0(FP), R8
	MOVQ   xk+8(FP), CX
	MOVQ   dst+16(FP), DX
	MOVQ   src+24(FP), BX
	MOVUPS (BX), X1
	MOVUPS (CX), X0
	PXOR   X0, X1
	ADDQ   $16, CX
	SUBQ   $12, R8
	TESTQ  R8, R8
	JE     blk192
	JL     blk128

	MOVUPS (CX), X0
	AESENC X0, X1
	MOVUPS 16(CX), X0
	AESENC X0, X1
	ADDQ   $32, CX

blk192:
	MOVUPS (CX), X0
	AESENC X0, X1
	MOVUPS 16(CX), X0
	AESENC X0, X1
	ADDQ   $32, CX

blk128:
	MOVUPS     (CX), X0
	AESENC     X0, X1
	MOVUPS     16(CX), X0
	AESENC     X0, X1
	MOVUPS     32(CX), X0
	AESENC     X0, X1
	MOVUPS     48(CX), X0
	AESENC     X0, X1
	MOVUPS     64(CX), X0
	AESENC     X0, X1
	MOVUPS     80(CX), X0
	AESENC     X0, X1
	MOVUPS     96(CX), X0
	AESENC     X0, X1
	MOVUPS     112(CX), X0
	AESENC     X0, X1
	MOVUPS     128(CX), X0
	AESENC     X0, X1
	MOVUPS     144(CX), X0
	AESENCLAST X0, X1
	MOVUPS     X1, (DX)
	PXOR       X0, X0
	RET

