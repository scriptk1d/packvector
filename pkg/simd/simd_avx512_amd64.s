// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build amd64 && !purego

#include "textflag.h"

// func mulAddGF256AVX512Asm(dst, src, low, high *byte, n int)
TEXT ·mulAddGF256AVX512Asm(SB), NOSPLIT, $0-40
	MOVQ dst+0(FP), DI
	MOVQ src+8(FP), SI
	MOVQ low+16(FP), R8
	MOVQ high+24(FP), R9
	MOVQ n+32(FP), CX

	CMPQ CX, $32
	JB   muladd512_tail_only

	VBROADCASTI32X4 (R8), Z0
	VBROADCASTI32X4 (R9), Z1
	MOVL            $0x0f0f0f0f, AX
	VPBROADCASTD    AX, Z2

	CMPQ CX, $256
	JB   muladd512_64_check

	PCALIGN $32
muladd512_loop256:
	VMOVDQU64 (SI), Z3
	VMOVDQU64 64(SI), Z6
	VMOVDQU64 128(SI), Z9
	VMOVDQU64 192(SI), Z12

	VPANDQ  Z2, Z3, Z4
	VPSRLW  $4, Z3, Z5
	VPANDQ  Z2, Z5, Z5
	VPSHUFB Z4, Z0, Z4
	VPSHUFB Z5, Z1, Z5
	VPXORQ  Z4, Z5, Z4

	VPANDQ  Z2, Z6, Z7
	VPSRLW  $4, Z6, Z8
	VPANDQ  Z2, Z8, Z8
	VPSHUFB Z7, Z0, Z7
	VPSHUFB Z8, Z1, Z8
	VPXORQ  Z7, Z8, Z7

	VPANDQ  Z2, Z9, Z10
	VPSRLW  $4, Z9, Z11
	VPANDQ  Z2, Z11, Z11
	VPSHUFB Z10, Z0, Z10
	VPSHUFB Z11, Z1, Z11
	VPXORQ  Z10, Z11, Z10

	VPANDQ  Z2, Z12, Z13
	VPSRLW  $4, Z12, Z14
	VPANDQ  Z2, Z14, Z14
	VPSHUFB Z13, Z0, Z13
	VPSHUFB Z14, Z1, Z14
	VPXORQ  Z13, Z14, Z13

	VPXORQ    (DI), Z4, Z4
	VMOVDQU64 Z4, (DI)
	VPXORQ    64(DI), Z7, Z7
	VMOVDQU64 Z7, 64(DI)
	VPXORQ    128(DI), Z10, Z10
	VMOVDQU64 Z10, 128(DI)
	VPXORQ    192(DI), Z13, Z13
	VMOVDQU64 Z13, 192(DI)

	ADDQ $256, SI
	ADDQ $256, DI
	SUBQ $256, CX
	CMPQ CX, $256
	JAE  muladd512_loop256

muladd512_64_check:
	CMPQ CX, $64
	JB   muladd512_32_check

muladd512_loop64:
	VMOVDQU64 (SI), Z3
	VPANDQ    Z2, Z3, Z4
	VPSRLW    $4, Z3, Z5
	VPANDQ    Z2, Z5, Z5
	VPSHUFB   Z4, Z0, Z4
	VPSHUFB   Z5, Z1, Z5
	VPXORQ    Z4, Z5, Z4
	VPXORQ    (DI), Z4, Z4
	VMOVDQU64 Z4, (DI)

	ADDQ $64, SI
	ADDQ $64, DI
	SUBQ $64, CX
	CMPQ CX, $64
	JAE  muladd512_loop64

muladd512_32_check:
	CMPQ CX, $32
	JB   muladd512_done_vec

	VMOVDQU (SI), Y3
	VPAND   Y2, Y3, Y4
	VPSRLW  $4, Y3, Y5
	VPAND   Y2, Y5, Y5
	VPSHUFB Y4, Y0, Y4
	VPSHUFB Y5, Y1, Y5
	VPXOR   Y4, Y5, Y4
	VPXOR   (DI), Y4, Y4
	VMOVDQU Y4, (DI)

	ADDQ $32, SI
	ADDQ $32, DI
	SUBQ $32, CX

muladd512_done_vec:
	VZEROUPPER

muladd512_tail_only:
	TESTQ CX, CX
	JZ    muladd512_ret

muladd512_scalar:
	MOVBLZX (SI), AX
	MOVQ    AX, DX
	ANDQ    $0x0f, AX
	SHRQ    $4, DX
	MOVBLZX (R8)(AX*1), AX
	XORB    (R9)(DX*1), AL
	XORB    AL, (DI)
	INCQ    SI
	INCQ    DI
	DECQ    CX
	JNZ     muladd512_scalar

muladd512_ret:
	RET

// func mulGF256AVX512Asm(dst, src, low, high *byte, n int)
TEXT ·mulGF256AVX512Asm(SB), NOSPLIT, $0-40
	MOVQ dst+0(FP), DI
	MOVQ src+8(FP), SI
	MOVQ low+16(FP), R8
	MOVQ high+24(FP), R9
	MOVQ n+32(FP), CX

	CMPQ CX, $32
	JB   mul512_tail_only

	VBROADCASTI32X4 (R8), Z0
	VBROADCASTI32X4 (R9), Z1
	MOVL            $0x0f0f0f0f, AX
	VPBROADCASTD    AX, Z2

	CMPQ CX, $256
	JB   mul512_64_check

	PCALIGN $32
mul512_loop256:
	VMOVDQU64 (SI), Z3
	VMOVDQU64 64(SI), Z6
	VMOVDQU64 128(SI), Z9
	VMOVDQU64 192(SI), Z12

	VPANDQ  Z2, Z3, Z4
	VPSRLW  $4, Z3, Z5
	VPANDQ  Z2, Z5, Z5
	VPSHUFB Z4, Z0, Z4
	VPSHUFB Z5, Z1, Z5
	VPXORQ  Z4, Z5, Z4

	VPANDQ  Z2, Z6, Z7
	VPSRLW  $4, Z6, Z8
	VPANDQ  Z2, Z8, Z8
	VPSHUFB Z7, Z0, Z7
	VPSHUFB Z8, Z1, Z8
	VPXORQ  Z7, Z8, Z7

	VPANDQ  Z2, Z9, Z10
	VPSRLW  $4, Z9, Z11
	VPANDQ  Z2, Z11, Z11
	VPSHUFB Z10, Z0, Z10
	VPSHUFB Z11, Z1, Z11
	VPXORQ  Z10, Z11, Z10

	VPANDQ  Z2, Z12, Z13
	VPSRLW  $4, Z12, Z14
	VPANDQ  Z2, Z14, Z14
	VPSHUFB Z13, Z0, Z13
	VPSHUFB Z14, Z1, Z14
	VPXORQ  Z13, Z14, Z13

	VMOVDQU64 Z4, (DI)
	VMOVDQU64 Z7, 64(DI)
	VMOVDQU64 Z10, 128(DI)
	VMOVDQU64 Z13, 192(DI)

	ADDQ $256, SI
	ADDQ $256, DI
	SUBQ $256, CX
	CMPQ CX, $256
	JAE  mul512_loop256

mul512_64_check:
	CMPQ CX, $64
	JB   mul512_32_check

mul512_loop64:
	VMOVDQU64 (SI), Z3
	VPANDQ    Z2, Z3, Z4
	VPSRLW    $4, Z3, Z5
	VPANDQ    Z2, Z5, Z5
	VPSHUFB   Z4, Z0, Z4
	VPSHUFB   Z5, Z1, Z5
	VPXORQ    Z4, Z5, Z4
	VMOVDQU64 Z4, (DI)

	ADDQ $64, SI
	ADDQ $64, DI
	SUBQ $64, CX
	CMPQ CX, $64
	JAE  mul512_loop64

mul512_32_check:
	CMPQ CX, $32
	JB   mul512_done_vec

	VMOVDQU (SI), Y3
	VPAND   Y2, Y3, Y4
	VPSRLW  $4, Y3, Y5
	VPAND   Y2, Y5, Y5
	VPSHUFB Y4, Y0, Y4
	VPSHUFB Y5, Y1, Y5
	VPXOR   Y4, Y5, Y4
	VMOVDQU Y4, (DI)

	ADDQ $32, SI
	ADDQ $32, DI
	SUBQ $32, CX

mul512_done_vec:
	VZEROUPPER

mul512_tail_only:
	TESTQ CX, CX
	JZ    mul512_ret

mul512_scalar:
	MOVBLZX (SI), AX
	MOVQ    AX, DX
	ANDQ    $0x0f, AX
	SHRQ    $4, DX
	MOVBLZX (R8)(AX*1), AX
	XORB    (R9)(DX*1), AL
	MOVB    AL, (DI)
	INCQ    SI
	INCQ    DI
	DECQ    CX
	JNZ     mul512_scalar

mul512_ret:
	RET

// func xorBytesAVX512Asm(dst, a, b *byte, n int)
TEXT ·xorBytesAVX512Asm(SB), NOSPLIT, $0-32
	MOVQ dst+0(FP), DI
	MOVQ a+8(FP), SI
	MOVQ b+16(FP), DX
	MOVQ n+24(FP), CX

	CMPQ CX, $32
	JB   xor512_tail_only

	CMPQ CX, $256
	JB   xor512_64_check

	PCALIGN $32
xor512_loop256:
	VMOVDQU64 (SI), Z0
	VMOVDQU64 64(SI), Z1
	VMOVDQU64 128(SI), Z2
	VMOVDQU64 192(SI), Z3
	VPXORQ    (DX), Z0, Z0
	VPXORQ    64(DX), Z1, Z1
	VPXORQ    128(DX), Z2, Z2
	VPXORQ    192(DX), Z3, Z3
	VMOVDQU64 Z0, (DI)
	VMOVDQU64 Z1, 64(DI)
	VMOVDQU64 Z2, 128(DI)
	VMOVDQU64 Z3, 192(DI)

	ADDQ $256, SI
	ADDQ $256, DX
	ADDQ $256, DI
	SUBQ $256, CX
	CMPQ CX, $256
	JAE  xor512_loop256

xor512_64_check:
	CMPQ CX, $64
	JB   xor512_32_check

xor512_loop64:
	VMOVDQU64 (SI), Z0
	VPXORQ    (DX), Z0, Z0
	VMOVDQU64 Z0, (DI)

	ADDQ $64, SI
	ADDQ $64, DX
	ADDQ $64, DI
	SUBQ $64, CX
	CMPQ CX, $64
	JAE  xor512_loop64

xor512_32_check:
	CMPQ CX, $32
	JB   xor512_done_vec

	VMOVDQU (SI), Y0
	VPXOR   (DX), Y0, Y0
	VMOVDQU Y0, (DI)

	ADDQ $32, SI
	ADDQ $32, DX
	ADDQ $32, DI
	SUBQ $32, CX

xor512_done_vec:
	VZEROUPPER

xor512_tail_only:
	CMPQ CX, $8
	JB   xor512_scalar1_check

xor512_scalar8:
	MOVQ (SI), AX
	XORQ (DX), AX
	MOVQ AX, (DI)
	ADDQ $8, SI
	ADDQ $8, DX
	ADDQ $8, DI
	SUBQ $8, CX
	CMPQ CX, $8
	JAE  xor512_scalar8

xor512_scalar1_check:
	TESTQ CX, CX
	JZ    xor512_ret

xor512_scalar1:
	MOVBLZX (SI), AX
	XORB    (DX), AL
	MOVB    AL, (DI)
	INCQ    SI
	INCQ    DX
	INCQ    DI
	DECQ    CX
	JNZ     xor512_scalar1

xor512_ret:
	RET

// func toLowerASCIIAVX512Asm(dst, src *byte, n int)
TEXT ·toLowerASCIIAVX512Asm(SB), NOSPLIT, $0-24
	MOVQ dst+0(FP), DI
	MOVQ src+8(FP), SI
	MOVQ n+16(FP), CX

	CMPQ CX, $32
	JB   lower512_tail_only

	CMPQ CX, $64
	JB   lower512_32_only

	MOVL         $0x41, AX
	VPBROADCASTB AX, Z0            // 'A'
	MOVL         $25, AX
	VPBROADCASTB AX, Z1            // 'Z' - 'A'
	MOVL         $0x20, AX
	VPBROADCASTB AX, Z2            // 0x20

	CMPQ CX, $256
	JB   lower512_64_check

	PCALIGN $32
lower512_loop256:
	VMOVDQU64 (SI), Z3
	VMOVDQU64 64(SI), Z4
	VMOVDQU64 128(SI), Z5
	VMOVDQU64 192(SI), Z6

	VPSUBB Z0, Z3, Z7
	VPSUBB Z0, Z4, Z8
	VPSUBB Z0, Z5, Z9
	VPSUBB Z0, Z6, Z10

	VPCMPUB $2, Z1, Z7, K1
	VPCMPUB $2, Z1, Z8, K2
	VPCMPUB $2, Z1, Z9, K3
	VPCMPUB $2, Z1, Z10, K4

	VPADDB Z2, Z3, K1, Z3
	VPADDB Z2, Z4, K2, Z4
	VPADDB Z2, Z5, K3, Z5
	VPADDB Z2, Z6, K4, Z6

	VMOVDQU64 Z3, (DI)
	VMOVDQU64 Z4, 64(DI)
	VMOVDQU64 Z5, 128(DI)
	VMOVDQU64 Z6, 192(DI)

	ADDQ $256, SI
	ADDQ $256, DI
	SUBQ $256, CX
	CMPQ CX, $256
	JAE  lower512_loop256

lower512_64_check:
	CMPQ CX, $64
	JB   lower512_done_zmm

lower512_loop64:
	VMOVDQU64 (SI), Z3
	VPSUBB    Z0, Z3, Z7
	VPCMPUB   $2, Z1, Z7, K1
	VPADDB    Z2, Z3, K1, Z3
	VMOVDQU64 Z3, (DI)

	ADDQ $64, SI
	ADDQ $64, DI
	SUBQ $64, CX
	CMPQ CX, $64
	JAE  lower512_loop64

lower512_done_zmm:
	CMPQ CX, $32
	JB   lower512_vzeroupper

lower512_32_only:
	MOVL         $0x3f3f3f3f, AX
	MOVD         AX, X0
	VPBROADCASTD X0, Y0
	MOVL         $0x9a9a9a9a, AX
	MOVD         AX, X1
	VPBROADCASTD X1, Y1
	MOVL         $0x20202020, AX
	MOVD         AX, X2
	VPBROADCASTD X2, Y2

	VMOVDQU  (SI), Y3
	VPADDB   Y0, Y3, Y4
	VPCMPGTB Y4, Y1, Y4
	VPAND    Y2, Y4, Y4
	VPOR     Y4, Y3, Y3
	VMOVDQU  Y3, (DI)

	ADDQ $32, SI
	ADDQ $32, DI
	SUBQ $32, CX

lower512_vzeroupper:
	VZEROUPPER

lower512_tail_only:
	TESTQ CX, CX
	JZ    lower512_ret

lower512_scalar:
	MOVBLZX (SI), AX
	LEAL    -0x41(AX), DX
	CMPB    DL, $25
	JA      lower512_store
	ORL     $0x20, AX

lower512_store:
	MOVB AL, (DI)
	INCQ SI
	INCQ DI
	DECQ CX
	JNZ  lower512_scalar

lower512_ret:
	RET

// func hasZeroByteAVX512Asm(data *byte, n int) bool
TEXT ·hasZeroByteAVX512Asm(SB), NOSPLIT, $0-17
	MOVQ data+0(FP), SI
	MOVQ n+8(FP), CX

	CMPQ CX, $32
	JB   haszero512_tail_only

	VPXORQ Z0, Z0, Z0

	CMPQ CX, $256
	JB   haszero512_64_check

	PCALIGN $32
haszero512_loop256:
	VMOVDQU64 (SI), Z1
	VPMINUB   64(SI), Z1, Z1
	VMOVDQU64 128(SI), Z2
	VPMINUB   192(SI), Z2, Z2
	VPMINUB   Z2, Z1, Z1
	VPCMPEQB  Z0, Z1, K1
	KORTESTQ  K1, K1
	JNZ       haszero512_true_vzeroupper

	ADDQ $256, SI
	SUBQ $256, CX
	CMPQ CX, $256
	JAE  haszero512_loop256

haszero512_64_check:
	CMPQ CX, $64
	JB   haszero512_32_check

haszero512_loop64:
	VMOVDQU64 (SI), Z1
	VPCMPEQB  Z0, Z1, K1
	KORTESTQ  K1, K1
	JNZ       haszero512_true_vzeroupper

	ADDQ $64, SI
	SUBQ $64, CX
	CMPQ CX, $64
	JAE  haszero512_loop64

haszero512_32_check:
	CMPQ CX, $32
	JB   haszero512_done_vec

	VMOVDQU   (SI), Y1
	VPCMPEQB  Y0, Y1, Y1
	VPMOVMSKB Y1, AX
	TESTL     AX, AX
	JNZ       haszero512_true_vzeroupper

	ADDQ $32, SI
	SUBQ $32, CX

haszero512_done_vec:
	VZEROUPPER

haszero512_tail_only:
	TESTQ CX, CX
	JZ    haszero512_false

haszero512_scalar:
	CMPB (SI), $0
	JE   haszero512_true
	INCQ SI
	DECQ CX
	JNZ  haszero512_scalar

haszero512_false:
	MOVB $0, ret+16(FP)
	RET

haszero512_true_vzeroupper:
	VZEROUPPER

haszero512_true:
	MOVB $1, ret+16(FP)
	RET

// func isAllZeroAVX512Asm(data *byte, n int) bool
TEXT ·isAllZeroAVX512Asm(SB), NOSPLIT, $0-17
	MOVQ data+0(FP), SI
	MOVQ n+8(FP), CX

	CMPQ CX, $32
	JB   allzero512_tail_only

	CMPQ CX, $256
	JB   allzero512_64_check

	PCALIGN $32
allzero512_loop256:
	VMOVDQU64 (SI), Z0
	VMOVDQU64 64(SI), Z1
	VPORQ     128(SI), Z0, Z0
	VPORQ     192(SI), Z1, Z1
	VPORQ     Z1, Z0, Z0
	VPTESTMB  Z0, Z0, K1
	KORTESTQ  K1, K1
	JNZ       allzero512_false_vzeroupper

	ADDQ $256, SI
	SUBQ $256, CX
	CMPQ CX, $256
	JAE  allzero512_loop256

allzero512_64_check:
	CMPQ CX, $64
	JB   allzero512_32_check

allzero512_loop64:
	VMOVDQU64 (SI), Z0
	VPTESTMB  Z0, Z0, K1
	KORTESTQ  K1, K1
	JNZ       allzero512_false_vzeroupper

	ADDQ $64, SI
	SUBQ $64, CX
	CMPQ CX, $64
	JAE  allzero512_loop64

allzero512_32_check:
	CMPQ CX, $32
	JB   allzero512_done_vec

	VMOVDQU (SI), Y0
	VPTEST  Y0, Y0
	JNZ     allzero512_false_vzeroupper

	ADDQ $32, SI
	SUBQ $32, CX

allzero512_done_vec:
	VZEROUPPER

allzero512_tail_only:
	TESTQ CX, CX
	JZ    allzero512_true

allzero512_scalar:
	CMPB (SI), $0
	JNE  allzero512_false
	INCQ SI
	DECQ CX
	JNZ  allzero512_scalar

allzero512_true:
	MOVB $1, ret+16(FP)
	RET

allzero512_false_vzeroupper:
	VZEROUPPER

allzero512_false:
	MOVB $0, ret+16(FP)
	RET

// func isValidASCIIAVX512Asm(data *byte, n int) bool
TEXT ·isValidASCIIAVX512Asm(SB), NOSPLIT, $0-17
	MOVQ data+0(FP), SI
	MOVQ n+8(FP), CX

	CMPQ CX, $32
	JB   validascii512_tail_only

	MOVL         $0x80, AX
	VPBROADCASTB AX, Z2

	CMPQ CX, $256
	JB   validascii512_64_check

	PCALIGN $32
validascii512_loop256:
	VMOVDQU64 (SI), Z0
	VPORQ     64(SI), Z0, Z0
	VMOVDQU64 128(SI), Z1
	VPORQ     192(SI), Z1, Z1
	VPORQ     Z1, Z0, Z0
	VPTESTMB  Z2, Z0, K1
	KORTESTQ  K1, K1
	JNZ       validascii512_false_vzeroupper

	ADDQ $256, SI
	SUBQ $256, CX
	CMPQ CX, $256
	JAE  validascii512_loop256

validascii512_64_check:
	CMPQ CX, $64
	JB   validascii512_32_check

validascii512_loop64:
	VMOVDQU64 (SI), Z0
	VPTESTMB  Z2, Z0, K1
	KORTESTQ  K1, K1
	JNZ       validascii512_false_vzeroupper

	ADDQ $64, SI
	SUBQ $64, CX
	CMPQ CX, $64
	JAE  validascii512_loop64

validascii512_32_check:
	CMPQ CX, $32
	JB   validascii512_done_vec

	VMOVDQU   (SI), Y0
	VPMOVMSKB Y0, AX
	TESTL     AX, AX
	JNZ       validascii512_false_vzeroupper

	ADDQ $32, SI
	SUBQ $32, CX

validascii512_done_vec:
	VZEROUPPER

validascii512_tail_only:
	TESTQ CX, CX
	JZ    validascii512_true

validascii512_scalar:
	TESTB $0x80, (SI)
	JNZ   validascii512_false
	INCQ  SI
	DECQ  CX
	JNZ   validascii512_scalar

validascii512_true:
	MOVB $1, ret+16(FP)
	RET

validascii512_false_vzeroupper:
	VZEROUPPER

validascii512_false:
	MOVB $0, ret+16(FP)
	RET

// func hasControlOrNonASCIIAVX512Asm(data *byte, n int) bool
TEXT ·hasControlOrNonASCIIAVX512Asm(SB), NOSPLIT, $0-17
	MOVQ data+0(FP), SI
	MOVQ n+8(FP), CX

	CMPQ CX, $32
	JB   ctrl512_tail_only

	MOVL         $0x20, AX
	VPBROADCASTB AX, Z0
	MOVL         $0x5e, AX
	VPBROADCASTB AX, Z1

	CMPQ CX, $256
	JB   ctrl512_64_check

	PCALIGN $32
ctrl512_loop256:
	VMOVDQU64 (SI), Z2
	VMOVDQU64 64(SI), Z3
	VMOVDQU64 128(SI), Z4
	VMOVDQU64 192(SI), Z5
	VPSUBB    Z0, Z2, Z2
	VPSUBB    Z0, Z3, Z3
	VPSUBB    Z0, Z4, Z4
	VPSUBB    Z0, Z5, Z5
	VPMAXUB   Z3, Z2, Z2
	VPMAXUB   Z5, Z4, Z4
	VPMAXUB   Z4, Z2, Z2
	VPCMPUB   $6, Z1, Z2, K1
	KORTESTQ  K1, K1
	JNZ       ctrl512_true_vzeroupper

	ADDQ $256, SI
	SUBQ $256, CX
	CMPQ CX, $256
	JAE  ctrl512_loop256

ctrl512_64_check:
	CMPQ CX, $64
	JB   ctrl512_32_check

ctrl512_loop64:
	VMOVDQU64 (SI), Z2
	VPSUBB    Z0, Z2, Z2
	VPCMPUB   $6, Z1, Z2, K1
	KORTESTQ  K1, K1
	JNZ       ctrl512_true_vzeroupper

	ADDQ $64, SI
	SUBQ $64, CX
	CMPQ CX, $64
	JAE  ctrl512_loop64

ctrl512_32_check:
	CMPQ CX, $32
	JB   ctrl512_done_vec

	VMOVDQU  (SI), Y2
	VPSUBB   Y0, Y2, Y2
	VPSUBUSB Y1, Y2, Y2
	VPTEST   Y2, Y2
	JNZ      ctrl512_true_vzeroupper

	ADDQ $32, SI
	SUBQ $32, CX

ctrl512_done_vec:
	VZEROUPPER

ctrl512_tail_only:
	TESTQ CX, CX
	JZ    ctrl512_false

ctrl512_scalar:
	MOVBLZX (SI), AX
	SUBB    $0x20, AL
	CMPB    AL, $0x5e
	JA      ctrl512_true
	INCQ    SI
	DECQ    CX
	JNZ     ctrl512_scalar

ctrl512_false:
	MOVB $0, ret+16(FP)
	RET

ctrl512_true_vzeroupper:
	VZEROUPPER

ctrl512_true:
	MOVB $1, ret+16(FP)
	RET

// func countByteAVX512Asm(data *byte, n int, c byte) int
TEXT ·countByteAVX512Asm(SB), NOSPLIT, $0-32
	MOVQ    data+0(FP), SI
	MOVQ    n+8(FP), CX
	MOVBLZX c+16(FP), AX
	XORQ    R8, R8
	XORQ    R9, R9

	CMPQ CX, $32
	JB   count512_tail_only

	VPBROADCASTB AX, Z0

	CMPQ CX, $256
	JB   count512_64_check

	PCALIGN $32
count512_loop256:
	VPCMPEQB (SI), Z0, K1
	VPCMPEQB 64(SI), Z0, K2
	VPCMPEQB 128(SI), Z0, K3
	VPCMPEQB 192(SI), Z0, K4
	KMOVQ    K1, AX
	KMOVQ    K2, DX
	KMOVQ    K3, R10
	KMOVQ    K4, R11
	POPCNTQ  AX, AX
	POPCNTQ  DX, DX
	POPCNTQ  R10, R10
	POPCNTQ  R11, R11
	ADDQ     AX, R8
	ADDQ     DX, R9
	ADDQ     R10, R8
	ADDQ     R11, R9

	ADDQ $256, SI
	SUBQ $256, CX
	CMPQ CX, $256
	JAE  count512_loop256

count512_64_check:
	CMPQ CX, $64
	JB   count512_32_check

count512_loop64:
	VPCMPEQB (SI), Z0, K1
	KMOVQ    K1, AX
	POPCNTQ  AX, AX
	ADDQ     AX, R8

	ADDQ $64, SI
	SUBQ $64, CX
	CMPQ CX, $64
	JAE  count512_loop64

count512_32_check:
	CMPQ CX, $32
	JB   count512_done_vec

	VMOVDQU   (SI), Y1
	VPCMPEQB  Y0, Y1, Y1
	VPMOVMSKB Y1, AX
	POPCNTL   AX, AX
	ADDQ      AX, R8

	ADDQ $32, SI
	SUBQ $32, CX

count512_done_vec:
	VZEROUPPER
	ADDQ R9, R8

count512_tail_only:
	TESTQ CX, CX
	JZ    count512_ret

	MOVBLZX c+16(FP), DX

count512_scalar:
	CMPB (SI), DL
	JNE  2(PC)
	INCQ R8
	INCQ SI
	DECQ CX
	JNZ  count512_scalar

count512_ret:
	MOVQ R8, ret+24(FP)
	RET

// func equalPrefixLenAVX512Asm(a, b *byte, n int) int
TEXT ·equalPrefixLenAVX512Asm(SB), NOSPLIT, $0-32
	MOVQ a+0(FP), SI
	MOVQ b+8(FP), DI
	MOVQ n+16(FP), CX
	MOVQ SI, R8

	CMPQ CX, $32
	JB   eqpref512_tail_only

	CMPQ CX, $128
	JB   eqpref512_64_check

	PCALIGN $32
eqpref512_loop128:
	VMOVDQU64 (SI), Z0
	VPCMPUB   $4, (DI), Z0, K1
	VMOVDQU64 64(SI), Z1
	VPCMPUB   $4, 64(DI), Z1, K2
	KORQ      K2, K1, K3
	KORTESTQ  K3, K3
	JNZ       eqpref512_found128

	ADDQ $128, SI
	ADDQ $128, DI
	SUBQ $128, CX
	CMPQ CX, $128
	JAE  eqpref512_loop128

eqpref512_64_check:
	CMPQ CX, $64
	JB   eqpref512_32_check

	VMOVDQU64 (SI), Z0
	VPCMPUB   $4, (DI), Z0, K1
	KMOVQ     K1, AX
	TESTQ     AX, AX
	JNZ       eqpref512_found

	ADDQ $64, SI
	ADDQ $64, DI
	SUBQ $64, CX

eqpref512_32_check:
	CMPQ CX, $32
	JB   eqpref512_done_vec

	VMOVDQU   (SI), Y0
	VPCMPEQB  (DI), Y0, Y0
	VPMOVMSKB Y0, AX
	XORL      $0xffffffff, AX
	JNZ       eqpref512_found32

	ADDQ $32, SI
	ADDQ $32, DI
	SUBQ $32, CX

eqpref512_done_vec:
	VZEROUPPER

eqpref512_tail_only:
	TESTQ CX, CX
	JZ    eqpref512_done

eqpref512_scalar:
	MOVBLZX (SI), AX
	CMPB    AL, (DI)
	JNE     eqpref512_done
	INCQ    SI
	INCQ    DI
	DECQ    CX
	JNZ     eqpref512_scalar

eqpref512_done:
	SUBQ R8, SI
	MOVQ SI, ret+24(FP)
	RET

eqpref512_found128:
	KMOVQ K1, AX
	TESTQ AX, AX
	JNZ   eqpref512_found
	KMOVQ K2, AX
	ADDQ  $64, SI

eqpref512_found:
	BSFQ AX, AX
	SUBQ R8, SI
	ADDQ SI, AX
	MOVQ AX, ret+24(FP)
	VZEROUPPER
	RET

eqpref512_found32:
	BSFL AX, AX
	SUBQ R8, SI
	ADDQ SI, AX
	MOVQ AX, ret+24(FP)
	VZEROUPPER
	RET

// func indexFoldPairAVX512Asm(hFirst, hLast *byte, n int, packed uint64) int
TEXT ·indexFoldPairAVX512Asm(SB), NOSPLIT, $0-40
	MOVQ hFirst+0(FP), SI
	MOVQ hLast+8(FP), DX
	MOVQ n+16(FP), CX
	MOVQ packed+24(FP), AX
	MOVQ SI, R8

	CMPQ CX, $32
	JB   foldpair512_tail_only

	VPBROADCASTB AX, Z0            // firstLo
	SHRQ         $8, AX
	VPBROADCASTB AX, Z1            // firstHi
	SHRQ         $8, AX
	VPBROADCASTB AX, Z2            // lastLo
	SHRQ         $8, AX
	VPBROADCASTB AX, Z3            // lastHi

	CMPQ CX, $128
	JB   foldpair512_64_check

	PCALIGN $32
foldpair512_loop128:
	VMOVDQU64 (SI), Z4
	VPCMPEQB  Z0, Z4, K1
	VPCMPEQB  Z1, Z4, K2
	KORQ      K2, K1, K1
	VMOVDQU64 (DX), Z5
	VPCMPEQB  Z2, Z5, K3
	VPCMPEQB  Z3, Z5, K4
	KORQ      K4, K3, K3
	KANDQ     K3, K1, K1

	VMOVDQU64 64(SI), Z6
	VPCMPEQB  Z0, Z6, K5
	VPCMPEQB  Z1, Z6, K6
	KORQ      K6, K5, K5
	VMOVDQU64 64(DX), Z7
	VPCMPEQB  Z2, Z7, K6
	VPCMPEQB  Z3, Z7, K7
	KORQ      K7, K6, K6
	KANDQ     K6, K5, K5

	KORQ     K5, K1, K7
	KORTESTQ K7, K7
	JNZ      foldpair512_found128

	ADDQ $128, SI
	ADDQ $128, DX
	SUBQ $128, CX
	CMPQ CX, $128
	JAE  foldpair512_loop128

foldpair512_64_check:
	CMPQ CX, $64
	JB   foldpair512_32_check

	VMOVDQU64 (SI), Z4
	VPCMPEQB  Z0, Z4, K1
	VPCMPEQB  Z1, Z4, K2
	KORQ      K2, K1, K1
	VMOVDQU64 (DX), Z5
	VPCMPEQB  Z2, Z5, K3
	VPCMPEQB  Z3, Z5, K4
	KORQ      K4, K3, K3
	KANDQ     K3, K1, K1
	KORTESTQ  K1, K1
	JNZ       foldpair512_found64

	ADDQ $64, SI
	ADDQ $64, DX
	SUBQ $64, CX

foldpair512_32_check:
	CMPQ CX, $32
	JB   foldpair512_done_vec

	VMOVDQU   (SI), Y4
	VPCMPEQB  Y0, Y4, Y5
	VPCMPEQB  Y1, Y4, Y4
	VPOR      Y4, Y5, Y5
	VMOVDQU   (DX), Y6
	VPCMPEQB  Y2, Y6, Y7
	VPCMPEQB  Y3, Y6, Y6
	VPOR      Y6, Y7, Y7
	VPAND     Y7, Y5, Y5
	VPMOVMSKB Y5, AX
	TESTL     AX, AX
	JNZ       foldpair512_found32

	ADDQ $32, SI
	ADDQ $32, DX
	SUBQ $32, CX

foldpair512_done_vec:
	VZEROUPPER

foldpair512_tail_only:
	TESTQ CX, CX
	JZ    foldpair512_not_found

	MOVQ packed+24(FP), R9

foldpair512_scalar:
	MOVBLZX (SI), AX
	CMPB    AL, R9
	JE      foldpair512_check_last
	MOVQ    R9, R10
	SHRQ    $8, R10
	CMPB    AL, R10
	JNE     foldpair512_next

foldpair512_check_last:
	MOVBLZX (DX), AX
	MOVQ    R9, R10
	SHRQ    $16, R10
	CMPB    AL, R10
	JE      foldpair512_scalar_hit
	SHRQ    $8, R10
	CMPB    AL, R10
	JE      foldpair512_scalar_hit

foldpair512_next:
	INCQ SI
	INCQ DX
	DECQ CX
	JNZ  foldpair512_scalar

foldpair512_not_found:
	MOVQ $-1, ret+32(FP)
	RET

foldpair512_scalar_hit:
	SUBQ R8, SI
	MOVQ SI, ret+32(FP)
	RET

foldpair512_found128:
	KMOVQ K1, AX
	TESTQ AX, AX
	JNZ   foldpair512_found_ax
	KMOVQ K5, AX
	ADDQ  $64, SI
	JMP   foldpair512_found_ax

foldpair512_found64:
	KMOVQ K1, AX

foldpair512_found_ax:
	BSFQ AX, AX
	SUBQ R8, SI
	ADDQ SI, AX
	MOVQ AX, ret+32(FP)
	VZEROUPPER
	RET

foldpair512_found32:
	BSFL AX, AX
	SUBQ R8, SI
	ADDQ SI, AX
	MOVQ AX, ret+32(FP)
	VZEROUPPER
	RET
