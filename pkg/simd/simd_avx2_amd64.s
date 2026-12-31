// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build amd64 && !purego

#include "textflag.h"

// func mulAddGF256AVX2Asm(dst, src, low, high *byte, n int)
TEXT ·mulAddGF256AVX2Asm(SB), NOSPLIT, $0-40
	MOVQ dst+0(FP), DI
	MOVQ src+8(FP), SI
	MOVQ low+16(FP), R8
	MOVQ high+24(FP), R9
	MOVQ n+32(FP), CX

	CMPQ CX, $32
	JB   muladd_tail_only

	VBROADCASTI128 (R8), Y0
	VBROADCASTI128 (R9), Y1
	MOVL           $0x0f0f0f0f, AX
	MOVD           AX, X2
	VPBROADCASTD   X2, Y2

	CMPQ CX, $64
	JB   muladd_32_check

	PCALIGN $32
muladd_loop64:
	VMOVDQU (SI), Y3
	VMOVDQU 32(SI), Y6

	VPAND   Y2, Y3, Y4
	VPSRLW  $4, Y3, Y5
	VPAND   Y2, Y5, Y5
	VPSHUFB Y4, Y0, Y4
	VPSHUFB Y5, Y1, Y5
	VPXOR   Y4, Y5, Y4

	VPAND   Y2, Y6, Y7
	VPSRLW  $4, Y6, Y8
	VPAND   Y2, Y8, Y8
	VPSHUFB Y7, Y0, Y7
	VPSHUFB Y8, Y1, Y8
	VPXOR   Y7, Y8, Y7

	VPXOR   (DI), Y4, Y4
	VMOVDQU Y4, (DI)
	VPXOR   32(DI), Y7, Y7
	VMOVDQU Y7, 32(DI)

	ADDQ $64, SI
	ADDQ $64, DI
	SUBQ $64, CX
	CMPQ CX, $64
	JAE  muladd_loop64

muladd_32_check:
	CMPQ CX, $32
	JB   muladd_done_vec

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

muladd_done_vec:
	VZEROUPPER

muladd_tail_only:
	TESTQ CX, CX
	JZ    muladd_ret

muladd_scalar:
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
	JNZ     muladd_scalar

muladd_ret:
	RET

// func mulGF256AVX2Asm(dst, src, low, high *byte, n int)
TEXT ·mulGF256AVX2Asm(SB), NOSPLIT, $0-40
	MOVQ dst+0(FP), DI
	MOVQ src+8(FP), SI
	MOVQ low+16(FP), R8
	MOVQ high+24(FP), R9
	MOVQ n+32(FP), CX

	CMPQ CX, $32
	JB   mul_tail_only

	VBROADCASTI128 (R8), Y0
	VBROADCASTI128 (R9), Y1
	MOVL           $0x0f0f0f0f, AX
	MOVD           AX, X2
	VPBROADCASTD   X2, Y2

	CMPQ CX, $64
	JB   mul_32_check

	PCALIGN $32
mul_loop64:
	VMOVDQU (SI), Y3
	VMOVDQU 32(SI), Y6

	VPAND   Y2, Y3, Y4
	VPSRLW  $4, Y3, Y5
	VPAND   Y2, Y5, Y5
	VPSHUFB Y4, Y0, Y4
	VPSHUFB Y5, Y1, Y5
	VPXOR   Y4, Y5, Y4

	VPAND   Y2, Y6, Y7
	VPSRLW  $4, Y6, Y8
	VPAND   Y2, Y8, Y8
	VPSHUFB Y7, Y0, Y7
	VPSHUFB Y8, Y1, Y8
	VPXOR   Y7, Y8, Y7

	VMOVDQU Y4, (DI)
	VMOVDQU Y7, 32(DI)

	ADDQ $64, SI
	ADDQ $64, DI
	SUBQ $64, CX
	CMPQ CX, $64
	JAE  mul_loop64

mul_32_check:
	CMPQ CX, $32
	JB   mul_done_vec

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

mul_done_vec:
	VZEROUPPER

mul_tail_only:
	TESTQ CX, CX
	JZ    mul_ret

mul_scalar:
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
	JNZ     mul_scalar

mul_ret:
	RET

// func xorBytesAVX2Asm(dst, a, b *byte, n int)
TEXT ·xorBytesAVX2Asm(SB), NOSPLIT, $0-32
	MOVQ dst+0(FP), DI
	MOVQ a+8(FP), SI
	MOVQ b+16(FP), DX
	MOVQ n+24(FP), CX

	CMPQ CX, $32
	JB   xor_tail_only

	CMPQ CX, $128
	JB   xor_64_check

	PCALIGN $32
xor_loop128:
	VMOVDQU (SI), Y0
	VMOVDQU 32(SI), Y1
	VMOVDQU 64(SI), Y2
	VMOVDQU 96(SI), Y3
	VPXOR   (DX), Y0, Y0
	VPXOR   32(DX), Y1, Y1
	VPXOR   64(DX), Y2, Y2
	VPXOR   96(DX), Y3, Y3
	VMOVDQU Y0, (DI)
	VMOVDQU Y1, 32(DI)
	VMOVDQU Y2, 64(DI)
	VMOVDQU Y3, 96(DI)

	ADDQ $128, SI
	ADDQ $128, DX
	ADDQ $128, DI
	SUBQ $128, CX
	CMPQ CX, $128
	JAE  xor_loop128

xor_64_check:
	CMPQ CX, $64
	JB   xor_32_check

	VMOVDQU (SI), Y0
	VMOVDQU 32(SI), Y1
	VPXOR   (DX), Y0, Y0
	VPXOR   32(DX), Y1, Y1
	VMOVDQU Y0, (DI)
	VMOVDQU Y1, 32(DI)

	ADDQ $64, SI
	ADDQ $64, DX
	ADDQ $64, DI
	SUBQ $64, CX

xor_32_check:
	CMPQ CX, $32
	JB   xor_done_vec

	VMOVDQU (SI), Y0
	VPXOR   (DX), Y0, Y0
	VMOVDQU Y0, (DI)

	ADDQ $32, SI
	ADDQ $32, DX
	ADDQ $32, DI
	SUBQ $32, CX

xor_done_vec:
	VZEROUPPER

xor_tail_only:
	CMPQ CX, $8
	JB   xor_scalar1_check

xor_scalar8:
	MOVQ (SI), AX
	XORQ (DX), AX
	MOVQ AX, (DI)
	ADDQ $8, SI
	ADDQ $8, DX
	ADDQ $8, DI
	SUBQ $8, CX
	CMPQ CX, $8
	JAE  xor_scalar8

xor_scalar1_check:
	TESTQ CX, CX
	JZ    xor_ret

xor_scalar1:
	MOVBLZX (SI), AX
	XORB    (DX), AL
	MOVB    AL, (DI)
	INCQ    SI
	INCQ    DX
	INCQ    DI
	DECQ    CX
	JNZ     xor_scalar1

xor_ret:
	RET

// func toLowerASCIIAVX2Asm(dst, src *byte, n int)
TEXT ·toLowerASCIIAVX2Asm(SB), NOSPLIT, $0-24
	MOVQ dst+0(FP), DI
	MOVQ src+8(FP), SI
	MOVQ n+16(FP), CX

	CMPQ CX, $32
	JB   lower_tail_only

	MOVL         $0x3f3f3f3f, AX
	MOVD         AX, X0
	VPBROADCASTD X0, Y0            // 0x3f bias ('\x80' - 'A')
	MOVL         $0x9a9a9a9a, AX
	MOVD         AX, X1
	VPBROADCASTD X1, Y1            // 0x9a (-102 signed int8 threshold)
	MOVL         $0x20202020, AX
	MOVD         AX, X2
	VPBROADCASTD X2, Y2            // 0x20 case bit

	CMPQ CX, $64
	JB   lower_32_check

	PCALIGN $32
lower_loop64:
	VMOVDQU  (SI), Y3
	VMOVDQU  32(SI), Y6
	VPADDB   Y0, Y3, Y4
	VPADDB   Y0, Y6, Y7
	VPCMPGTB Y4, Y1, Y4
	VPCMPGTB Y7, Y1, Y7
	VPAND    Y2, Y4, Y4
	VPAND    Y2, Y7, Y7
	VPOR     Y4, Y3, Y3
	VPOR     Y7, Y6, Y6
	VMOVDQU  Y3, (DI)
	VMOVDQU  Y6, 32(DI)

	ADDQ $64, SI
	ADDQ $64, DI
	SUBQ $64, CX
	CMPQ CX, $64
	JAE  lower_loop64

lower_32_check:
	CMPQ CX, $32
	JB   lower_done_vec

	VMOVDQU  (SI), Y3
	VPADDB   Y0, Y3, Y4
	VPCMPGTB Y4, Y1, Y4
	VPAND    Y2, Y4, Y4
	VPOR     Y4, Y3, Y3
	VMOVDQU  Y3, (DI)

	ADDQ $32, SI
	ADDQ $32, DI
	SUBQ $32, CX

lower_done_vec:
	VZEROUPPER

lower_tail_only:
	TESTQ CX, CX
	JZ    lower_ret

lower_scalar:
	MOVBLZX (SI), AX
	LEAL    -0x41(AX), DX
	CMPB    DL, $25
	JA      lower_store
	ORL     $0x20, AX

lower_store:
	MOVB AL, (DI)
	INCQ SI
	INCQ DI
	DECQ CX
	JNZ  lower_scalar

lower_ret:
	RET

// func hasZeroByteAVX2Asm(data *byte, n int) bool
TEXT ·hasZeroByteAVX2Asm(SB), NOSPLIT, $0-17
	MOVQ data+0(FP), SI
	MOVQ n+8(FP), CX

	CMPQ CX, $32
	JB   haszero_tail_only

	VPXOR Y0, Y0, Y0

	CMPQ CX, $128
	JB   haszero_64_check

	PCALIGN $32
haszero_loop128:
	VMOVDQU   (SI), Y1
	VPMINUB   32(SI), Y1, Y1
	VMOVDQU   64(SI), Y2
	VPMINUB   96(SI), Y2, Y2
	VPMINUB   Y2, Y1, Y1
	VPCMPEQB  Y0, Y1, Y1
	VPMOVMSKB Y1, AX
	TESTL     AX, AX
	JNZ       haszero_true_vzeroupper

	ADDQ $128, SI
	SUBQ $128, CX
	CMPQ CX, $128
	JAE  haszero_loop128

haszero_64_check:
	CMPQ CX, $64
	JB   haszero_32_check

	VMOVDQU   (SI), Y1
	VPMINUB   32(SI), Y1, Y1
	VPCMPEQB  Y0, Y1, Y1
	VPMOVMSKB Y1, AX
	TESTL     AX, AX
	JNZ       haszero_true_vzeroupper

	ADDQ $64, SI
	SUBQ $64, CX

haszero_32_check:
	CMPQ CX, $32
	JB   haszero_done_vec

	VMOVDQU   (SI), Y1
	VPCMPEQB  Y0, Y1, Y1
	VPMOVMSKB Y1, AX
	TESTL     AX, AX
	JNZ       haszero_true_vzeroupper

	ADDQ $32, SI
	SUBQ $32, CX

haszero_done_vec:
	VZEROUPPER

haszero_tail_only:
	TESTQ CX, CX
	JZ    haszero_false

haszero_scalar:
	CMPB (SI), $0
	JE   haszero_true
	INCQ SI
	DECQ CX
	JNZ  haszero_scalar

haszero_false:
	MOVB $0, ret+16(FP)
	RET

haszero_true_vzeroupper:
	VZEROUPPER

haszero_true:
	MOVB $1, ret+16(FP)
	RET

// func isAllZeroAVX2Asm(data *byte, n int) bool
TEXT ·isAllZeroAVX2Asm(SB), NOSPLIT, $0-17
	MOVQ data+0(FP), SI
	MOVQ n+8(FP), CX

	CMPQ CX, $32
	JB   allzero_tail_only

	CMPQ CX, $128
	JB   allzero_64_check

	PCALIGN $32
allzero_loop128:
	VMOVDQU (SI), Y0
	VMOVDQU 32(SI), Y1
	VPOR    64(SI), Y0, Y0
	VPOR    96(SI), Y1, Y1
	VPOR    Y1, Y0, Y0
	VPTEST  Y0, Y0
	JNZ     allzero_false_vzeroupper

	ADDQ $128, SI
	SUBQ $128, CX
	CMPQ CX, $128
	JAE  allzero_loop128

allzero_64_check:
	CMPQ CX, $64
	JB   allzero_32_check

	VMOVDQU (SI), Y0
	VPOR    32(SI), Y0, Y0
	VPTEST  Y0, Y0
	JNZ     allzero_false_vzeroupper

	ADDQ $64, SI
	SUBQ $64, CX

allzero_32_check:
	CMPQ CX, $32
	JB   allzero_done_vec

	VMOVDQU (SI), Y0
	VPTEST  Y0, Y0
	JNZ     allzero_false_vzeroupper

	ADDQ $32, SI
	SUBQ $32, CX

allzero_done_vec:
	VZEROUPPER

allzero_tail_only:
	TESTQ CX, CX
	JZ    allzero_true

allzero_scalar:
	CMPB (SI), $0
	JNE  allzero_false
	INCQ SI
	DECQ CX
	JNZ  allzero_scalar

allzero_true:
	MOVB $1, ret+16(FP)
	RET

allzero_false_vzeroupper:
	VZEROUPPER

allzero_false:
	MOVB $0, ret+16(FP)
	RET

// func equalPrefixLenAVX2Asm(a, b *byte, n int) int
TEXT ·equalPrefixLenAVX2Asm(SB), NOSPLIT, $0-32
	MOVQ a+0(FP), SI
	MOVQ b+8(FP), DI
	MOVQ n+16(FP), CX
	MOVQ SI, R8

	CMPQ CX, $32
	JB   eqpref_tail_only

	CMPQ CX, $64
	JB   eqpref_32_check

	PCALIGN $32
eqpref_loop64:
	VMOVDQU   (SI), Y0
	VPCMPEQB  (DI), Y0, Y0
	VPMOVMSKB Y0, AX
	XORL      $0xffffffff, AX
	JNZ       eqpref_found

	VMOVDQU   32(SI), Y1
	VPCMPEQB  32(DI), Y1, Y1
	VPMOVMSKB Y1, AX
	XORL      $0xffffffff, AX
	JNZ       eqpref_found32

	ADDQ $64, SI
	ADDQ $64, DI
	SUBQ $64, CX
	CMPQ CX, $64
	JAE  eqpref_loop64

eqpref_32_check:
	CMPQ CX, $32
	JB   eqpref_done_vec

	VMOVDQU   (SI), Y0
	VPCMPEQB  (DI), Y0, Y0
	VPMOVMSKB Y0, AX
	XORL      $0xffffffff, AX
	JNZ       eqpref_found

	ADDQ $32, SI
	ADDQ $32, DI
	SUBQ $32, CX

eqpref_done_vec:
	VZEROUPPER

eqpref_tail_only:
	TESTQ CX, CX
	JZ    eqpref_done

eqpref_scalar:
	MOVBLZX (SI), AX
	CMPB    AL, (DI)
	JNE     eqpref_done
	INCQ    SI
	INCQ    DI
	DECQ    CX
	JNZ     eqpref_scalar

eqpref_done:
	SUBQ R8, SI
	MOVQ SI, ret+24(FP)
	RET

eqpref_found32:
	ADDQ $32, SI

eqpref_found:
	BSFL AX, AX
	SUBQ R8, SI
	ADDQ SI, AX
	MOVQ AX, ret+24(FP)
	VZEROUPPER
	RET

// func isValidASCIIAVX2Asm(data *byte, n int) bool
TEXT ·isValidASCIIAVX2Asm(SB), NOSPLIT, $0-17
	MOVQ data+0(FP), SI
	MOVQ n+8(FP), CX

	CMPQ CX, $32
	JB   validascii_tail_only

	CMPQ CX, $128
	JB   validascii_64_check

	PCALIGN $32
validascii_loop128:
	VMOVDQU   (SI), Y0
	VPOR      32(SI), Y0, Y0
	VMOVDQU   64(SI), Y1
	VPOR      96(SI), Y1, Y1
	VPOR      Y1, Y0, Y0
	VPMOVMSKB Y0, AX
	TESTL     AX, AX
	JNZ       validascii_false_vzeroupper

	ADDQ $128, SI
	SUBQ $128, CX
	CMPQ CX, $128
	JAE  validascii_loop128

validascii_64_check:
	CMPQ CX, $64
	JB   validascii_32_check

	VMOVDQU   (SI), Y0
	VPOR      32(SI), Y0, Y0
	VPMOVMSKB Y0, AX
	TESTL     AX, AX
	JNZ       validascii_false_vzeroupper

	ADDQ $64, SI
	SUBQ $64, CX

validascii_32_check:
	CMPQ CX, $32
	JB   validascii_done_vec

	VMOVDQU   (SI), Y0
	VPMOVMSKB Y0, AX
	TESTL     AX, AX
	JNZ       validascii_false_vzeroupper

	ADDQ $32, SI
	SUBQ $32, CX

validascii_done_vec:
	VZEROUPPER

validascii_tail_only:
	TESTQ CX, CX
	JZ    validascii_true

validascii_scalar:
	TESTB $0x80, (SI)
	JNZ   validascii_false
	INCQ  SI
	DECQ  CX
	JNZ   validascii_scalar

validascii_true:
	MOVB $1, ret+16(FP)
	RET

validascii_false_vzeroupper:
	VZEROUPPER

validascii_false:
	MOVB $0, ret+16(FP)
	RET

// func hasControlOrNonASCIIAVX2Asm(data *byte, n int) bool
TEXT ·hasControlOrNonASCIIAVX2Asm(SB), NOSPLIT, $0-17
	MOVQ data+0(FP), SI
	MOVQ n+8(FP), CX

	CMPQ CX, $32
	JB   ctrl_tail_only

	MOVL         $0x20202020, AX
	MOVD         AX, X0
	VPBROADCASTD X0, Y0            // 0x20
	MOVL         $0x5e5e5e5e, AX
	MOVD         AX, X1
	VPBROADCASTD X1, Y1            // 0x5e

	CMPQ CX, $128
	JB   ctrl_64_check

	PCALIGN $32
ctrl_loop128:
	VMOVDQU  (SI), Y2
	VMOVDQU  32(SI), Y3
	VMOVDQU  64(SI), Y4
	VMOVDQU  96(SI), Y5
	VPSUBB   Y0, Y2, Y2
	VPSUBB   Y0, Y3, Y3
	VPSUBB   Y0, Y4, Y4
	VPSUBB   Y0, Y5, Y5
	VPSUBUSB Y1, Y2, Y2
	VPSUBUSB Y1, Y3, Y3
	VPSUBUSB Y1, Y4, Y4
	VPSUBUSB Y1, Y5, Y5
	VPOR     Y3, Y2, Y2
	VPOR     Y5, Y4, Y4
	VPOR     Y4, Y2, Y2
	VPTEST   Y2, Y2
	JNZ      ctrl_true_vzeroupper

	ADDQ $128, SI
	SUBQ $128, CX
	CMPQ CX, $128
	JAE  ctrl_loop128

ctrl_64_check:
	CMPQ CX, $64
	JB   ctrl_32_check

	VMOVDQU  (SI), Y2
	VMOVDQU  32(SI), Y3
	VPSUBB   Y0, Y2, Y2
	VPSUBB   Y0, Y3, Y3
	VPSUBUSB Y1, Y2, Y2
	VPSUBUSB Y1, Y3, Y3
	VPOR     Y3, Y2, Y2
	VPTEST   Y2, Y2
	JNZ      ctrl_true_vzeroupper

	ADDQ $64, SI
	SUBQ $64, CX

ctrl_32_check:
	CMPQ CX, $32
	JB   ctrl_done_vec

	VMOVDQU  (SI), Y2
	VPSUBB   Y0, Y2, Y2
	VPSUBUSB Y1, Y2, Y2
	VPTEST   Y2, Y2
	JNZ      ctrl_true_vzeroupper

	ADDQ $32, SI
	SUBQ $32, CX

ctrl_done_vec:
	VZEROUPPER

ctrl_tail_only:
	TESTQ CX, CX
	JZ    ctrl_false

ctrl_scalar:
	MOVBLZX (SI), AX
	SUBB    $0x20, AL
	CMPB    AL, $0x5e
	JA      ctrl_true
	INCQ    SI
	DECQ    CX
	JNZ     ctrl_scalar

ctrl_false:
	MOVB $0, ret+16(FP)
	RET

ctrl_true_vzeroupper:
	VZEROUPPER

ctrl_true:
	MOVB $1, ret+16(FP)
	RET

// func countByteAVX2Asm(data *byte, n int, c byte) int
TEXT ·countByteAVX2Asm(SB), NOSPLIT, $0-32
	MOVQ    data+0(FP), SI
	MOVQ    n+8(FP), CX
	MOVBLZX c+16(FP), AX
	XORQ    R8, R8

	CMPQ CX, $32
	JB   count_tail_only

	MOVD         AX, X0
	VPBROADCASTB X0, Y0
	VPXOR        Y4, Y4, Y4

count_outer64:
	CMPQ CX, $64
	JB   count_32_check

	MOVQ CX, DX
	SHRQ $6, DX
	CMPQ DX, $120
	JBE  2(PC)
	MOVQ $120, DX

	VPXOR Y2, Y2, Y2
	VPXOR Y3, Y3, Y3

	PCALIGN $32
count_inner64:
	VMOVDQU  (SI), Y1
	VPCMPEQB Y0, Y1, Y1
	VPSUBB   Y1, Y2, Y2
	VMOVDQU  32(SI), Y5
	VPCMPEQB Y0, Y5, Y5
	VPSUBB   Y5, Y3, Y3
	ADDQ     $64, SI
	SUBQ     $64, CX
	DECQ     DX
	JNZ      count_inner64

	VPADDB       Y3, Y2, Y2
	VPSADBW      Y4, Y2, Y2
	VEXTRACTI128 $1, Y2, X5
	VPADDQ       X5, X2, X2
	VPSRLDQ      $8, X2, X5
	VPADDQ       X5, X2, X2
	MOVQ         X2, AX
	ADDQ         AX, R8
	JMP          count_outer64

count_32_check:
	CMPQ CX, $32
	JB   count_done_vec

	VPXOR        Y2, Y2, Y2
	VMOVDQU      (SI), Y1
	VPCMPEQB     Y0, Y1, Y1
	VPSUBB       Y1, Y2, Y2
	VPSADBW      Y4, Y2, Y2
	VEXTRACTI128 $1, Y2, X5
	VPADDQ       X5, X2, X2
	VPSRLDQ      $8, X2, X5
	VPADDQ       X5, X2, X2
	MOVQ         X2, AX
	ADDQ         AX, R8
	ADDQ         $32, SI
	SUBQ         $32, CX

count_done_vec:
	VZEROUPPER

count_tail_only:
	TESTQ CX, CX
	JZ    count_ret

	MOVBLZX c+16(FP), DX

count_scalar:
	CMPB (SI), DL
	JNE  2(PC)
	INCQ R8
	INCQ SI
	DECQ CX
	JNZ  count_scalar

count_ret:
	MOVQ R8, ret+24(FP)
	RET

// func indexFoldPairAVX2Asm(hFirst, hLast *byte, n int, packed uint64) int
TEXT ·indexFoldPairAVX2Asm(SB), NOSPLIT, $0-40
	MOVQ hFirst+0(FP), SI
	MOVQ hLast+8(FP), DX
	MOVQ n+16(FP), CX
	MOVQ packed+24(FP), AX
	MOVQ SI, R8

	CMPQ CX, $32
	JB   foldpair_tail_only

	MOVD         AX, X0
	VPBROADCASTB X0, Y0            // firstLo
	SHRQ         $8, AX
	MOVD         AX, X1
	VPBROADCASTB X1, Y1            // firstHi
	SHRQ         $8, AX
	MOVD         AX, X2
	VPBROADCASTB X2, Y2            // lastLo
	SHRQ         $8, AX
	MOVD         AX, X3
	VPBROADCASTB X3, Y3            // lastHi

	PCALIGN $32
foldpair_loop32:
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
	JNZ       foldpair_found

	ADDQ $32, SI
	ADDQ $32, DX
	SUBQ $32, CX
	CMPQ CX, $32
	JAE  foldpair_loop32

	VZEROUPPER

foldpair_tail_only:
	TESTQ CX, CX
	JZ    foldpair_not_found

	MOVQ packed+24(FP), R9

foldpair_scalar:
	MOVBLZX (SI), AX
	CMPB    AL, R9
	JE      foldpair_check_last
	MOVQ    R9, R10
	SHRQ    $8, R10
	CMPB    AL, R10
	JNE     foldpair_next

foldpair_check_last:
	MOVBLZX (DX), AX
	MOVQ    R9, R10
	SHRQ    $16, R10
	CMPB    AL, R10
	JE      foldpair_scalar_hit
	SHRQ    $8, R10
	CMPB    AL, R10
	JE      foldpair_scalar_hit

foldpair_next:
	INCQ SI
	INCQ DX
	DECQ CX
	JNZ  foldpair_scalar

foldpair_not_found:
	MOVQ $-1, ret+32(FP)
	RET

foldpair_scalar_hit:
	SUBQ R8, SI
	MOVQ SI, ret+32(FP)
	RET

foldpair_found:
	BSFL AX, AX
	SUBQ R8, SI
	ADDQ SI, AX
	MOVQ AX, ret+32(FP)
	VZEROUPPER
	RET

// func byteHistogram256Asm(data *byte, n int, counts *uint64)
TEXT ·byteHistogram256Asm(SB), $8704-24
	MOVQ  data+0(FP), SI
	MOVQ  n+8(FP), R15
	TESTQ R15, R15
	JLE   hist_ret

	CMPQ R15, $64
	JAE  hist_setup
	MOVQ counts+16(FP), DX

hist_tiny:
	MOVBLZX (SI), AX
	INCQ    (DX)(AX*8)
	INCQ    SI
	DECQ    R15
	JNZ     hist_tiny
	RET

hist_setup:
	LEAQ (SP), DI

hist_outer:
	MOVQ R15, CX
	MOVQ $268435456, AX
	CMPQ CX, AX
	JBE  2(PC)
	MOVQ AX, CX
	SUBQ CX, R15

	// Clear 8 * 1088 = 8704 bytes (stride 1088 prevents 4K aliasing across all 8 banks).
	VPXOR Y0, Y0, Y0
	MOVQ  DI, BX
	MOVQ  $34, AX

hist_zero:
	VMOVDQU Y0, (BX)
	VMOVDQU Y0, 32(BX)
	VMOVDQU Y0, 64(BX)
	VMOVDQU Y0, 96(BX)
	VMOVDQU Y0, 128(BX)
	VMOVDQU Y0, 160(BX)
	VMOVDQU Y0, 192(BX)
	VMOVDQU Y0, 224(BX)
	ADDQ    $256, BX
	DECQ    AX
	JNZ     hist_zero

	PCALIGN $32
hist_loop64:
	CMPQ CX, $64
	JB   hist_8_check

	// Fast periodic-run check: matches any 1-, 2-, 4-, or 8-byte repeating pattern.
	MOVQ (SI), AX
	CMPQ AX, 8(SI)
	JE   hist_maybe_periodic

hist_do64:
	MOVQ $8, BX
	JMP  hist_do8_have_ax

	PCALIGN $16
hist_do8_loop:
	MOVQ (SI), AX

hist_do8_have_ax:
	MOVBLZX AL, R8
	MOVL    AX, R9
	SHRL    $8, R9
	ANDL    $0xff, R9
	MOVL    AX, R10
	SHRL    $16, R10
	ANDL    $0xff, R10
	MOVL    AX, R11
	SHRL    $24, R11
	SHRQ    $32, AX
	MOVBLZX AL, R12
	MOVL    AX, R13
	SHRL    $8, R13
	ANDL    $0xff, R13
	MOVL    AX, R14
	SHRL    $16, R14
	ANDL    $0xff, R14
	SHRL    $24, AX

	INCL (DI)(R8*4)
	INCL 1088(DI)(R9*4)
	INCL 2176(DI)(R10*4)
	INCL 3264(DI)(R11*4)
	INCL 4352(DI)(R12*4)
	INCL 5440(DI)(R13*4)
	INCL 6528(DI)(R14*4)
	INCL 7616(DI)(AX*4)

	ADDQ $8, SI
	SUBQ $8, CX
	DECQ BX
	JNZ  hist_do8_loop
	JMP  hist_loop64

hist_maybe_periodic:
	VPBROADCASTQ (SI), Y0
	XORL         BX, BX

	PCALIGN $16
hist_periodic_run:
	VPCMPEQQ  (SI), Y0, Y1
	VPCMPEQQ  32(SI), Y0, Y2
	VPAND     Y2, Y1, Y1
	VPMOVMSKB Y1, DX
	CMPL      DX, $0xffffffff
	JNE       hist_periodic_flush
	ADDL      $8, BX
	ADDQ      $64, SI
	SUBQ      $64, CX
	CMPQ      CX, $64
	JAE       hist_periodic_run

hist_periodic_flush:
	TESTL   BX, BX
	JZ      hist_do64
	MOVBLZX AL, R8
	ADDL    BX, (DI)(R8*4)
	SHRQ    $8, AX
	MOVBLZX AL, R8
	ADDL    BX, 1088(DI)(R8*4)
	SHRQ    $8, AX
	MOVBLZX AL, R8
	ADDL    BX, 2176(DI)(R8*4)
	SHRQ    $8, AX
	MOVBLZX AL, R8
	ADDL    BX, 3264(DI)(R8*4)
	SHRQ    $8, AX
	MOVBLZX AL, R8
	ADDL    BX, 4352(DI)(R8*4)
	SHRQ    $8, AX
	MOVBLZX AL, R8
	ADDL    BX, 5440(DI)(R8*4)
	SHRQ    $8, AX
	MOVBLZX AL, R8
	ADDL    BX, 6528(DI)(R8*4)
	SHRQ    $8, AX
	ADDL    BX, 7616(DI)(AX*4)
	JMP     hist_loop64

hist_8_check:
	CMPQ CX, $8
	JB   hist_1_check

hist_8_loop:
	MOVQ    (SI), AX
	MOVBLZX AL, R8
	MOVL    AX, R9
	SHRL    $8, R9
	ANDL    $0xff, R9
	MOVL    AX, R10
	SHRL    $16, R10
	ANDL    $0xff, R10
	MOVL    AX, R11
	SHRL    $24, R11
	SHRQ    $32, AX
	MOVBLZX AL, R12
	MOVL    AX, R13
	SHRL    $8, R13
	ANDL    $0xff, R13
	MOVL    AX, R14
	SHRL    $16, R14
	ANDL    $0xff, R14
	SHRL    $24, AX

	INCL (DI)(R8*4)
	INCL 1088(DI)(R9*4)
	INCL 2176(DI)(R10*4)
	INCL 3264(DI)(R11*4)
	INCL 4352(DI)(R12*4)
	INCL 5440(DI)(R13*4)
	INCL 6528(DI)(R14*4)
	INCL 7616(DI)(AX*4)

	ADDQ $8, SI
	SUBQ $8, CX
	CMPQ CX, $8
	JAE  hist_8_loop

hist_1_check:
	TESTQ CX, CX
	JZ    hist_merge

hist_1_loop:
	MOVBLZX (SI), AX
	INCL    (DI)(AX*4)
	INCQ    SI
	DECQ    CX
	JNZ     hist_1_loop

hist_merge:
	MOVQ counts+16(FP), DX
	XORQ BX, BX

	PCALIGN $32
hist_merge_loop:
	VMOVDQU      (DI)(BX*1), Y0
	VPADDD       1088(DI)(BX*1), Y0, Y0
	VPADDD       2176(DI)(BX*1), Y0, Y0
	VPADDD       3264(DI)(BX*1), Y0, Y0
	VPADDD       4352(DI)(BX*1), Y0, Y0
	VPADDD       5440(DI)(BX*1), Y0, Y0
	VPADDD       6528(DI)(BX*1), Y0, Y0
	VPADDD       7616(DI)(BX*1), Y0, Y0
	VPMOVZXDQ    X0, Y1
	VPADDQ       (DX)(BX*2), Y1, Y1
	VMOVDQU      Y1, (DX)(BX*2)
	VEXTRACTI128 $1, Y0, X0
	VPMOVZXDQ    X0, Y1
	VPADDQ       32(DX)(BX*2), Y1, Y1
	VMOVDQU      Y1, 32(DX)(BX*2)
	ADDQ         $32, BX
	CMPQ         BX, $1024
	JB           hist_merge_loop

	VZEROUPPER
	TESTQ R15, R15
	JNZ   hist_outer

hist_ret:
	RET

