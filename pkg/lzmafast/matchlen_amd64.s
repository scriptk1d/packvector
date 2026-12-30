// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build amd64 && !purego

#include "textflag.h"

// func matchLenAVX2Asm(a, b *byte, maxLen int) int
TEXT ·matchLenAVX2Asm(SB), NOSPLIT, $0-32
	MOVQ a+0(FP), SI
	MOVQ b+8(FP), DI
	MOVQ maxLen+16(FP), CX
	MOVQ SI, R8

	CMPQ CX, $32
	JB   ml_tail

ml_loop32:
	VMOVDQU   (SI), Y0
	VPCMPEQB  (DI), Y0, Y0
	VPMOVMSKB Y0, AX
	XORL      $0xffffffff, AX
	JNZ       ml_found_vec
	ADDQ      $32, SI
	ADDQ      $32, DI
	SUBQ      $32, CX
	CMPQ      CX, $32
	JAE       ml_loop32

	VZEROUPPER

ml_tail:
	CMPQ CX, $8
	JB   ml_byte_check

ml_loop8:
	MOVQ (SI), AX
	XORQ (DI), AX
	JNZ  ml_found8
	ADDQ $8, SI
	ADDQ $8, DI
	SUBQ $8, CX
	CMPQ CX, $8
	JAE  ml_loop8

ml_byte_check:
	TESTQ CX, CX
	JZ    ml_done

ml_byte:
	MOVBLZX (SI), AX
	CMPB    AL, (DI)
	JNE     ml_done
	INCQ    SI
	INCQ    DI
	DECQ    CX
	JNZ     ml_byte

ml_done:
	SUBQ R8, SI
	MOVQ SI, ret+24(FP)
	RET

ml_found_vec:
	BSFL AX, AX
	SUBQ R8, SI
	ADDQ SI, AX
	MOVQ AX, ret+24(FP)
	VZEROUPPER
	RET

ml_found8:
	BSFQ AX, AX
	SHRQ $3, AX
	SUBQ R8, SI
	ADDQ SI, AX
	MOVQ AX, ret+24(FP)
	RET
