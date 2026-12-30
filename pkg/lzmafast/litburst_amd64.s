// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build amd64 && !purego

#include "textflag.h"

// Speculative dual-prob 1-bit LZMA literal decode + predicted renorm.
// Entry:
//   AX  = pr = probs[sym] (already loaded for bits 1..7!)
//   R8  = nr (uint32)
//   R9  = cd (uint32)
//   R10 = probs (*uint16)
//   R11 = bufPtr (*byte)
//   R12 = sym (uint32)
// Exit (for non-last bits):
//   AX  = probs[next_sym] (preloaded via single 32-bit load of {probs[2*sym], probs[2*sym+1]}!)
#define DECODE_LIT_BIT(NEXT_LOAD, LBL_NORM_DONE) \
	MOVL    R8, DX; \
	SHRL    $11, DX; \
	IMULL   AX, DX; \
	MOVL    R8, CX; \
	SUBL    DX, CX; \
	MOVL    R9, BX; \
	SUBL    DX, BX; \
	MOVL    $2048, SI; \
	SUBL    AX, SI; \
	SHRL    $5, SI; \
	ADDL    AX, SI; \
	MOVL    AX, DI; \
	SHRL    $5, DI; \
	SUBL    DI, AX; \
	CMPL    R9, DX; \
	MOVL    DX, R8; \
	CMOVLCC CX, R8; \
	CMOVLCC BX, R9; \
	CMOVLCC AX, SI; \
	MOVW    SI, (R10)(R12*2); \
	NEXT_LOAD; \
	CMPL    R8, $0x01000000; \
	JAE     LBL_NORM_DONE; \
	SHLL    $8, R8; \
	SHLL    $8, R9; \
	MOVBLZX (R11), CX; \
	ORL     CX, R9; \
	INCQ    R11; \
LBL_NORM_DONE:

// Speculatively load {probs[2*sym], probs[2*sym+1]} using a single 32-bit load
// while flags from CMPL R9, DX are still live!
#define PRELOAD_NEXT_PROB \
	MOVL    (R10)(R12*4), AX; \
	MOVL    AX, CX; \
	MOVWLZX AX, AX; \
	SHRL    $16, CX; \
	CMPL    R9, DX

// Note: SHRL clobbers CF, so load & split BEFORE CMPL R9, DX!
// Let's write a clean combined macro where the 32-bit preload executes in parallel with IMULL!
#undef DECODE_LIT_BIT
#undef PRELOAD_NEXT_PROB

#define DECODE_LIT_BIT_MID(LBL_NORM_DONE) \
	MOVL    R8, DX; \
	SHRL    $11, DX; \
	IMULL   AX, DX; \
	MOVL    (R10)(R12*4), BP; \
	MOVL    R8, CX; \
	SUBL    DX, CX; \
	MOVL    R9, BX; \
	SUBL    DX, BX; \
	MOVL    $2048, SI; \
	SUBL    AX, SI; \
	SHRL    $5, SI; \
	ADDL    AX, SI; \
	MOVL    AX, DI; \
	SHRL    $5, DI; \
	SUBL    DI, AX; \
	MOVL    BP, R14; \
	ANDL    $0xffff, BP; \
	SHRL    $16, R14; \
	CMPL    R9, DX; \
	MOVL    DX, R8; \
	CMOVLCC CX, R8; \
	CMOVLCC BX, R9; \
	CMOVLCC AX, SI; \
	MOVW    SI, (R10)(R12*2); \
	LEAL    (R12)(R12*1), DI; \
	LEAL    1(R12)(R12*1), BX; \
	CMOVLCC BX, DI; \
	MOVL    DI, R12; \
	MOVL    BP, AX; \
	CMOVLCC R14, AX; \
	CMPL    R8, $0x01000000; \
	JAE     LBL_NORM_DONE; \
	SHLL    $8, R8; \
	SHLL    $8, R9; \
	MOVBLZX (R11), CX; \
	ORL     CX, R9; \
	INCQ    R11; \
LBL_NORM_DONE:

#define DECODE_LIT_BIT_LAST(LBL_NORM_DONE) \
	MOVL    R8, DX; \
	SHRL    $11, DX; \
	IMULL   AX, DX; \
	MOVL    R8, CX; \
	SUBL    DX, CX; \
	MOVL    R9, BX; \
	SUBL    DX, BX; \
	MOVL    $2048, SI; \
	SUBL    AX, SI; \
	SHRL    $5, SI; \
	ADDL    AX, SI; \
	MOVL    AX, DI; \
	SHRL    $5, DI; \
	SUBL    DI, AX; \
	CMPL    R9, DX; \
	MOVL    DX, R8; \
	CMOVLCC CX, R8; \
	CMOVLCC BX, R9; \
	CMOVLCC AX, SI; \
	MOVW    SI, (R10)(R12*2); \
	LEAL    (R12)(R12*1), DI; \
	LEAL    1(R12)(R12*1), BX; \
	CMOVLCC BX, DI; \
	MOVL    DI, R12; \
	CMPL    R8, $0x01000000; \
	JAE     LBL_NORM_DONE; \
	SHLL    $8, R8; \
	SHLL    $8, R9; \
	MOVBLZX (R11), CX; \
	ORL     CX, R9; \
	INCQ    R11; \
LBL_NORM_DONE:

// func decodeLZMA1LitBurst0Asm(args *litBurstDecodeArgs)
TEXT ·decodeLZMA1LitBurst0Asm(SB), NOSPLIT, $8-8
	MOVQ BP, 0(SP)
	MOVQ args+0(FP), R15

	MOVL 60(R15), R8     // nr
	MOVL 64(R15), R9     // cd
	MOVQ 24(R15), R11    // bufPtr
	XORQ R13, R13        // outIdx = 0

dec_loop:
	CMPQ R13, 32(R15)    // outIdx < dstLen?
	JAE  dec_done
	MOVQ R11, AX
	SUBQ 24(R15), AX
	CMPQ AX, 40(R15)     // bufCons <= bufSafeLen?
	JA   dec_done

	// posState = uint32(pos + outIdx) & pbMask
	MOVQ 48(R15), AX
	ADDQ R13, AX
	ANDL 56(R15), AX
	MOVQ 0(R15), BX      // isMatch0
	MOVWLZX (BX)(AX*2), CX // pr0
	MOVL R8, DX
	SHRL $11, DX
	IMULL CX, DX         // bound0 = (nr >> 11) * pr0
	CMPL R9, DX          // if cd >= bound0 -> match, break without mutating state
	JAE  dec_done

	// Literal confirmed: update isMatch0[posState] and nr
	MOVL DX, R8
	MOVL $2048, SI
	SUBL CX, SI
	SHRL $5, SI
	ADDL CX, SI
	MOVW SI, (BX)(AX*2)

	CMPL R8, $0x01000000
	JAE  dec_im_norm_done
	SHLL $8, R8
	SHLL $8, R9
	MOVBLZX (R11), CX
	ORL  CX, R9
	INCQ R11
dec_im_norm_done:

	// probs = litFast + (prev >> 5) * 1536
	MOVL 68(R15), AX     // prev
	SHRL $5, AX
	LEAQ (AX)(AX*2), AX  // * 3
	SHLQ $9, AX          // * 512 = * 1536 bytes
	MOVQ 8(R15), R10     // litFast
	ADDQ AX, R10

	MOVL $1, R12         // sym = 1
	MOVWLZX 2(R10), AX   // AX = probs[1]
	DECODE_LIT_BIT_MID(db0)
	DECODE_LIT_BIT_MID(db1)
	DECODE_LIT_BIT_MID(db2)
	DECODE_LIT_BIT_MID(db3)
	DECODE_LIT_BIT_MID(db4)
	DECODE_LIT_BIT_MID(db5)
	DECODE_LIT_BIT_MID(db6)
	DECODE_LIT_BIT_LAST(db7)

	// Store decoded byte = byte(sym)
	MOVQ 16(R15), AX     // dstPtr
	MOVB R12, (AX)(R13*1)
	ANDL $0xff, R12
	MOVL R12, 68(R15)    // prev = lit
	INCQ R13
	JMP  dec_loop

dec_done:
	MOVL R8, 60(R15)     // nr
	MOVL R9, 64(R15)     // cd
	MOVQ R13, 72(R15)    // outCount
	SUBQ 24(R15), R11    // bufCons = curBufPtr - origBufPtr
	MOVQ R11, 80(R15)
	MOVQ 0(SP), BP
	RET

// Inline shiftLow helper for encodeLitBurst0Asm.
#define SHIFT_LOW(LBL_FAST, LBL_LOOP, LBL_DONE, LBL_END) \
	SHLL $8, R8; \
	MOVL R9, AX; \
	MOVQ R9, BX; \
	SHRQ $32, BX; \
	CMPL AX, $0xff000000; \
	JB   LBL_FAST; \
	TESTB BL, BL; \
	JNE  LBL_FAST; \
	INCQ 64(R15); \
	SHLL $8, AX; \
	MOVQ AX, R9; \
	JMP  LBL_END; \
LBL_FAST: \
	MOVQ 64(R15), CX; \
	MOVL 84(R15), DX; \
	ADDL BX, DX; \
	MOVB DL, (R11); \
	INCQ R11; \
	DECQ CX; \
	JZ   LBL_DONE; \
	MOVL $0xff, DX; \
	ADDL BX, DX; \
LBL_LOOP: \
	MOVB DL, (R11); \
	INCQ R11; \
	DECQ CX; \
	JNZ  LBL_LOOP; \
LBL_DONE: \
	MOVQ $1, 64(R15); \
	MOVL AX, DX; \
	SHRL $24, DX; \
	MOVL DX, 84(R15); \
	SHLL $8, AX; \
	MOVQ AX, R9; \
LBL_END:

// Branchless 1-bit LZMA literal encode with direct sym = (0x100|cur) >> (8-k) indexing!
// Since cur is known up front, all 8 probability indices are independent of range coding!
#define ENCODE_LIT_BIT_KNOWN(BITMASK, SYM_IDX, LBL_FAST, LBL_LOOP, LBL_DONE, LBL_END) \
	MOVWLZX (R10)(SYM_IDX*2), AX; \
	MOVL    R8, DX; \
	SHRL    $11, DX; \
	IMULL   AX, DX; \
	MOVL    R8, CX; \
	SUBL    DX, CX; \
	MOVL    $2048, SI; \
	SUBL    AX, SI; \
	SHRL    $5, SI; \
	ADDL    AX, SI; \
	MOVL    AX, DI; \
	SHRL    $5, DI; \
	SUBL    DI, AX; \
	LEAQ    (R9)(DX*1), BX; \
	TESTL   $BITMASK, R14; \
	MOVL    DX, R8; \
	CMOVLNE CX, R8; \
	CMOVQNE BX, R9; \
	CMOVLNE AX, SI; \
	MOVW    SI, (R10)(SYM_IDX*2); \
	CMPL    R8, $0x01000000; \
	JAE     LBL_END; \
	SHIFT_LOW(LBL_FAST, LBL_LOOP, LBL_DONE, LBL_END)

// func encodeLitBurst0Asm(args *litBurstEncodeArgs)
TEXT ·encodeLitBurst0Asm(SB), NOSPLIT, $0-8
	MOVQ args+0(FP), R15

	MOVL 76(R15), R8     // nr
	MOVQ 56(R15), R9     // low
	MOVQ 24(R15), R11    // outPtr
	XORQ R13, R13        // srcIdx = 0

enc_loop:
	CMPQ R13, 32(R15)    // srcIdx < srcLen?
	JAE  enc_done

	// Ensure safe output room: (outPtr - origOutPtr) + cacheLen + 16 <= outLimit
	MOVQ R11, AX
	SUBQ 24(R15), AX
	ADDQ 64(R15), AX
	ADDQ $16, AX
	CMPQ AX, 40(R15)
	JA   enc_done

	// Encode isMatch0[posState] = 0
	MOVQ 48(R15), AX
	ADDQ R13, AX
	ANDL 72(R15), AX
	MOVQ 0(R15), BX      // isMatch0
	MOVWLZX (BX)(AX*2), CX
	SHRL $11, R8
	IMULL CX, R8
	MOVL $2048, SI
	SUBL CX, SI
	SHRL $5, SI
	ADDL CX, SI
	MOVW SI, (BX)(AX*2)
	CMPL R8, $0x01000000
	JAE  enc_im_done
	SHIFT_LOW(enc_im_f, enc_im_l, enc_im_d, enc_im_done)

	// Load cur = src[srcIdx], compute probs = litFast + (prev >> 5) * 1536, update prev = cur
	MOVQ    16(R15), AX
	MOVBLZX (AX)(R13*1), R14 // cur
	MOVL    80(R15), AX      // prev
	MOVL    R14, 80(R15)     // prev = cur
	SHRL    $5, AX
	LEAQ    (AX)(AX*2), AX
	SHLQ    $9, AX
	MOVQ    8(R15), R10
	ADDQ    AX, R10

	// Bit 7: sym = 1
	MOVL $1, R12
	ENCODE_LIT_BIT_KNOWN(0x80, R12, eb7_f, eb7_l, eb7_d, eb7_e)
	// Bit 6: sym = (0x100|cur) >> 7
	MOVL R14, R12; ORL $0x100, R12; SHRL $7, R12
	ENCODE_LIT_BIT_KNOWN(0x40, R12, eb6_f, eb6_l, eb6_d, eb6_e)
	// Bit 5: sym = (0x100|cur) >> 6
	MOVL R14, R12; ORL $0x100, R12; SHRL $6, R12
	ENCODE_LIT_BIT_KNOWN(0x20, R12, eb5_f, eb5_l, eb5_d, eb5_e)
	// Bit 4: sym = (0x100|cur) >> 5
	MOVL R14, R12; ORL $0x100, R12; SHRL $5, R12
	ENCODE_LIT_BIT_KNOWN(0x10, R12, eb4_f, eb4_l, eb4_d, eb4_e)
	// Bit 3: sym = (0x100|cur) >> 4
	MOVL R14, R12; ORL $0x100, R12; SHRL $4, R12
	ENCODE_LIT_BIT_KNOWN(0x08, R12, eb3_f, eb3_l, eb3_d, eb3_e)
	// Bit 2: sym = (0x100|cur) >> 3
	MOVL R14, R12; ORL $0x100, R12; SHRL $3, R12
	ENCODE_LIT_BIT_KNOWN(0x04, R12, eb2_f, eb2_l, eb2_d, eb2_e)
	// Bit 1: sym = (0x100|cur) >> 2
	MOVL R14, R12; ORL $0x100, R12; SHRL $2, R12
	ENCODE_LIT_BIT_KNOWN(0x02, R12, eb1_f, eb1_l, eb1_d, eb1_e)
	// Bit 0: sym = (0x100|cur) >> 1
	MOVL R14, R12; ORL $0x100, R12; SHRL $1, R12
	ENCODE_LIT_BIT_KNOWN(0x01, R12, eb0_f, eb0_l, eb0_d, eb0_e)

	INCQ R13
	JMP  enc_loop

enc_done:
	MOVL R8, 76(R15)     // nr
	MOVQ R9, 56(R15)     // low
	MOVQ R13, 88(R15)    // srcCons
	SUBQ 24(R15), R11
	MOVQ R11, 96(R15)    // outCount
	RET
