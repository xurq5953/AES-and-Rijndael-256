/*
 * Rijndael-256 implementation by Runqing Xu et al. (2026).
 * Based on Alexandre Adomnicai's Cortex-M AES implementation (2020).
 * MixColumns is derived from Stefan Kölbl's AES MixColumns XOR Circuits.
 *
 * SPDX-License-Identifier: MIT
 * See LICENSE for copyright and license information.
 */

@ Four independent 32-byte blocks under the same expanded key.
@ Rijndael with Nb = 8, Nk = 4, 6 or 8 and 14 rounds. Little-endian Arm Cortex-M4.

.syntax unified
.cpu cortex-m4
.thumb
@ GNU as: --defsym BSR_USE_M4F=1 selects the Cortex-M4F schedule.
@ The M4F schedule needs FP access enabled on entry and uses s0-s9.
.ifndef BSR_USE_M4F
    .equ BSR_USE_M4F, 0
.endif
.if BSR_USE_M4F
    .fpu fpv4-sp-d16
.endif
.section .text.rijndael256_encrypt_x4,"ax",%progbits

@ Frame after PUSH and SUB (byte offsets from the fixed SP)
@   0..127   Four rows, eight planes each, most significant bit first
@ 128..143   MixColumns spills and the last output plane on M4
@ 144,148    Biased key cursor and its public stopping value
@ 152..191   Saved output pointer, r4 through r11 and return address

.macro swpmv out0, out1, in0, in1, m, n, tmp
    eor     \tmp, \in1, \in0, lsr #\n
    and.w   \tmp, \tmp, \m
    eor     \out1, \in1, \tmp
    eor     \out0, \in0, \tmp, lsl #\n
.endm

@ One block per iteration. Pair columns 0/2 and 1/3, then 4/6 and 5/7.
@ In the row transpose, odd columns occupy words 0..3 and even columns
@ occupy words 4..7. The SWAPMOVE network reverses the word index.
@ The physical bit for block b and column c is therefore 4*c + (3-b).
.macro swap_pairs
    swpmv   r4, r6, r4, r6, #0x00ff00ff, 8, r0
    swpmv   r5, r7, r5, r7, #0x00ff00ff, 8, r0
    swpmv   r8, r10, r8, r10, #0x00ff00ff, 8, r0
    swpmv   r9, r11, r9, r11, #0x00ff00ff, 8, r0
.endm

.macro input_block off
    ldmia   r2!, {r4-r11}
    swap_pairs
    pkhbt   r0, r4, r8, lsl #16
    pkhtb   r1, r8, r4, asr #16
    str.n   r0, [sp, #(\off + 16)]
    str.n   r1, [sp, #(\off + 80)]
    pkhbt   r0, r6, r10, lsl #16
    pkhtb   r1, r10, r6, asr #16
    str.n   r0, [sp, #(\off + 48)]
    str.n   r1, [sp, #(\off + 112)]
    pkhbt   r0, r5, r9, lsl #16
    pkhtb   r1, r9, r5, asr #16
    str.n   r0, [sp, #(\off + 0)]
    str.n   r1, [sp, #(\off + 64)]
    pkhbt   r0, r7, r11, lsl #16
    .if \off == 12
    @ The first row stores this word after loading its key.
    pkhtb   lr, r11, r7, asr #16
    str.w   r0, [sp, #(\off + 32)]
    .else
    pkhtb   r1, r11, r7, asr #16
    str.n   r0, [sp, #(\off + 32)]
    str.n   r1, [sp, #(\off + 96)]
    .endif
.endm

.macro output_block off
    ldr.n   r4, [sp, #(\off + 16)]
    ldr.n   r5, [sp, #(\off + 0)]
    ldr.n   r6, [sp, #(\off + 48)]
    ldr.n   r7, [sp, #(\off + 32)]
    ldr.w   r8, [sp, #(\off + 80)]
    ldr.w   r9, [sp, #(\off + 64)]
    ldr.w   r10, [sp, #(\off + 112)]
    ldr.w   r11, [sp, #(\off + 96)]
    swap_pairs
    pkhbt   r0, r4, r8, lsl #16
    pkhtb   r8, r8, r4, asr #16
    pkhbt   r1, r5, r9, lsl #16
    pkhtb   r9, r9, r5, asr #16
    pkhbt   r3, r6, r10, lsl #16
    pkhtb   r10, r10, r6, asr #16
    pkhbt   r4, r7, r11, lsl #16
    pkhtb   r11, r11, r7, asr #16
    stmia   r2!, {r0, r1, r3, r4, r8-r11}
.endm

.macro pack_planes
    swpmv   r5, r4, r5, r4, #0x55555555, 1, r14
    swpmv   r7, r6, r7, r6, #0x55555555, 1, r14
    swpmv   r9, r8, r9, r8, #0x55555555, 1, r14
    swpmv   r11, r10, r11, r10, #0x55555555, 1, r14
    swpmv   r6, r4, r6, r4, #0x33333333, 2, r14
    swpmv   r7, r5, r7, r5, #0x33333333, 2, r14
    swpmv   r10, r8, r10, r8, #0x33333333, 2, r14
    swpmv   r11, r9, r11, r9, #0x33333333, 2, r14
    swpmv   r8, r4, r8, r4, #0x0f0f0f0f, 4, r14
    swpmv   r9, r5, r9, r5, #0x0f0f0f0f, 4, r14
    swpmv   r10, r6, r10, r6, #0x0f0f0f0f, 4, r14
    swpmv   r11, r7, r11, r7, #0x0f0f0f0f, 4, r14
.endm

.macro unpack_planes off
    swpmv   r8, r4, r8, r4, #0x0f0f0f0f, 4, r0
    swpmv   r9, r5, r9, r5, #0x0f0f0f0f, 4, r0
    swpmv   r10, r6, r10, r6, #0x0f0f0f0f, 4, r0
    swpmv   r11, r7, r11, r7, #0x0f0f0f0f, 4, r0
    swpmv   r6, r4, r6, r4, #0x33333333, 2, r0
    swpmv   r7, r5, r7, r5, #0x33333333, 2, r0
    swpmv   r10, r8, r10, r8, #0x33333333, 2, r0
    swpmv   r11, r9, r11, r9, #0x33333333, 2, r0
    swpmv   r5, r4, r5, r4, #0x55555555, 1, r0
    swpmv   r7, r6, r7, r6, #0x55555555, 1, r0
    swpmv   r9, r8, r9, r8, #0x55555555, 1, r0
    swpmv   r14, r10, r11, r10, #0x55555555, 1, r0
    str.n   r4, [sp, #(\off + 0)]
    str.n   r5, [sp, #(\off + 4)]
    str.n   r6, [sp, #(\off + 8)]
    str.n   r7, [sp, #(\off + 12)]
    str.w   r8, [sp, #(\off + 16)]
    str.w   r9, [sp, #(\off + 20)]
    str.w   r10, [sp, #(\off + 24)]
    .if \off == 64
    str.w   lr, [sp, #92]
    .endif
.endm

@ size114 computes S(x) XOR 0x63 on 32 bytes using only registers.
@ Input r4-r11. Output msb,r3,r6,r7,r8,r0,r2,r11, MSB first.
@ During packing, route plane 0 to r14 for a delayed store. Use wide
@ non-flag-setting instructions on the last row of the round loop.
.macro sub_bytes msb=r1, suffix=s
    eor.w   r0, r9, r6
    eor.w   r3, r0, r10
    eor.w   r14, r3, r5
    eor.w   r1, r14, r8
    eor\suffix r1, r1, r4
    eor.w   r12, r1, r7
    orr.w   r10, r12, r0
    eor\suffix r0, r0, r1
    eor.w   r11, r11, r0
    eor.w   r2, r3, r11
    eor\suffix r6, r6, r2
    orr\suffix r3, r3, r6
    eor.w   r9, r9, r1
    eor\suffix r7, r7, r2
    orr\suffix r2, r2, r0
    orr\suffix r1, r1, r7
    eor.w   r2, r2, r8
    eor\suffix r1, r1, r2
    eor.w   r2, r2, r10
    eor.w   r10, r7, r4
    eor\suffix r0, r0, r3
    eor\suffix r0, r0, r1
    orr.w   r7, r14, r4
    eor\suffix r7, r7, r0
    orr.w   r0, r8, r10
    eor\suffix r4, r4, r6
    eor.w   r8, r12, r5
    and\suffix r5, r5, r4
    eor\suffix r3, r3, r5
    eor\suffix r0, r0, r3
    eor\suffix r3, r3, r2
    and.w   r2, r11, r9
    eor.w   r5, r9, r10
    eor\suffix r1, r1, r2
    orr.w   r2, r8, r5
    eor\suffix r0, r0, r2
    eor\suffix r2, r2, r1
    bic.w   r1, r7, r0
    eor\suffix r1, r1, r2
    orr\suffix r2, r2, r3
    eor\suffix r2, r2, r1
    and\suffix r5, r5, r2
    eor\suffix r5, r5, r6
    and.w   r6, r7, r3
    bic\suffix r1, r1, r6
    eor\suffix r0, r0, r1
    bic.w   r6, r8, r0
    eor.w   r12, r12, r6
    and.w   r6, r10, r0
    eor\suffix r0, r0, r2
    eor\suffix r4, r4, r6
    bic.w   r6, r0, r3
    eor\suffix r1, r1, r6
    orr\suffix r6, r6, r7
    orr\suffix r3, r3, r7
    and.w   r7, r9, r0
    eor\suffix r4, r4, r7
    eor\suffix r7, r7, r5
    eor.w   r5, r8, r11
    and\suffix r5, r5, r0
    eor.w   r5, r5, r14
    eor.w   r14, r0, r3
    and.w   r0, r11, r2
    eor\suffix r5, r5, r0
    eor.w   r0, r0, r12
    bic.w   r12, r0, r1
    eor.w   r12, r12, r5
    and\suffix r5, r5, r3
    eor.w   r8, r8, r5
    bic.w   r5, r7, r1
    eor\suffix r5, r5, r4
    and\suffix r4, r4, r3
    eor.w   r9, r9, r4
    and.w   r4, r12, r6
    eor\suffix r4, r4, r0
    and\suffix r0, r0, r3
    eor.w   r0, r0, r11
    eor.w   r11, r6, r2
    eor\suffix r2, r2, r1
    eor\suffix r1, r1, r6
    and\suffix r6, r6, r5
    eor\suffix r6, r6, r7
    and\suffix r7, r7, r3
    and.w   r3, r8, r1
    eor\suffix r3, r3, r0
    eor.w   r7, r7, r10
    and.w   r10, r3, r2
    and.w   r0, r9, r1
    eor\suffix r7, r7, r0
    and\suffix r2, r2, r7
    eor.w   r0, r9, r2
    bic.w   r2, r0, r11
    eor\suffix r7, r7, r2
    eor.w   r8, r8, r10
    bic.w   r2, r8, r11
    eor\suffix r3, r3, r2
    bic.w   r2, r7, r14
    eor\suffix r2, r2, r6
    and\suffix r6, r6, r1
    eor\suffix r5, r5, r6
    and.w   r6, r3, r14
    eor\suffix r6, r6, r4
    eor\suffix r7, r7, r6
    and\suffix r1, r1, r4
    eor.w   r11, r6, r2
    eor.w   r4, r12, r1
    bic.w   r2, r0, r14
    bic.w   r1, r8, r14
    eor\suffix r1, r1, r4
    eor\suffix r2, r2, r5
    eor\suffix r6, r6, r2
    eor\suffix r3, r3, r6
    .ifc \msb,r14
    eor.w   r14, r1, r6
    eor.w   r3, r3, r0
    .else
    eor\suffix r1, r1, r6
    eor\suffix r3, r3, r0
    .endif
.endm

@ Load the first four planes of a row before packing.
.macro load_low off
    ldr.n   r4, [sp, #(\off + 0)]
    ldr.n   r5, [sp, #(\off + 4)]
    ldr.n   r6, [sp, #(\off + 8)]
    ldr.n   r7, [sp, #(\off + 12)]
.endm

@ r12 points four bytes before the key so the final load can advance it.
.macro key_low off
    ldr.w   r0, [r12, #(\off + 4)]
    ldr.w   r1, [r12, #(\off + 8)]
    ldr.w   r2, [r12, #(\off + 12)]
    ldr.w   r3, [r12, #(\off + 16)]
.endm

@ Save planes 1-7 of row 2 after SubBytes. Plane 0 is stored later,
@ once its previous stack location is no longer live.
.macro save_row2_tail
.if BSR_USE_M4F
    str.w   r3, [sp, #68]
    str.w   r8, [sp, #80]
    vmov    s5, r6
    vmov    s6, r7
    vmov    s7, r0
    vmov    s8, r2
    vmov    s9, r11
.else
    str.n   r3, [sp, #68]
    str.n   r6, [sp, #72]
    str.w   r7, [sp, #76]
    str.w   r8, [sp, #80]
    str.n   r0, [sp, #84]
    str.n   r2, [sp, #88]
    str.w   r11, [sp, #92]
.endif
.endm

@ No MixColumns in the last round. The row rotation fits in the shifter
@ of each EOR. With zero rotation prefer the destination as first operand.
.macro final_row off, shift, pending
    .if \off == 0
.if BSR_USE_M4F
    vmov    r3, s0
    vmov    r7, s1
    vmov    r8, s2
    vmov    r11, s3
    ldr.n   r1, [sp, #0]
    ldr.n   r6, [sp, #8]
    ldr.n   r0, [sp, #20]
    ldr.n   r2, [sp, #24]
.else
    ldr.n   r1, [sp, #0]
    ldr.n   r3, [sp, #4]
    ldr.n   r6, [sp, #8]
    ldr.n   r7, [sp, #12]
    ldr.w   r8, [sp, #16]
    ldr.n   r0, [sp, #20]
    ldr.n   r2, [sp, #24]
    ldr.w   r11, [sp, #28]
.endif
    .endif
    .if \off == 32
.if BSR_USE_M4F
    vmov    r0, s4
    ldr.n   r1, [sp, #32]
    ldr.n   r3, [sp, #36]
    ldr.n   r6, [sp, #40]
    ldr.n   r7, [sp, #44]
    ldr.w   r8, [sp, #48]
    ldr.w   r2, [sp, #56]
    ldr.w   r11, [sp, #60]
.else
    ldr.n   r1, [sp, #32]
    ldr.n   r3, [sp, #36]
    ldr.n   r6, [sp, #40]
    ldr.n   r7, [sp, #44]
    ldr.w   r8, [sp, #48]
    ldr.n   r0, [sp, #52]
    ldr.n   r2, [sp, #56]
    ldr.w   r11, [sp, #60]
.endif
    .endif
    .if \off == 64
.if BSR_USE_M4F
    vmov    r6, s5
    vmov    r7, s6
    vmov    r0, s7
    vmov    r2, s8
    vmov    r11, s9
    ldr.n   r1, [sp, #64]
    ldr.n   r3, [sp, #68]
    ldr.w   r8, [sp, #80]
.else
    ldr.n   r1, [sp, #64]
    ldr.n   r3, [sp, #68]
    ldr.n   r6, [sp, #72]
    ldr.n   r7, [sp, #76]
    ldr.w   r8, [sp, #80]
    ldr.n   r0, [sp, #84]
    ldr.n   r2, [sp, #88]
    ldr.w   r11, [sp, #92]
.endif
    .endif
    ldr.w   r4, [r12, #(\off + 4)]
    ldr.w   r5, [r12, #(\off + 8)]
    ldr.w   r9, [r12, #(\off + 12)]
    ldr.w   r10, [r12, #(\off + 16)]
    .if \off != 96
    str.w   r14, [sp, #\pending]
    .endif
    .if \shift
    eor.w   r4, r4, r1, ror #\shift
    eor.w   r5, r5, r3, ror #\shift
    eor.w   r6, r9, r6, ror #\shift
    eor.w   r7, r10, r7, ror #\shift
    .else
    eor.w   r4, r4, r1
    eor.w   r5, r5, r3
    eor.w   r6, r6, r9
    eor.w   r7, r7, r10
    .endif
    ldr.w   r1, [r12, #(\off + 20)]
    ldr.w   r3, [r12, #(\off + 24)]
    ldr.w   r10, [r12, #(\off + 28)]
    ldr.w   r14, [r12, #(\off + 32)]
    .if \shift
    eor.w   r8, r1, r8, ror #\shift
    eor.w   r9, r3, r0, ror #\shift
    eor.w   r10, r10, r2, ror #\shift
    eor.w   r11, r14, r11, ror #\shift
    .else
    eor.w   r8, r8, r1
    eor.w   r9, r3, r0
    eor.w   r10, r10, r2
    eor.w   r11, r11, r14
    .endif
    unpack_planes \off
.endm

.balign 4
.global rijndael256_encrypt_x4
.type rijndael256_encrypt_x4,%function
rijndael256_encrypt_x4:
    addw    r3, r1, #(14 * 128 - 4)
    push.w  {r0, r4-r11, lr}
    sub.w   sp, sp, #152
    str.w   r3, [sp, #148]
    sub.w   r12, r1, #4
    input_block 0
    input_block 4
    input_block 8
    input_block 12

    load_low 0
    ldr.w   r8, [sp, #16]
    ldr.w   r9, [sp, #20]
    ldr.w   r10, [sp, #24]
    ldr.w   r11, [sp, #28]
    key_low 0
    str.w   r14, [sp, #108]
    pack_planes
    eor.w   r4, r0, r4
    eor.w   r5, r1, r5
    eor.w   r6, r2, r6
    eor.w   r7, r3, r7
    ldr.w   r0, [r12, #20]
    ldr.w   r1, [r12, #24]
    ldr.w   r2, [r12, #28]
    ldr.w   r3, [r12, #32]!
    str.w   r12, [sp, #144]
    eor.w   r8, r0, r8
    eor.w   r9, r1, r9
    eor.w   r10, r2, r10
    eor.w   r11, r3, r11

    sub_bytes r14
    ldr.w   r12, [sp, #144]
    str.n   r6, [sp, #8]
.if BSR_USE_M4F
    str.n   r2, [sp, #24]
    vmov    s0, r3
    vmov    s1, r7
    vmov    s2, r8
    vmov    s3, r11
.else
    str.n   r7, [sp, #12]
    str.w   r8, [sp, #16]
    str.n   r0, [sp, #20]
    str.n   r2, [sp, #24]
    str.w   r11, [sp, #28]
.endif
    ldr.n   r4, [sp, #32]
    ldr.n   r5, [sp, #36]
    ldr.n   r6, [sp, #40]
    ldr.n   r7, [sp, #44]
    ldr.w   r8, [sp, #48]
    ldr.w   r9, [sp, #52]
    ldr.w   r10, [sp, #56]
    ldr.w   r11, [sp, #60]
.if BSR_USE_M4F
    ldr.w   r1, [r12, #4]
    ldr.w   r2, [r12, #8]
    ldr.w   r3, [r12, #12]
    str.w   r14, [sp, #0]
    pack_planes
    eor.w   r4, r1, r4
    eor.w   r5, r2, r5
    eor.w   r6, r3, r6
    ldr.w   r1, [r12, #16]
    ldr.w   r2, [r12, #20]
    ldr.w   r3, [r12, #24]
    ldr.w   r14, [r12, #28]
    ldr.w   r12, [r12, #32]
    str.w   r0, [sp, #20]
    eor.w   r7, r1, r7
    eor.w   r8, r2, r8
    eor.w   r9, r3, r9
.else
    ldr.w   r0, [r12, #4]
    ldr.w   r1, [r12, #8]
    ldr.w   r2, [r12, #12]
    str.w   r14, [sp, #0]
    pack_planes
    eor.w   r4, r0, r4
    eor.w   r5, r1, r5
    eor.w   r6, r2, r6
    ldr.w   r0, [r12, #16]
    ldr.w   r1, [r12, #20]
    ldr.w   r2, [r12, #24]
    ldr.w   r14, [r12, #28]
    ldr.w   r12, [r12, #32]
    str.w   r3, [sp, #4]
    eor.w   r7, r0, r7
    eor.w   r8, r1, r8
    eor.w   r9, r2, r9
.endif
    eor.w   r10, r14, r10
    eor.w   r11, r12, r11
    sub_bytes r14
    ldr.w   r12, [sp, #144]
    str.n   r6, [sp, #40]
    str.n   r7, [sp, #44]
    str.w   r8, [sp, #48]
.if BSR_USE_M4F
    str.w   r2, [sp, #56]
    str.w   r11, [sp, #60]
    vmov    s4, r0
.else
    str.n   r0, [sp, #52]
    str.n   r2, [sp, #56]
    str.w   r11, [sp, #60]
.endif
    ldr.n   r4, [sp, #64]
    ldr.n   r5, [sp, #68]
    ldr.n   r6, [sp, #72]
    ldr.n   r7, [sp, #76]
    ldr.w   r8, [sp, #80]
    ldr.w   r9, [sp, #84]
    ldr.w   r10, [sp, #88]
    ldr.w   r11, [sp, #92]
    ldr.w   r0, [r12, #36]
    ldr.w   r1, [r12, #40]
    ldr.w   r2, [r12, #44]
    str.w   r14, [sp, #32]
    pack_planes
    eor.w   r4, r0, r4
    eor.w   r5, r1, r5
    eor.w   r6, r2, r6
    ldr.w   r0, [r12, #48]
    ldr.w   r1, [r12, #52]
    ldr.w   r2, [r12, #56]
    ldr.w   r14, [r12, #60]
    ldr.w   r12, [r12, #64]
    str.w   r3, [sp, #36]
    eor.w   r7, r0, r7
    eor.w   r8, r1, r8
    eor.w   r9, r2, r9
    eor.w   r10, r14, r10
    eor.w   r11, r12, r11
    sub_bytes r14
    ldr.w   r12, [sp, #144]
    save_row2_tail
    ldr.n   r4, [sp, #96]
    ldr.n   r5, [sp, #100]
    ldr.n   r6, [sp, #104]
    ldr.n   r7, [sp, #108]
    ldr.w   r8, [sp, #112]
    ldr.w   r9, [sp, #116]
    ldr.w   r10, [sp, #120]
    ldr.w   r11, [sp, #124]
    ldr.w   r0, [r12, #68]
    ldr.w   r1, [r12, #72]
    ldr.w   r2, [r12, #76]
    ldr.w   r3, [r12, #80]
    str.w   r14, [sp, #64]
    pack_planes
    eor.w   r4, r0, r4
    eor.w   r5, r1, r5
    eor.w   r6, r2, r6
    eor.w   r7, r3, r7
    ldr.w   r0, [r12, #84]
    ldr.w   r1, [r12, #88]
    ldr.w   r2, [r12, #92]
    ldr.w   r3, [r12, #96]!
    str.w   r12, [sp, #144]
    eor.w   r8, r0, r8
    eor.w   r9, r1, r9
    eor.w   r10, r2, r10
    eor.w   r11, r3, r11
    sub_bytes

@ Both schedules use the same 88 XORs. Row 3 enters in registers.
@ AddRoundKey for row 1 overlaps the last MixColumns transfers.
@ Process rows 1, 0, 2, 3 so row 3 is ready for the next iteration.
@ On M4F, s0-s9 hold input planes 1, 3, 4, 7, 13, 18, 19, 21, 22, 23.
@ Plane 8*r + b denotes bit 7-b of row r. Keep paired narrow instructions
@ together to preserve the alignment of subsequent wide instructions.
.align 2
.Lmixcolumns:
.if BSR_USE_M4F
    ldr.w   r9, [sp, #0]
    ldr.w   r12, [sp, #32]
    ldr.n   r4, [sp, #64]
    ldr.n   r5, [sp, #36]
    ldr.w   r14, [sp, #68]
    str.w   r11, [sp, #128]
    eor.w   r10, r12, r9, ror #28
    eor.w   r11, r12, r1, ror #12
    eor.w   r12, r1, r4, ror #28
    eor.w   r1, r5, r3, ror #12
    eor.w   r14, r14, r5, ror #24
    eor.w   r5, r9, r14, ror #12
    eor.w   r9, r5, r12, ror #16
    str.w   r9, [sp, #132]
    eor.w   r9, r11, r1
    eor.w   r5, r5, r9, ror #4
    str.w   r5, [sp, #64]
    vmov    r5, s0
    eor.w   r3, r5, r3, ror #16
    eor.w   r4, r3, r4, ror #12
    eor.w   r9, r4, r9, ror #4
    eor.w   r4, r4, r10, ror #4
    str.n   r4, [sp, #96]
    ldr.n   r4, [sp, #8]
    str.w   r9, [sp, #0]
    vmov    r9, s5
    eor.w   r9, r4, r9, ror #12
    eor.w   r4, r4, r6, ror #16
    eor.w   r5, r4, r5
    eor.w   r1, r9, r1, ror #4
    eor.w   r14, r5, r14, ror #12
    eors.n  r5, r1
    str.n   r5, [sp, #68]
    ldr.w   r5, [sp, #40]
    str.w   r14, [sp, #100]
    eor.w   r6, r6, r5, ror #20
    eor.w   r14, r14, r6, ror #16
    eor.w   r1, r14, r1
    eor.w   r3, r14, r3
    ldr.w   r14, [sp, #44]
    str.w   r3, [sp, #4]
    vmov    r3, s6
    eor.w   r7, r14, r7, ror #12
    eor.w   r4, r7, r4, ror #28
    eor.w   r14, r14, r3, ror #8
    eor.w   r5, r14, r5
    eor.w   r9, r9, r5, ror #4
    eor.w   r5, r5, r4
    eor.w   r6, r9, r6, ror #16
    str.w   r5, [sp, #72]
    vmov    r5, s1
    eor.w   r7, r7, r5, ror #28
    eor.w   r3, r7, r3, ror #8
    eor.w   r9, r9, r3, ror #4
    eor.w   r4, r9, r4, ror #4
    eor.w   r5, r10, r5, ror #28
    eor.w   r7, r7, r8, ror #12
    str.w   r9, [sp, #104]
    ldr.w   r9, [sp, #48]
    str.w   r4, [sp, #8]
    vmov    r4, s2
    eor.w   r8, r8, r9, ror #20
    eor.w   r9, r9, r4, ror #28
    eor.w   r5, r5, r9
    eors.n  r3, r5
    str.n   r3, [sp, #12]
    eor.w   r3, r11, r8, ror #12
    eor.w   r14, r14, r3
    eor.w   r5, r14, r5
    eor.w   r9, r3, r9
    ldr.n   r3, [sp, #80]
    str.n   r5, [sp, #108]
    eor.w   r5, r3, r8, ror #4
    eor.w   r8, r3, r12, ror #4
    eor.w   r7, r7, r8, ror #8
    ldr.n   r3, [sp, #20]
    str.n   r7, [sp, #76]
    eor.w   r14, r14, r7
    vmov    r7, s4
    eor.w   r3, r7, r3, ror #28
    eor.w   r7, r7, r0, ror #12
    eor.w   r9, r9, r7
    eor.w   r4, r4, r5, ror #12
    eor.w   r5, r10, r5, ror #8
    eors.n  r5, r3
    str.n   r5, [sp, #16]
    eor.w   r5, r9, r5
    str.w   r5, [sp, #112]
    vmov    r5, s7
    eor.w   r0, r5, r0, ror #4
    eor.w   r8, r0, r8
    eor.w   r9, r8, r9, ror #24
    eor.w   r8, r8, r4, ror #20
    ldr.w   r4, [sp, #24]
    str.w   r8, [sp, #80]
    vmov    r8, s8
    eor.w   r4, r8, r4, ror #20
    eor.w   r8, r2, r8, ror #28
    eor.w   r5, r5, r8, ror #4
    eor.w   r3, r5, r3, ror #24
    eors.n  r0, r3
    eors.n  r3, r4
    str.n   r0, [sp, #84]
    ldr.n   r0, [sp, #56]
    str.w   r3, [sp, #116]
    eor.w   r4, r4, r0, ror #24
    eor.w   r2, r4, r2, ror #4
    eor.w   r7, r2, r7, ror #24
    eors.n  r5, r7
    eors.n  r7, r3
    ldr.n   r3, [sp, #128]
    str.n   r5, [sp, #20]
    vmov    r5, s3
    eor.w   r5, r5, r3, ror #16
    eor.w   r11, r11, r5, ror #28
    eor.w   r4, r4, r10, ror #24
    eor.w   r4, r11, r4, ror #8
    eor.w   r10, r10, r3, ror #12
    ldr.n   r3, [sp, #60]
    str.n   r4, [sp, #120]
    eor.w   r3, r3, r12, ror #12
    eor.w   r5, r3, r5, ror #28
    eors.n  r0, r5
    str.n   r5, [sp, #92]
    vmov    r5, s9
    eor.w   r5, r11, r5, ror #8
    eor.w   r0, r5, r0
    eor.w   r12, r5, r12, ror #12
    eor.w   r2, r2, r0, ror #24
    eor.w   r10, r10, r12
    eor.w   r5, r10, r8, ror #12
    eors.n  r0, r5
    eors.n  r5, r4
    eor.w   r10, r3, r10
    eor.w   r11, r10, r11
    ldr.n   r3, [sp, #144]
    str.n   r0, [sp, #24]
    str.n   r5, [sp, #88]
    ldr.n   r5, [r3, #40]
    ldr.n   r4, [r3, #44]
    ldr.n   r0, [r3, #60]
    str.w   r10, [sp, #124]
    eors.n  r5, r1
    eors.n  r6, r4
    eor.w   r10, r0, r2, ror #12
    ldr.w   r8, [r3, #52]
    ldr.n   r1, [r3, #56]
    ldr.n   r2, [r3, #36]
    ldr.n   r0, [r3, #48]
    ldr.n   r4, [sp, #132]
    ldr.w   r3, [r3, #64]
    str.w   r11, [sp, #28]
    eor.w   r8, r8, r9, ror #12
    eor.w   r9, r1, r7, ror #12
    eor.w   r4, r2, r4
    eor.w   r7, r0, r14, ror #4
    eor.w   r11, r3, r12, ror #4
    @ SubBytes on row 1, followed by rows 0, 2 and 3.
    sub_bytes
    ldr.w   r12, [sp, #144]
    str.n   r3, [sp, #36]
    str.n   r6, [sp, #40]
    str.n   r7, [sp, #44]
    str.n   r2, [sp, #56]
    str.w   r11, [sp, #60]
    vmov    s4, r0
    ldr.n   r4, [sp, #0]
    ldr.n   r5, [sp, #4]
    ldr.n   r6, [sp, #8]
    ldr.n   r7, [sp, #12]
    ldr.w   r9, [sp, #20]
    ldr.w   r10, [sp, #24]
    ldr.w   r14, [sp, #28]
    ldr.w   r0, [r12, #4]
    ldr.w   r2, [r12, #8]
    ldr.w   r3, [r12, #12]
    ldr.w   r11, [r12, #16]
    str.w   r8, [sp, #48]
    eors.n  r4, r0
    eors.n  r5, r2
    eor.w   r6, r3, r6
    eor.w   r7, r11, r7, ror #4
    ldr.w   r8, [sp, #16]
    ldr.w   r0, [r12, #20]
    ldr.w   r2, [r12, #24]
    ldr.w   r3, [r12, #28]
    ldr.w   r11, [r12, #32]
    str.w   r1, [sp, #32]
    eor.w   r8, r0, r8, ror #4
    eor.w   r9, r2, r9, ror #12
    eor.w   r10, r3, r10, ror #4
    eor.w   r11, r11, r14, ror #4
    sub_bytes
    ldr.w   r12, [sp, #144]
    str.n   r6, [sp, #8]
    str.n   r2, [sp, #24]
    vmov    s0, r3
    vmov    s1, r7
    vmov    s2, r8
    vmov    s3, r11
    ldr.n   r4, [sp, #64]
    ldr.n   r5, [sp, #68]
    ldr.n   r6, [sp, #72]
    ldr.n   r7, [sp, #76]
    ldr.w   r9, [sp, #84]
    ldr.w   r10, [sp, #88]
    ldr.w   r14, [sp, #92]
    ldr.w   r2, [r12, #68]
    ldr.w   r3, [r12, #72]
    ldr.w   r8, [r12, #76]
    ldr.w   r11, [r12, #80]
    str.n   r0, [sp, #20]
    eors.n  r4, r2
    eor.w   r5, r3, r5
    eor.w   r6, r8, r6, ror #4
    eor.w   r7, r11, r7, ror #4
    ldr.w   r8, [sp, #80]
    ldr.w   r0, [r12, #84]
    ldr.w   r2, [r12, #88]
    ldr.w   r3, [r12, #92]
    ldr.w   r11, [r12, #96]
    str.w   r1, [sp, #0]
    eor.w   r8, r0, r8, ror #12
    eor.w   r9, r2, r9, ror #12
    eor.w   r10, r3, r10, ror #4
    eor.w   r11, r11, r14, ror #4
    sub_bytes
    ldr.w   r12, [sp, #144]
    save_row2_tail
    ldr.n   r4, [sp, #96]
    ldr.n   r5, [sp, #100]
    ldr.n   r6, [sp, #104]
    ldr.n   r7, [sp, #108]
    ldr.w   r8, [sp, #112]
    ldr.w   r9, [sp, #116]
    ldr.w   r10, [sp, #120]
    ldr.w   r14, [sp, #124]
    ldr.w   r0, [r12, #100]
    ldr.w   r2, [r12, #104]
    ldr.w   r3, [r12, #108]
    ldr.w   r11, [r12, #112]
    str.n   r1, [sp, #64]
    eors.n  r4, r0
    eors.n  r5, r2
    eors.n  r6, r3
    eor.w   r7, r11, r7, ror #4
    ldr.w   r0, [r12, #116]
    ldr.w   r1, [r12, #120]
    ldr.w   r2, [r12, #124]
    ldr.w   r3, [r12, #128]!
    ldr.w   r11, [sp, #148]
    str.w   r12, [sp, #144]
    cmp.w   r12, r11
    eor.w   r8, r0, r8, ror #4
    eor.w   r9, r1, r9, ror #12
    eor.w   r10, r2, r10, ror #4
    eor.w   r11, r3, r14, ror #4
.else
    ldr.w   r9, [sp, #36]
    ldr.n   r5, [sp, #68]
    ldr.n   r4, [sp, #4]
    ldr.w   r12, [sp, #8]
    ldr.w   r10, [sp, #72]
    str.w   r11, [sp, #128]
    eor.w   r11, r9, r3, ror #12
    eor.w   r9, r9, r5, ror #8
    eor.w   r5, r4, r3, ror #16
    eor.w   r14, r12, r10, ror #12
    eor.w   r10, r12, r6, ror #16
    eor.w   r4, r4, r10
    eor.w   r12, r14, r11, ror #4
    eor.w   r3, r4, r9, ror #4
    eor.w   r4, r4, r12
    str.n   r4, [sp, #68]
    ldr.n   r4, [sp, #40]
    str.w   r3, [sp, #104]
    eor.w   r6, r6, r4, ror #20
    eor.w   r3, r3, r6, ror #16
    eor.w   r12, r12, r3
    eor.w   r3, r5, r3
    str.w   r12, [sp, #132]
    ldr.w   r12, [sp, #0]
    str.w   r3, [sp, #4]
    eor.w   r3, r12, r9, ror #4
    ldr.w   r9, [sp, #32]
    str.w   r3, [sp, #136]
    eor.w   r12, r12, r9, ror #4
    eor.w   r9, r9, r1, ror #12
    eor.w   r11, r9, r11
    eor.w   r3, r3, r11, ror #4
    str.n   r3, [sp, #96]
    ldr.n   r3, [sp, #64]
    eor.w   r1, r3, r1, ror #4
    eor.w   r5, r5, r3, ror #12
    eor.w   r3, r12, r5
    eor.w   r5, r5, r11, ror #4
    ldr.w   r11, [sp, #44]
    str.n   r3, [sp, #100]
    ldr.n   r3, [sp, #76]
    str.w   r5, [sp, #0]
    eor.w   r7, r11, r7, ror #12
    eor.w   r5, r10, r7, ror #4
    eor.w   r11, r11, r3, ror #8
    eor.w   r10, r4, r11
    eor.w   r4, r14, r10, ror #4
    eor.w   r10, r5, r10, ror #4
    ldr.w   r14, [sp, #12]
    str.w   r10, [sp, #72]
    eor.w   r10, r4, r6, ror #16
    eor.w   r7, r14, r7, ror #4
    eor.w   r3, r7, r3, ror #12
    eors.n  r4, r3
    ldr.n   r6, [sp, #48]
    str.n   r4, [sp, #108]
    eors.n  r5, r4
    ldr.n   r4, [sp, #16]
    str.n   r5, [sp, #8]
    eor.w   r5, r6, r8, ror #12
    eor.w   r6, r6, r4, ror #28
    eor.w   r14, r14, r12
    eor.w   r14, r14, r6, ror #4
    eor.w   r3, r3, r14
    eor.w   r8, r7, r8, ror #16
    ldr.n   r7, [sp, #80]
    str.n   r3, [sp, #12]
    eor.w   r3, r5, r9
    eor.w   r11, r11, r3
    eor.w   r14, r14, r11, ror #4
    eor.w   r5, r7, r5, ror #24
    eor.w   r7, r7, r1
    eor.w   r8, r7, r8, ror #20
    eor.w   r11, r8, r11, ror #24
    eors.n  r3, r6
    ldr.n   r6, [sp, #20]
    str.w   r14, [sp, #112]
    ldr.w   r14, [sp, #52]
    str.w   r8, [sp, #76]
    eor.w   r6, r6, r14, ror #4
    eor.w   r14, r0, r14, ror #20
    eor.w   r8, r3, r14, ror #12
    eor.w   r3, r12, r5, ror #12
    eor.w   r3, r6, r3
    eor.w   r4, r5, r4, ror #20
    ldr.n   r5, [sp, #84]
    str.n   r3, [sp, #16]
    eor.w   r3, r3, r8, ror #4
    eor.w   r0, r5, r0, ror #4
    eor.w   r7, r7, r0
    eor.w   r8, r7, r8, ror #24
    eors.n  r7, r4
    ldr.n   r4, [sp, #24]
    str.n   r3, [sp, #116]
    ldr.n   r3, [sp, #88]
    str.w   r7, [sp, #80]
    eor.w   r7, r3, r4, ror #20
    eor.w   r4, r3, r2, ror #4
    eor.w   r5, r4, r5
    eor.w   r6, r5, r6, ror #20
    eors.n  r0, r6
    ldr.n   r3, [sp, #128]
    str.n   r0, [sp, #84]
    eors.n  r6, r7
    ldr.n   r0, [sp, #56]
    str.n   r6, [sp, #120]
    eor.w   r7, r7, r0, ror #24
    eor.w   r2, r7, r2, ror #4
    eor.w   r14, r14, r2, ror #28
    eor.w   r5, r5, r14, ror #4
    eor.w   r14, r14, r6, ror #28
    ldr.n   r6, [sp, #28]
    str.n   r5, [sp, #20]
    eor.w   r6, r6, r3, ror #16
    eor.w   r9, r9, r6, ror #28
    eor.w   r7, r7, r12, ror #20
    eor.w   r7, r7, r9, ror #24
    ldr.n   r5, [sp, #60]
    str.n   r7, [sp, #124]
    eor.w   r5, r1, r5, ror #24
    eor.w   r6, r5, r6, ror #20
    eor.w   r0, r6, r0, ror #24
    eor.w   r12, r3, r12, ror #16
    ldr.n   r3, [sp, #92]
    str.n   r6, [sp, #92]
    eor.w   r3, r3, r9, ror #24
    eors.n  r0, r3
    eors.n  r3, r1
    eor.w   r2, r0, r2
    eor.w   r6, r3, r12, ror #4
    eors.n  r4, r6
    eors.n  r0, r4
    ldr.w   r12, [sp, #136]
    str.w   r0, [sp, #24]
    eor.w   r12, r1, r12, ror #20
    eors.n  r7, r4
    eors.n  r6, r5
    eor.w   r9, r9, r6, ror #8
    ldr.n   r1, [sp, #144]
    str.n   r7, [sp, #88]
    ldr.n   r5, [r1, #44]
    ldr.n   r7, [r1, #60]
    ldr.n   r4, [r1, #52]
    str.n   r6, [sp, #140]
    eor.w   r6, r5, r10
    eor.w   r10, r7, r2, ror #12
    eor.w   r8, r4, r8, ror #12
    ldr.n   r7, [r1, #40]
    ldr.n   r4, [r1, #56]
    ldr.n   r0, [r1, #36]
    ldr.n   r2, [r1, #48]
    ldr.n   r5, [sp, #132]
    ldr.n   r1, [r1, #64]
    str.w   r9, [sp, #28]
    eor.w   r5, r7, r5
    eor.w   r9, r4, r14, ror #16
    eor.w   r4, r0, r12, ror #12
    eor.w   r7, r2, r11, ror #12
    eor.w   r11, r1, r3, ror #12
    @ SubBytes on row 1, followed by rows 0, 2 and 3.
    sub_bytes
    ldr.w   r12, [sp, #144]
    str.n   r3, [sp, #36]
    str.n   r6, [sp, #40]
    str.n   r7, [sp, #44]
    str.n   r0, [sp, #52]
    str.w   r2, [sp, #56]
    str.w   r11, [sp, #60]
    ldr.n   r4, [sp, #0]
    ldr.n   r5, [sp, #4]
    ldr.n   r6, [sp, #8]
    ldr.n   r7, [sp, #12]
    ldr.w   r9, [sp, #20]
    ldr.w   r10, [sp, #24]
    ldr.w   r14, [sp, #28]
    ldr.w   r0, [r12, #4]
    ldr.w   r2, [r12, #8]
    ldr.w   r3, [r12, #12]
    ldr.w   r11, [r12, #16]
    str.w   r8, [sp, #48]
    eors.n  r4, r0
    eors.n  r5, r2
    eor.w   r6, r3, r6
    eor.w   r7, r11, r7
    ldr.w   r8, [sp, #16]
    ldr.w   r0, [r12, #20]
    ldr.w   r2, [r12, #24]
    ldr.w   r3, [r12, #28]
    ldr.w   r11, [r12, #32]
    str.w   r1, [sp, #32]
    eor.w   r8, r0, r8
    eor.w   r9, r2, r9, ror #12
    eor.w   r10, r3, r10, ror #12
    eor.w   r11, r11, r14, ror #4
    sub_bytes
    ldr.w   r12, [sp, #144]
    str.n   r3, [sp, #4]
    str.n   r6, [sp, #8]
    str.n   r7, [sp, #12]
    str.n   r0, [sp, #20]
    str.w   r2, [sp, #24]
    str.w   r11, [sp, #28]
    ldr.n   r4, [sp, #96]
    ldr.n   r5, [sp, #68]
    ldr.n   r6, [sp, #72]
    ldr.n   r7, [sp, #76]
    ldr.w   r9, [sp, #84]
    ldr.w   r10, [sp, #88]
    ldr.w   r14, [sp, #92]
    ldr.w   r0, [r12, #68]
    ldr.w   r2, [r12, #72]
    ldr.w   r3, [r12, #76]
    ldr.w   r11, [r12, #80]
    str.w   r8, [sp, #16]
    eors.n  r4, r0
    eors.n  r5, r2
    eor.w   r6, r3, r6
    eor.w   r7, r11, r7, ror #12
    ldr.w   r8, [sp, #80]
    ldr.w   r0, [r12, #84]
    ldr.w   r2, [r12, #88]
    ldr.w   r3, [r12, #92]
    ldr.w   r11, [r12, #96]
    str.w   r1, [sp, #0]
    eor.w   r8, r0, r8, ror #12
    eor.w   r9, r2, r9, ror #12
    eor.w   r10, r3, r10, ror #12
    eor.w   r11, r11, r14, ror #12
    sub_bytes
    ldr.w   r12, [sp, #144]
    save_row2_tail
    ldr.n   r4, [sp, #100]
    ldr.n   r5, [sp, #104]
    ldr.n   r6, [sp, #108]
    ldr.n   r7, [sp, #112]
    ldr.w   r8, [sp, #116]
    ldr.w   r9, [sp, #120]
    ldr.w   r10, [sp, #124]
    ldr.w   r14, [sp, #140]
    ldr.w   r0, [r12, #100]
    ldr.w   r2, [r12, #104]
    ldr.w   r3, [r12, #108]
    ldr.w   r11, [r12, #112]
    str.n   r1, [sp, #64]
    eors.n  r4, r0
    eors.n  r5, r2
    eors.n  r6, r3
    eor.w   r7, r11, r7
    ldr.w   r0, [r12, #116]
    ldr.w   r1, [r12, #120]
    ldr.w   r2, [r12, #124]
    ldr.w   r3, [r12, #128]!
    ldr.w   r11, [sp, #148]
    str.w   r12, [sp, #144]
    cmp.w   r12, r11
    eor.w   r8, r0, r8
    eor.w   r9, r1, r9, ror #12
    eor.w   r10, r2, r10, ror #12
    eor.w   r11, r3, r14, ror #12
.endif
    sub_bytes r1, .w
    bne.w   .Lmixcolumns

    ldr.w   r12, [sp, #144]
    final_row 96, 16, 0
    final_row 0, 0, 124
    final_row 32, 4, 28
    final_row 64, 12, 60
    ldr.w   r2, [sp, #152]
    output_block 0
    output_block 4
    output_block 8
    output_block 12
    add     sp, #156
    pop.w   {r4-r11, pc}
.size rijndael256_encrypt_x4, .-rijndael256_encrypt_x4

@ The four-block schedule is independent of the single-block format.
@ In the staging area each bit of row r and column c occupies 4*c+r.
@ Pair even and odd columns before this transpose. Unused high nibbles
@ never contribute to an active column. Scratch occupies bytes 1440..1919
@ of the caller's output. There is no extra key buffer on the stack.
.section .text.rijndael256_slice_key_x4,"ax",%progbits
.balign 4
.Lslice_key:
    swpmv   r7, r8, r4, r8, #0x55555555, 1, r7
    swpmv   r5, r4, r6, r10, #0x55555555, 1, r9
    swpmv   r9, r3, r1, r3, #0x55555555, 1, r6
    swpmv   r11, r10, r0, r2, #0x55555555, 1, r6
    swpmv   r6, r4, r8, r4, #0x33333333, 2, r0
    swpmv   r7, r5, r7, r5, #0x33333333, 2, r0
    swpmv   r10, r8, r10, r3, #0x33333333, 2, r0
    swpmv   r11, r9, r11, r9, #0x33333333, 2, r0
    swpmv   r8, r4, r8, r4, #0x0f0f0f0f, 4, r0
    swpmv   r9, r5, r9, r5, #0x0f0f0f0f, 4, r0
    swpmv   r10, r6, r10, r6, #0x0f0f0f0f, 4, r0
    swpmv   r11, r7, r11, r7, #0x0f0f0f0f, 4, r0
    bx      lr

.macro key_sub_word
    stm.w   r12, {r4-r11}
    strd    r12, lr, [sp, #0]
    sub_bytes
    ldr.w   r12, [sp, #0]
.endm

@ Select one vertical nibble of S(last). BIC removes the missing
@ 0x63 bit when needed. Duplicating bit 0 above the nibble lets the
@ shifted XOR implement RotWord. Prefix distances are 1, 2 and 4 columns.
@ Nk=4 alternates between adding a high half and consuming it.
.macro prefix dst, sub, old, invert, nk, upper
    .if \invert
    bic.w   \dst, r9, \sub, lsr #(4 * \nk - 4 + 16 * \upper)
    .else
    ubfx    \dst, \sub, #(4 * \nk - 4 + 16 * \upper), #4
    .endif
    bfi     \dst, \dst, #4, #1
    .if \upper
    lsr.w   \old, \old, #16
    .endif
    eor.w   \dst, \old, \dst, lsr #1
    eor.w   \dst, \dst, \dst, lsl #4
    eor.w   \dst, \dst, \dst, lsl #8
    .if \nk != 4
    eor.w   \dst, \dst, \dst, lsl #16
    .elseif !\upper
    pkhbt   \dst, \old, \dst, lsl #16
    .endif
.endm

.macro prefix_group nk, upper=0
    mov.w   r9, #15
    ldr.w   r10, [r12, #28]
    ldr.w   r5, [r12, #24]
    ldr.w   r4, [r12, #4]
    ldr.w   r14, [r12, #8]
    prefix  r11, r11, r10, 1, \nk, \upper
    prefix  r10, r2, r5, 1, \nk, \upper
    prefix  r5, r3, r4, 1, \nk, \upper
    prefix  r6, r6, r14, 1, \nk, \upper
    ldr.w   r9, [r12, #16]
    ldr.w   r2, [r12, #12]
    ldr.w   r3, [r12, #20]
    ldr.w   r14, [r12, #0]
    prefix  r8, r8, r9, 0, \nk, \upper
    prefix  r7, r7, r2, 0, \nk, \upper
    prefix  r9, r0, r3, 0, \nk, \upper
    prefix  r4, r1, r14, 0, \nk, \upper
.endm

@ The first eight-column scan already propagated word 3 into the
@ high half. Replace that contribution by S(word 3) with a delta.
@ A four-bit value times 0x1111 repeats it four times with no overlap.
.macro finish dst, sub, old, invert
    eor.w   \dst, \old, \sub
    .if \invert
    bic.w   \dst, r9, \dst, lsr #12
    .else
    ubfx    \dst, \dst, #12, #4
    .endif
    mul     \dst, \dst, r14
    eor.w   \dst, \old, \dst, lsl #16
.endm

.macro finish_group
    movw    r14, #0x1111
    mov.w   r9, #15
    ldr.w   r10, [r12, #28]
    ldr.w   r5, [r12, #24]
    ldr.w   r4, [r12, #4]
    finish  r11, r11, r10, 1
    finish  r10, r2, r5, 1
    finish  r5, r3, r4, 1
    ldr.w   r3, [r12, #8]
    ldr.w   r2, [r12, #16]
    finish  r6, r6, r3, 1
    finish  r8, r8, r2, 0
    ldr.w   r9, [r12, #12]
    ldr.w   r3, [r12, #20]
    ldr.w   r2, [r12, #0]
    finish  r7, r7, r9, 0
    finish  r9, r0, r3, 0
    finish  r4, r1, r2, 0
.endm

.section .text.rijndael256_advance4_x4,"ax",%progbits
.balign 4
.Lfirst_half:
    key_sub_word
    prefix_group 4
    movw    r0, #0x1111
    ldr.w   pc, [sp, #4]

.balign 4
.Lsecond_half:
    key_sub_word
    prefix_group 4, 1
    add.w   r12, r12, #32
    ldr.w   pc, [sp, #4]

.section .text.rijndael256_advance6_x4,"ax",%progbits
.balign 4
.Ladvance6:
    key_sub_word
    prefix_group 6
    ldr.w   pc, [sp, #4]

@ The two adjacent SubWord operations share the saved cursor and
@ return address. The first group starts at the second operation.
.section .text.rijndael256_advance8_x4,"ax",%progbits
.balign 4
.Lfirst8:
    strd    r12, lr, [sp, #0]
    b       .Lstart8

.balign 4
.Lpair8:
    add.w   r12, r12, #32
    key_sub_word
    finish_group
.Lstart8:
    stm.w   r12, {r4-r11}
    sub_bytes
    ldr.w   r12, [sp, #0]
    prefix_group 8
    ldr.w   pc, [sp, #4]

@ Four groups of six columns fill three round keys. The first three
@ groups reside in memory and the fourth is still live in r4-r11.
.section .text.rijndael256_join6_x4,"ax",%progbits
.balign 4
.Ljoin6:
    sub.w   r12, r12, #64
    .irp reg, 4, 5, 6, 7, 8, 9, 10, 11
    ldr.w   r0, [r12, #(4 * (\reg - 4))]
    ldr.w   r1, [r12, #(4 * (\reg - 4) + 32)]
    ldr.w   r2, [r12, #(4 * (\reg - 4) + 64)]
    bfi     r0, r1, #24, #8
    lsr.w   r1, r1, #8
    pkhbt   r1, r1, r2, lsl #16
    ubfx    r2, r2, #16, #8
    orr.w   r2, r2, r\reg, lsl #8
    str.w   r0, [r12, #(4 * (\reg - 4))]
    str.w   r1, [r12, #(4 * (\reg - 4) + 32)]
    str.w   r2, [r12, #(4 * (\reg - 4) + 64)]
    .endr
    add.w   r12, r12, #96
    bx      lr

@ A prefix duplicates the first row's constant across its columns.
@ In the first Nk=4 half, only the top 16 bits belong to the new group.
.macro advance fn, rc, upper=0
    bl      \fn
    .irp reg, 4, 5, 6, 7, 8, 9, 10, 11
    .if (\rc & (1 << (11 - \reg)))
    .if \upper
    eor.w   r\reg, r\reg, r0, lsl #16
    .else
    eor.w   r\reg, r\reg, #0x11111111
    .endif
    .endif
    .endr
.endm

.section .text.rijndael256_keyschedule_128_x4,"ax",%progbits
.balign 4
.global rijndael256_keyschedule_128_x4
.type rijndael256_keyschedule_128_x4,%function
rijndael256_keyschedule_128_x4:
    push.w  {r4-r12, lr}
    sub     sp, #8
    add.w   r12, r0, #1440
    ldm.w   r1, {r4-r7}
    swpmv   r0, r2, r4, r6, #0x00ff00ff, 8, r14
    swpmv   r4, r8, r5, r7, #0x00ff00ff, 8, r14
    lsr.w   r1, r0, #16
    lsr.w   r3, r2, #16
    lsr.w   r6, r4, #16
    lsr.w   r10, r8, #16
    bl      .Lslice_key

    advance .Lfirst_half, 0x01, 1
    advance .Lsecond_half, 0x02
    advance .Lfirst_half, 0x04, 1
    advance .Lsecond_half, 0x08
    advance .Lfirst_half, 0x10, 1
    advance .Lsecond_half, 0x20
    advance .Lfirst_half, 0x40, 1
    advance .Lsecond_half, 0x80
    advance .Lfirst_half, 0x1b, 1
    advance .Lsecond_half, 0x36
    advance .Lfirst_half, 0x6c, 1
    advance .Lsecond_half, 0xd8
    advance .Lfirst_half, 0xab, 1
    advance .Lsecond_half, 0x4d
    advance .Lfirst_half, 0x9a, 1
    advance .Lsecond_half, 0x2f
    advance .Lfirst_half, 0x5e, 1
    advance .Lsecond_half, 0xbc
    advance .Lfirst_half, 0x63, 1
    advance .Lsecond_half, 0xc6
    advance .Lfirst_half, 0x97, 1
    advance .Lsecond_half, 0x35
    advance .Lfirst_half, 0x6a, 1
    advance .Lsecond_half, 0xd4
    advance .Lfirst_half, 0xb3, 1
    advance .Lsecond_half, 0x7d
    advance .Lfirst_half, 0xfa, 1
    advance .Lsecond_half, 0xef
    advance .Lfirst_half, 0xc5, 1
    stmia.w r12!, {r4-r11}
    sub.w   r12, r12, #480
    b.w     .Lspread
.size rijndael256_keyschedule_128_x4, .-rijndael256_keyschedule_128_x4

.section .text.rijndael256_keyschedule_192_x4,"ax",%progbits
.balign 4
.global rijndael256_keyschedule_192_x4
.type rijndael256_keyschedule_192_x4,%function
rijndael256_keyschedule_192_x4:
    push.w  {r4-r12, lr}
    sub     sp, #8
    add.w   r12, r0, #1440
    ldm.w   r1, {r4-r9}
    swpmv   r4, r6, r4, r6, #0x00ff00ff, 8, r14
    swpmv   r5, r7, r5, r7, #0x00ff00ff, 8, r14
    lsr.w   r10, r8, #8
    lsr.w   r11, r9, #8
    pkhbt   r0, r4, r8, lsl #16
    pkhtb   r1, r8, r4, asr #16
    pkhbt   r2, r6, r10, lsl #16
    pkhtb   r3, r10, r6, asr #16
    pkhbt   r4, r5, r9, lsl #16
    pkhtb   r6, r9, r5, asr #16
    pkhbt   r8, r7, r11, lsl #16
    pkhtb   r10, r11, r7, asr #16
    bl      .Lslice_key

    advance .Ladvance6, 0x01
    add.w   r12, r12, #32
    advance .Ladvance6, 0x02
    add.w   r12, r12, #32
    advance .Ladvance6, 0x04
    bl      .Ljoin6
    advance .Ladvance6, 0x08
    advance .Ladvance6, 0x10
    add.w   r12, r12, #32
    advance .Ladvance6, 0x20
    add.w   r12, r12, #32
    advance .Ladvance6, 0x40
    bl      .Ljoin6
    advance .Ladvance6, 0x80
    advance .Ladvance6, 0x1b
    add.w   r12, r12, #32
    advance .Ladvance6, 0x36
    add.w   r12, r12, #32
    advance .Ladvance6, 0x6c
    bl      .Ljoin6
    advance .Ladvance6, 0xd8
    advance .Ladvance6, 0xab
    add.w   r12, r12, #32
    advance .Ladvance6, 0x4d
    add.w   r12, r12, #32
    advance .Ladvance6, 0x9a
    bl      .Ljoin6
    advance .Ladvance6, 0x2f
    advance .Ladvance6, 0x5e
    add.w   r12, r12, #32
    advance .Ladvance6, 0xbc
    add.w   r12, r12, #32
    advance .Ladvance6, 0x63
    bl      .Ljoin6
    sub.w   r12, r12, #480
    b.w     .Lspread
.size rijndael256_keyschedule_192_x4, .-rijndael256_keyschedule_192_x4

.section .text.rijndael256_keyschedule_256_x4,"ax",%progbits
.balign 4
.global rijndael256_keyschedule_256_x4
.type rijndael256_keyschedule_256_x4,%function
rijndael256_keyschedule_256_x4:
    push.w  {r4-r12, lr}
    sub     sp, #8
    add.w   r12, r0, #1440
    ldm.w   r1, {r4-r11}
    swpmv   r4, r6, r4, r6, #0x00ff00ff, 8, r14
    swpmv   r5, r7, r5, r7, #0x00ff00ff, 8, r14
    swpmv   r8, r10, r8, r10, #0x00ff00ff, 8, r14
    swpmv   r9, r11, r9, r11, #0x00ff00ff, 8, r14
    pkhbt   r0, r4, r8, lsl #16
    pkhtb   r1, r8, r4, asr #16
    pkhbt   r2, r6, r10, lsl #16
    pkhtb   r3, r10, r6, asr #16
    pkhbt   r4, r5, r9, lsl #16
    pkhtb   r6, r9, r5, asr #16
    pkhbt   r8, r7, r11, lsl #16
    pkhtb   r10, r11, r7, asr #16
    bl      .Lslice_key

    advance .Lfirst8, 0x01
    advance .Lpair8, 0x02
    advance .Lpair8, 0x04
    advance .Lpair8, 0x08
    advance .Lpair8, 0x10
    advance .Lpair8, 0x20
    advance .Lpair8, 0x40
    advance .Lpair8, 0x80
    advance .Lpair8, 0x1b
    advance .Lpair8, 0x36
    advance .Lpair8, 0x6c
    advance .Lpair8, 0xd8
    advance .Lpair8, 0xab
    advance .Lpair8, 0x4d
    add.w   r12, r12, #32
    @ The final group needs no new return address.
    stm.w   r12, {r4-r11}
    str.w   r12, [sp, #0]
    sub_bytes
    ldr.w   r12, [sp, #0]
    finish_group
    stmia.w r12!, {r4-r11}
    sub.w   r12, r12, #480
    b.w     .Lspread
.size rijndael256_keyschedule_256_x4, .-rijndael256_keyschedule_256_x4

@ Take row r at bit 4*c+r. After masking, (x << 4) - x expands
@ each one into its own four-bit field. BIC folds 0x63 into K1..K14.
@ Pre-invert the four affected planes of K0 to leave K0 unbiased.
@ Load all eight words before writing. The two cursors meet after K14.
.macro lanes x, op, off
    \op     r0, r14, \x
    \op     r2, r14, \x, lsr #1
    \op     r3, r14, \x, lsr #2
    \op     \x, r14, \x, lsr #3
    rsb.w   r0, r0, r0, lsl #4
    rsb.w   r2, r2, r2, lsl #4
    rsb.w   r3, r3, r3, lsl #4
    rsb.w   \x, \x, \x, lsl #4
    str.w   r0, [r1, #(\off + 0)]
    str.w   r2, [r1, #(\off + 32)]
    str.w   r3, [r1, #(\off + 64)]
    str.w   \x, [r1, #(\off + 96)]
.endm

.section .text.rijndael256_spread_x4,"ax",%progbits
.balign 4
.Lspread:
    sub.w   r1, r12, #1440
    mov.w   r14, #0x11111111
    ldmia.w r12!, {r4-r11}
    mvn.w   r5, r5
    mvn.w   r6, r6
    mvn.w   r10, r10
    mvn.w   r11, r11
    b       .Lfirst
.balign 4
.Lmore:
    ldmia.w r12!, {r4-r11}
.Lfirst:
    lanes   r4, and.w, 0
    lanes   r5, bic.w, 4
    lanes   r6, bic.w, 8
    lanes   r7, and.w, 12
    lanes   r8, and.w, 16
    lanes   r9, and.w, 20
    lanes   r10, bic.w, 24
    lanes   r11, bic.w, 28
    add.w   r1, r1, #128
    cmp     r1, r12
    bne.w   .Lmore
    add     sp, #8
    pop.w   {r4-r12, pc}

.section .note.GNU-stack,"",%progbits
