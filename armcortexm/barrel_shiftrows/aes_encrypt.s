/******************************************************************************
* Eight-block AES-128 and AES-256 encryption for Cortex-M4 using
* the barrel-shiftrows representation.
*
* See the paper at https://eprint.iacr.org/2020/1123.pdf for more details.
*
* @author   Alexandre Adomnicai, Nanyang Technological University, Singapore
*           alexandre.adomnicai@ntu.edu.sg
*
* @date     October 2020
******************************************************************************/

@ Little-endian Thumb-2 with DSP halfword packing. All buffers are word aligned.
@ r0 = 128-byte output, r1 = expanded key, r2 = 128-byte input.
@ Input and output may coincide. The round key layout is unchanged.
@
@ Frame after PUSH and SUB (byte offsets from the fixed SP)
@   0..127   Four rows, eight planes each, most significant bit first
@ 128..143   MixColumns spills and the last output plane on M4
@ 144,148    Biased key cursor and its public stopping value
@ 152..191   Saved output pointer, r4 through r11 and return address

.syntax unified
.thumb
@ GNU as: --defsym BSR_USE_M4F=1 selects the Cortex-M4F schedule.
@ The M4F schedule needs FP access enabled on entry and uses s0-s9.
.ifndef BSR_USE_M4F
    .equ BSR_USE_M4F, 0
.endif
.if BSR_USE_M4F
    .fpu fpv4-sp-d16
.endif
.section .text.aes256_encrypt,"ax",%progbits

.macro swpmv out0, out1, in0, in1, m, n, tmp
    eor     \tmp, \in1, \in0, lsr #\n
    and.w   \tmp, \tmp, \m
    eor     \out1, \in1, \tmp
    eor     \out0, \in0, \tmp, lsl #\n
.endm

@ Convert two blocks at a time between columns and rows. Each PKH pair
@ does the halfword stage of the transpose after swapping alternate bytes.
.macro swap_bytes
    swpmv   r4, r5, r4, r5, #0x00ff00ff, 8, r0
    swpmv   r6, r7, r6, r7, #0x00ff00ff, 8, r0
    swpmv   r8, r9, r8, r9, #0x00ff00ff, 8, r0
    swpmv   r10, r11, r10, r11, #0x00ff00ff, 8, r0
.endm

.macro input_pair off
    ldmia   r2!, {r4-r11}
    swap_bytes
    pkhbt   r0, r4, r6, lsl #16
    pkhtb   r1, r6, r4, asr #16
    str.n   r0, [sp, #(\off + 0)]
    str.n   r1, [sp, #(\off + 64)]
    pkhbt   r0, r8, r10, lsl #16
    pkhtb   r1, r10, r8, asr #16
    str.n   r0, [sp, #(\off + 4)]
    str.n   r1, [sp, #(\off + 68)]
    pkhbt   r0, r5, r7, lsl #16
    pkhtb   r1, r7, r5, asr #16
    str.n   r0, [sp, #(\off + 32)]
    str.n   r1, [sp, #(\off + 96)]
    pkhbt   r0, r9, r11, lsl #16
    pkhtb   r1, r11, r9, asr #16
    str.n   r0, [sp, #(\off + 36)]
    str.n   r1, [sp, #(\off + 100)]
.endm

.macro output_pair off
    .if \off
    ldr.w   r4, [sp, #(\off + 0)]
    .else
    ldr.n   r2, [sp, #152]
    ldr.n   r4, [sp, #0]
    .endif
    ldr.w   r8, [sp, #(\off + 4)]
    ldr.w   r5, [sp, #(\off + 32)]
    ldr.w   r9, [sp, #(\off + 36)]
    .if \off
    ldr.w   r6, [sp, #(\off + 64)]
    ldr.w   r10, [sp, #(\off + 68)]
    .endif
    ldr.w   r7, [sp, #(\off + 96)]
    ldr.w   r11, [sp, #(\off + 100)]
    swap_bytes
    pkhbt   r0, r4, r6, lsl #16
    pkhtb   r4, r6, r4, asr #16
    pkhbt   r6, r8, r10, lsl #16
    pkhtb   r8, r10, r8, asr #16
    pkhbt   r1, r5, r7, lsl #16
    pkhtb   r5, r7, r5, asr #16
    pkhbt   r7, r9, r11, lsl #16
    pkhtb   r9, r11, r9, asr #16
    stmia   r2!, {r0, r1, r4-r9}
.endm

@ Transpose the eight words of one row into eight bit planes.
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

@ The last row unpacked is row 2. Keep its first pair in r6 and r10
@ for output_pair 0. Other rows leave one delayed store in lr.
.macro unpack_planes off
    swpmv   r8, r4, r8, r4, #0x0f0f0f0f, 4, r0
    swpmv   r9, r5, r9, r5, #0x0f0f0f0f, 4, r0
    swpmv   r10, r6, r10, r6, #0x0f0f0f0f, 4, r0
    swpmv   r11, r7, r11, r7, #0x0f0f0f0f, 4, r0
    swpmv   r6, r4, r6, r4, #0x33333333, 2, r0
    swpmv   r7, r5, r7, r5, #0x33333333, 2, r0
    swpmv   r10, r8, r10, r8, #0x33333333, 2, r0
    swpmv   r11, r9, r11, r9, #0x33333333, 2, r0
    .if \off == 64
    swpmv   r7, r0, r7, r6, #0x55555555, 1, r3
    swpmv   r11, r1, r11, r10, #0x55555555, 1, r3
    swpmv   r9, r8, r9, r8, #0x55555555, 1, r3
    swpmv   r10, r6, r5, r4, #0x55555555, 1, r3
    str.n   r0, [sp, #72]
    str.n   r7, [sp, #76]
    str.w   r8, [sp, #80]
    str.w   r9, [sp, #84]
    str.w   r1, [sp, #88]
    str.w   r11, [sp, #92]
    .else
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

.align 2
.global aes256_encrypt
.type aes256_encrypt,%function
aes256_encrypt:
    addw    r3, r1, #(14 * 128 - 4)
    b.w     .Lstart
.size aes256_encrypt, .-aes256_encrypt

.section .text.aes128_encrypt,"ax",%progbits
.align 2
.global aes128_encrypt
.type aes128_encrypt,%function
aes128_encrypt:
    addw    r3, r1, #(10 * 128 - 4)
    b.w     .Lstart
.size aes128_encrypt, .-aes128_encrypt

.section .text.aes_barrel_rounds,"ax",%progbits
.balign 4
.Lstart:
    push.w  {r0, r4-r11, lr}
    sub.w   sp, sp, #152
    str.w   r3, [sp, #148]
    sub.w   r12, r1, #4

    input_pair 0
    input_pair 8
    input_pair 16

    @ Blocks 6 and 7 send the last two words of row 0 straight to packing.
    ldmia   r2!, {r4-r11}
    swap_bytes
    pkhtb   r0, r6, r4, asr #16
    pkhtb   r1, r10, r8, asr #16
    str.n   r0, [sp, #88]
    str.n   r1, [sp, #92]
    pkhbt   r0, r5, r7, lsl #16
    pkhtb   r1, r7, r5, asr #16
    str.n   r0, [sp, #56]
    str.n   r1, [sp, #120]
    pkhbt   r0, r9, r11, lsl #16
    pkhtb   lr, r11, r9, asr #16
    str.w   r0, [sp, #60]
    pkhbt   r11, r8, r10, lsl #16
    pkhbt   r10, r4, r6, lsl #16

    load_low 0
    ldr.w   r8, [sp, #16]
    ldr.w   r9, [sp, #20]
    key_low 0
    str.w   r14, [sp, #124]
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
mixcolumns:
.if BSR_USE_M4F
    ldr.w   r9, [sp, #0]
    ldr.w   r12, [sp, #32]
    ldr.n   r4, [sp, #64]
    ldr.n   r5, [sp, #36]
    ldr.w   r14, [sp, #68]
    str.w   r11, [sp, #128]
    eor.w   r10, r12, r9, ror #24
    eor.w   r11, r12, r1, ror #16
    eor.w   r12, r1, r4, ror #24
    eor.w   r1, r5, r3, ror #16
    eor.w   r14, r14, r5, ror #24
    eor.w   r5, r9, r14, ror #16
    eor.w   r9, r5, r12, ror #24
    str.w   r9, [sp, #132]
    eor.w   r9, r11, r1
    eor.w   r5, r5, r9, ror #8
    str.w   r5, [sp, #64]
    vmov    r5, s0
    eor.w   r3, r5, r3, ror #24
    eor.w   r4, r3, r4, ror #16
    eor.w   r9, r4, r9, ror #8
    eor.w   r4, r4, r10, ror #8
    str.n   r4, [sp, #96]
    ldr.n   r4, [sp, #8]
    str.w   r9, [sp, #0]
    vmov    r9, s5
    eor.w   r9, r4, r9, ror #16
    eor.w   r4, r4, r6, ror #24
    eor.w   r5, r4, r5
    eor.w   r1, r9, r1, ror #8
    eor.w   r14, r5, r14, ror #16
    eors.n  r5, r1
    str.n   r5, [sp, #68]
    ldr.w   r5, [sp, #40]
    str.w   r14, [sp, #100]
    eor.w   r6, r6, r5, ror #16
    eor.w   r14, r14, r6, ror #24
    eor.w   r1, r14, r1
    eor.w   r3, r14, r3
    ldr.w   r14, [sp, #44]
    str.w   r3, [sp, #4]
    vmov    r3, s6
    eor.w   r7, r14, r7, ror #16
    eor.w   r4, r7, r4, ror #24
    eor.w   r14, r14, r3, ror #8
    eor.w   r5, r14, r5
    eor.w   r9, r9, r5, ror #8
    eor.w   r5, r5, r4
    eor.w   r6, r9, r6, ror #24
    str.w   r5, [sp, #72]
    vmov    r5, s1
    eor.w   r7, r7, r5, ror #24
    eor.w   r3, r7, r3, ror #8
    eor.w   r9, r9, r3, ror #8
    eor.w   r4, r9, r4, ror #8
    eor.w   r5, r10, r5, ror #24
    eor.w   r7, r7, r8, ror #16
    str.w   r9, [sp, #104]
    ldr.w   r9, [sp, #48]
    str.w   r4, [sp, #8]
    vmov    r4, s2
    eor.w   r8, r8, r9, ror #16
    eor.w   r9, r9, r4, ror #24
    eor.w   r5, r5, r9
    eors.n  r3, r5
    str.n   r3, [sp, #12]
    eor.w   r3, r11, r8, ror #16
    eor.w   r14, r14, r3
    eor.w   r5, r14, r5
    eor.w   r9, r3, r9
    ldr.n   r3, [sp, #80]
    str.n   r5, [sp, #108]
    eor.w   r5, r3, r8, ror #8
    eor.w   r8, r3, r12, ror #8
    eor.w   r7, r7, r8, ror #8
    ldr.n   r3, [sp, #20]
    str.n   r7, [sp, #76]
    eor.w   r14, r14, r7
    vmov    r7, s4
    eor.w   r3, r7, r3, ror #24
    eor.w   r7, r7, r0, ror #16
    eor.w   r9, r9, r7
    eor.w   r4, r4, r5, ror #16
    eor.w   r5, r10, r5, ror #8
    eors.n  r5, r3
    str.n   r5, [sp, #16]
    eor.w   r5, r9, r5
    str.w   r5, [sp, #112]
    vmov    r5, s7
    eor.w   r0, r5, r0, ror #8
    eor.w   r8, r0, r8
    eor.w   r9, r8, r9, ror #24
    eor.w   r8, r8, r4, ror #16
    ldr.w   r4, [sp, #24]
    str.w   r8, [sp, #80]
    vmov    r8, s8
    eor.w   r4, r8, r4, ror #16
    eor.w   r8, r2, r8, ror #24
    eor.w   r5, r5, r8, ror #8
    eor.w   r3, r5, r3, ror #24
    eors.n  r0, r3
    eors.n  r3, r4
    str.n   r0, [sp, #84]
    ldr.n   r0, [sp, #56]
    str.w   r3, [sp, #116]
    eor.w   r4, r4, r0, ror #24
    eor.w   r2, r4, r2, ror #8
    eor.w   r7, r2, r7, ror #24
    eors.n  r5, r7
    eors.n  r7, r3
    ldr.n   r3, [sp, #128]
    str.n   r5, [sp, #20]
    vmov    r5, s3
    eor.w   r5, r5, r3, ror #24
    eor.w   r11, r11, r5, ror #24
    eor.w   r4, r4, r10, ror #24
    eor.w   r4, r11, r4, ror #8
    eor.w   r10, r10, r3, ror #16
    ldr.n   r3, [sp, #60]
    str.n   r4, [sp, #120]
    eor.w   r3, r3, r12, ror #16
    eor.w   r5, r3, r5, ror #24
    eors.n  r0, r5
    str.n   r5, [sp, #92]
    vmov    r5, s9
    eor.w   r5, r11, r5, ror #8
    eor.w   r0, r5, r0
    eor.w   r12, r5, r12, ror #16
    eor.w   r2, r2, r0, ror #24
    eor.w   r10, r10, r12
    eor.w   r5, r10, r8, ror #16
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
    eor.w   r10, r0, r2, ror #16
    ldr.w   r8, [r3, #52]
    ldr.n   r1, [r3, #56]
    ldr.n   r2, [r3, #36]
    ldr.n   r0, [r3, #48]
    ldr.n   r4, [sp, #132]
    ldr.w   r3, [r3, #64]
    str.w   r11, [sp, #28]
    eor.w   r8, r8, r9, ror #16
    eor.w   r9, r1, r7, ror #16
    eor.w   r4, r2, r4
    eor.w   r7, r0, r14, ror #8
    eor.w   r11, r3, r12, ror #8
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
    eor.w   r7, r11, r7, ror #8
    ldr.w   r8, [sp, #16]
    ldr.w   r0, [r12, #20]
    ldr.w   r2, [r12, #24]
    ldr.w   r3, [r12, #28]
    ldr.w   r11, [r12, #32]
    str.w   r1, [sp, #32]
    eor.w   r8, r0, r8, ror #8
    eor.w   r9, r2, r9, ror #16
    eor.w   r10, r3, r10, ror #8
    eor.w   r11, r11, r14, ror #8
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
    eor.w   r6, r8, r6, ror #8
    eor.w   r7, r11, r7, ror #8
    ldr.w   r8, [sp, #80]
    ldr.w   r0, [r12, #84]
    ldr.w   r2, [r12, #88]
    ldr.w   r3, [r12, #92]
    ldr.w   r11, [r12, #96]
    str.w   r1, [sp, #0]
    eor.w   r8, r0, r8, ror #16
    eor.w   r9, r2, r9, ror #16
    eor.w   r10, r3, r10, ror #8
    eor.w   r11, r11, r14, ror #8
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
    eor.w   r7, r11, r7, ror #8
    ldr.w   r0, [r12, #116]
    ldr.w   r1, [r12, #120]
    ldr.w   r2, [r12, #124]
    ldr.w   r3, [r12, #128]!
    ldr.w   r11, [sp, #148]
    str.w   r12, [sp, #144]
    cmp.w   r12, r11
    eor.w   r8, r0, r8, ror #8
    eor.w   r9, r1, r9, ror #16
    eor.w   r10, r2, r10, ror #8
    eor.w   r11, r3, r14, ror #8
.else
    ldr.w   r9, [sp, #36]
    ldr.n   r5, [sp, #68]
    ldr.n   r4, [sp, #4]
    ldr.w   r12, [sp, #8]
    ldr.w   r10, [sp, #72]
    str.w   r11, [sp, #128]
    eor.w   r11, r9, r3, ror #16
    eor.w   r9, r9, r5, ror #8
    eor.w   r5, r4, r3, ror #24
    eor.w   r14, r12, r10, ror #16
    eor.w   r10, r12, r6, ror #24
    eor.w   r4, r4, r10
    eor.w   r12, r14, r11, ror #8
    eor.w   r3, r4, r9, ror #8
    eor.w   r4, r4, r12
    str.n   r4, [sp, #68]
    ldr.n   r4, [sp, #40]
    str.w   r3, [sp, #104]
    eor.w   r6, r6, r4, ror #16
    eor.w   r3, r3, r6, ror #24
    eor.w   r12, r12, r3
    eor.w   r3, r5, r3
    str.w   r12, [sp, #132]
    ldr.w   r12, [sp, #0]
    str.w   r3, [sp, #4]
    eor.w   r3, r12, r9, ror #8
    ldr.w   r9, [sp, #32]
    str.w   r3, [sp, #136]
    eor.w   r12, r12, r9, ror #8
    eor.w   r9, r9, r1, ror #16
    eor.w   r11, r9, r11
    eor.w   r3, r3, r11, ror #8
    str.n   r3, [sp, #96]
    ldr.n   r3, [sp, #64]
    eor.w   r1, r3, r1, ror #8
    eor.w   r5, r5, r3, ror #16
    eor.w   r3, r12, r5
    eor.w   r5, r5, r11, ror #8
    ldr.w   r11, [sp, #44]
    str.n   r3, [sp, #100]
    ldr.n   r3, [sp, #76]
    str.w   r5, [sp, #0]
    eor.w   r7, r11, r7, ror #16
    eor.w   r5, r10, r7, ror #8
    eor.w   r11, r11, r3, ror #8
    eor.w   r10, r4, r11
    eor.w   r4, r14, r10, ror #8
    eor.w   r10, r5, r10, ror #8
    ldr.w   r14, [sp, #12]
    str.w   r10, [sp, #72]
    eor.w   r10, r4, r6, ror #24
    eor.w   r7, r14, r7, ror #8
    eor.w   r3, r7, r3, ror #16
    eors.n  r4, r3
    ldr.n   r6, [sp, #48]
    str.n   r4, [sp, #108]
    eors.n  r5, r4
    ldr.n   r4, [sp, #16]
    str.n   r5, [sp, #8]
    eor.w   r5, r6, r8, ror #16
    eor.w   r6, r6, r4, ror #24
    eor.w   r14, r14, r12
    eor.w   r14, r14, r6, ror #8
    eor.w   r3, r3, r14
    eor.w   r8, r7, r8, ror #24
    ldr.n   r7, [sp, #80]
    str.n   r3, [sp, #12]
    eor.w   r3, r5, r9
    eor.w   r11, r11, r3
    eor.w   r14, r14, r11, ror #8
    eor.w   r5, r7, r5, ror #24
    eor.w   r7, r7, r1
    eor.w   r8, r7, r8, ror #16
    eor.w   r11, r8, r11, ror #24
    eors.n  r3, r6
    ldr.n   r6, [sp, #20]
    str.w   r14, [sp, #112]
    ldr.w   r14, [sp, #52]
    str.w   r8, [sp, #76]
    eor.w   r6, r6, r14, ror #8
    eor.w   r14, r0, r14, ror #16
    eor.w   r8, r3, r14, ror #16
    eor.w   r3, r12, r5, ror #16
    eor.w   r3, r6, r3
    eor.w   r4, r5, r4, ror #16
    ldr.n   r5, [sp, #84]
    str.n   r3, [sp, #16]
    eor.w   r3, r3, r8, ror #8
    eor.w   r0, r5, r0, ror #8
    eor.w   r7, r7, r0
    eor.w   r8, r7, r8, ror #24
    eors.n  r7, r4
    ldr.n   r4, [sp, #24]
    str.n   r3, [sp, #116]
    ldr.n   r3, [sp, #88]
    str.w   r7, [sp, #80]
    eor.w   r7, r3, r4, ror #16
    eor.w   r4, r3, r2, ror #8
    eor.w   r5, r4, r5
    eor.w   r6, r5, r6, ror #16
    eors.n  r0, r6
    ldr.n   r3, [sp, #128]
    str.n   r0, [sp, #84]
    eors.n  r6, r7
    ldr.n   r0, [sp, #56]
    str.n   r6, [sp, #120]
    eor.w   r7, r7, r0, ror #24
    eor.w   r2, r7, r2, ror #8
    eor.w   r14, r14, r2, ror #24
    eor.w   r5, r5, r14, ror #8
    eor.w   r14, r14, r6, ror #24
    ldr.n   r6, [sp, #28]
    str.n   r5, [sp, #20]
    eor.w   r6, r6, r3, ror #24
    eor.w   r9, r9, r6, ror #24
    eor.w   r7, r7, r12, ror #16
    eor.w   r7, r7, r9, ror #24
    ldr.n   r5, [sp, #60]
    str.n   r7, [sp, #124]
    eor.w   r5, r1, r5, ror #24
    eor.w   r6, r5, r6, ror #16
    eor.w   r0, r6, r0, ror #24
    eor.w   r12, r3, r12, ror #8
    ldr.n   r3, [sp, #92]
    str.n   r6, [sp, #92]
    eor.w   r3, r3, r9, ror #24
    eors.n  r0, r3
    eors.n  r3, r1
    eor.w   r2, r0, r2
    eor.w   r6, r3, r12, ror #8
    eors.n  r4, r6
    eors.n  r0, r4
    ldr.w   r12, [sp, #136]
    str.w   r0, [sp, #24]
    eor.w   r12, r1, r12, ror #16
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
    eor.w   r10, r7, r2, ror #16
    eor.w   r8, r4, r8, ror #16
    ldr.n   r7, [r1, #40]
    ldr.n   r4, [r1, #56]
    ldr.n   r0, [r1, #36]
    ldr.n   r2, [r1, #48]
    ldr.n   r5, [sp, #132]
    ldr.n   r1, [r1, #64]
    str.w   r9, [sp, #28]
    eor.w   r5, r7, r5
    eor.w   r9, r4, r14, ror #24
    eor.w   r4, r0, r12, ror #16
    eor.w   r7, r2, r11, ror #16
    eor.w   r11, r1, r3, ror #16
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
    eor.w   r9, r2, r9, ror #16
    eor.w   r10, r3, r10, ror #16
    eor.w   r11, r11, r14, ror #8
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
    eor.w   r7, r11, r7, ror #16
    ldr.w   r8, [sp, #80]
    ldr.w   r0, [r12, #84]
    ldr.w   r2, [r12, #88]
    ldr.w   r3, [r12, #92]
    ldr.w   r11, [r12, #96]
    str.w   r1, [sp, #0]
    eor.w   r8, r0, r8, ror #16
    eor.w   r9, r2, r9, ror #16
    eor.w   r10, r3, r10, ror #16
    eor.w   r11, r11, r14, ror #16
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
    eor.w   r9, r1, r9, ror #16
    eor.w   r10, r2, r10, ror #16
    eor.w   r11, r3, r14, ror #16
.endif
    sub_bytes r1, .w
    bne.w   mixcolumns

    @ Row 3 is already in registers. Unpack it first.
    ldr.w   r12, [sp, #144]
    final_row 96, 24, 0
    final_row 0, 0, 124
    final_row 32, 8, 28
    final_row 64, 16, 60
    output_pair 0
    output_pair 8
    output_pair 16
    output_pair 24
    add     sp, #156
    pop.w   {r4-r11, pc}
