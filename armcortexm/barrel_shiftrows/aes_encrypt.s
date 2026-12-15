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
@ 128..143   Three MixColumns temporaries and one word of padding
@ 144,148    Biased key cursor and its public stopping value
@ 152..191   Saved output pointer, r4 through r11 and return address
@ Pairs of narrow stack transfers keep later wide instructions aligned.

.syntax unified
.thumb
.text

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

@ Planes 0 through 3 are contiguous even when planes 4 through 7 wrap.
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

@ During initial packing the saved cursor already points to row 1.
@ Store the previous row around two groups of key loads. Keep planes 0
@ and 1 in r14 and r3 until the last load of each group on rows 1 and 2.
.macro pack_next_row off
    ldr.w   r12, [sp, #144]
    .if \off == 96
    str.n   r3, [sp, #68]
    str.n   r6, [sp, #72]
    str.w   r7, [sp, #76]
    .else
    str.n   r6, [sp, #(\off - 32 + 8)]
    str.n   r7, [sp, #(\off - 32 + 12)]
    .endif
    str.w   r8, [sp, #(\off - 32 + 16)]
    str.n   r0, [sp, #(\off - 32 + 20)]
    str.n   r2, [sp, #(\off - 32 + 24)]
    str.w   r11, [sp, #(\off - 32 + 28)]
    load_low \off
    ldr.w   r8, [sp, #(\off + 16)]
    ldr.w   r9, [sp, #(\off + 20)]
    ldr.w   r10, [sp, #(\off + 24)]
    ldr.w   r11, [sp, #(\off + 28)]
    ldr.w   r0, [r12, #(\off - 32 + 4)]
    ldr.w   r1, [r12, #(\off - 32 + 8)]
    ldr.w   r2, [r12, #(\off - 32 + 12)]
    .if \off == 96
    ldr.w   r3, [r12, #80]
    .endif
    str.w   r14, [sp, #(\off - 32)]
    pack_planes
    eor.w   r4, r0, r4
    eor.w   r5, r1, r5
    eor.w   r6, r2, r6
    .if \off == 96
    @ The last row advances the cursor to the next full round key.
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
    .else
    ldr.w   r0, [r12, #(\off - 32 + 16)]
    ldr.w   r1, [r12, #(\off - 32 + 20)]
    ldr.w   r2, [r12, #(\off - 32 + 24)]
    ldr.w   r14, [r12, #(\off - 32 + 28)]
    ldr.w   r12, [r12, #\off]
    str.w   r3, [sp, #(\off - 32 + 4)]
    eor.w   r7, r0, r7
    eor.w   r8, r1, r8
    eor.w   r9, r2, r9
    eor.w   r10, r14, r10
    eor.w   r11, r12, r11
    .endif
.endm

@ All four rows use the same saved key cursor in the round loop.
@ When loading row 1 or 2, finish each group of key loads with a store
@ of the previous row's plane 4 or 7. Row 3 uses the cursor store instead
@ of delaying plane 7 until the second group.
.macro next_row off
    ldr.w   r12, [sp, #144]
    str.n   r1, [sp, #(\off - 32 + 0)]
    str.n   r3, [sp, #(\off - 32 + 4)]
    str.n   r6, [sp, #(\off - 32 + 8)]
    str.n   r7, [sp, #(\off - 32 + 12)]
    .if \off == 96
    str.w   r8, [sp, #80]
    .endif
    str.n   r0, [sp, #(\off - 32 + 20)]
    str.n   r2, [sp, #(\off - 32 + 24)]
    load_low \off
    .if \off == 96
    ldr.w   r8, [sp, #112]
    .endif
    .if \off == 64
    @ MixColumns places row 2's last four planes in order 7,4,5,6.
    ldr.w   r9, [sp, #88]
    ldr.w   r10, [sp, #92]
    ldr.w   r14, [sp, #80]
    .else
    ldr.w   r9, [sp, #(\off + 20)]
    ldr.w   r10, [sp, #(\off + 24)]
    ldr.w   r14, [sp, #(\off + 28)]
    .endif
    key_low \off
    .if \off == 96
    str.w   r11, [sp, #92]
    .else
    str.w   r8, [sp, #(\off - 32 + 16)]
    .endif
.endm

.macro key_high off
    .if \off == 32
    ldr.w   r8, [sp, #48]
    .elseif \off == 64
    ldr.w   r8, [sp, #84]
    .endif
    ldr.w   r0, [r12, #(\off + 20)]
    ldr.w   r1, [r12, #(\off + 24)]
    ldr.w   r2, [r12, #(\off + 28)]
    .if \off == 96
    @ Only row 3 advances the cursor. Preserve Z through SubBytes.
    ldr.w   r3, [r12, #128]!
    ldr.w   r11, [sp, #148]
    str.w   r12, [sp, #144]
    cmp.w   r12, r11
    .else
    ldr.w   r3, [r12, #(\off + 32)]
    str.w   r11, [sp, #(\off - 32 + 28)]
    .endif
.endm

@ No MixColumns in the last round. The row rotation fits in the shifter
@ of each EOR. With zero rotation prefer the destination as first operand.
.macro final_row off, shift, pending
    .if \off != 96
    ldr.n   r1, [sp, #(\off + 0)]
    ldr.n   r3, [sp, #(\off + 4)]
    ldr.n   r6, [sp, #(\off + 8)]
    ldr.n   r7, [sp, #(\off + 12)]
    ldr.w   r8, [sp, #(\off + 16)]
    ldr.n   r0, [sp, #(\off + 20)]
    ldr.n   r2, [sp, #(\off + 24)]
    ldr.w   r11, [sp, #(\off + 28)]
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
    b       .Lstart
.size aes256_encrypt, .-aes256_encrypt

.align 2
.global aes128_encrypt
.type aes128_encrypt,%function
aes128_encrypt:
    addw    r3, r1, #(10 * 128 - 4)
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
    pack_next_row 32
    sub_bytes r14
    pack_next_row 64
    sub_bytes r14
    pack_next_row 96
    sub_bytes

@ ShiftRows and MixColumns. The 92-XOR network starts from Xiang et al.,
@ Optimizing Implementations of Linear Layers, Table 3. Each wire has a
@ pending right rotation of 0, 8, 16 or 24 bits. The first input fixes
@ the result's rotation. Rotate only the second input by the difference.
@ The final rotations are consumed by AddRoundKey below.
@
@ Rows 0..2 enter at [sp, #0..95]. Row 3 is live in S-box output order.
@ Leave row 0 in r4-r11 and rows 1..3 at [sp, #32..127]. Three temporary
@ words suffice beyond the input/output rows. Loads and stores are grouped
@ deliberately, including the key loads interleaved with the last stores.
.align 2
mixcolumns:
    ldr.w   r5, [sp, #36]
    ldr.w   r12, [sp, #0]
    ldr.w   r9, [sp, #4]
    ldr.w   r4, [sp, #32]
    ldr.w   r10, [sp, #64]
    str.w   r2, [sp, #128]
    eor.w   r2, r5, r3, ror #16
    eor.w   r1, r1, r12, ror #8
    eor.w   r9, r3, r9, ror #8
    eor.w   r3, r4, r10, ror #8
    eor.w   r10, r12, r10, ror #16
    eor.w   r14, r1, r2, ror #16
    eor.w   r4, r14, r4, ror #16
    eor.w   r12, r10, r9, ror #24
    eor.w   r12, r12, r4, ror #24
    eor.w   r14, r14, r12, ror #8
    str.w   r12, [sp, #132]
    ldr.w   r12, [sp, #68]
    str.w   r14, [sp, #96]
    eor.w   r12, r12, r5, ror #24
    eor.w   r4, r4, r12, ror #24
    eor.w   r5, r9, r5, ror #16
    ldr.w   r14, [sp, #72]
    str.w   r4, [sp, #64]
    eor.w   r14, r14, r6, ror #8
    eor.w   r5, r5, r14, ror #24
    eor.w   r12, r12, r5, ror #8
    eor.w   r4, r2, r4, ror #16
    eor.w   r4, r4, r3
    str.n   r4, [sp, #32]
    ldr.n   r4, [sp, #40]
    str.w   r5, [sp, #68]
    eor.w   r6, r6, r4, ror #16
    eor.w   r5, r12, r6, ror #8
    ldr.w   r12, [sp, #8]
    str.w   r5, [sp, #36]
    eor.w   r14, r14, r12, ror #16
    eor.w   r5, r5, r2, ror #24
    eor.w   r4, r4, r14, ror #8
    eor.w   r5, r5, r4, ror #24
    str.w   r5, [sp, #100]
    eor.w   r9, r5, r9, ror #8
    eor.w   r2, r9, r6, ror #8
    ldr.w   r9, [sp, #76]
    ldr.n   r5, [sp, #44]
    str.n   r2, [sp, #136]
    eor.w   r9, r9, r5, ror #24
    eor.w   r14, r14, r9
    eor.w   r9, r9, r7, ror #8
    ldr.w   r2, [sp, #12]
    str.w   r14, [sp, #40]
    eor.w   r5, r5, r2, ror #24
    eor.w   r2, r2, r9, ror #16
    eor.w   r12, r12, r5, ror #8
    eor.w   r6, r6, r2, ror #8
    eor.w   r14, r6, r14, ror #24
    str.w   r14, [sp, #104]
    eor.w   r14, r12, r6, ror #24
    eor.w   r6, r4, r12, ror #24
    eor.w   r12, r8, r1
    ldr.w   r4, [sp, #16]
    str.w   r14, [sp, #72]
    eor.w   r7, r7, r12
    eor.w   r7, r7, r4, ror #8
    eor.w   r8, r8, r4, ror #8
    eor.w   r2, r2, r7, ror #24
    eor.w   r4, r4, r10
    eor.w   r5, r4, r5, ror #8
    eor.w   r9, r3, r9, ror #8
    ldr.w   r14, [sp, #80]
    str.w   r2, [sp, #108]
    eor.w   r5, r5, r14, ror #16
    eor.w   r7, r7, r5, ror #8
    ldr.n   r2, [sp, #48]
    str.n   r7, [sp, #76]
    eor.w   r4, r4, r2, ror #8
    eor.w   r7, r9, r4, ror #24
    eor.w   r5, r5, r7, ror #8
    eor.w   r8, r8, r14, ror #24
    ldr.w   r9, [sp, #60]
    ldr.w   r14, [sp, #28]
    str.w   r5, [sp, #44]
    eor.w   r5, r11, r10, ror #8
    eor.w   r9, r9, r14, ror #24
    eor.w   r10, r9, r10, ror #24
    eor.w   r9, r9, r1, ror #16
    eor.w   r2, r2, r8, ror #16
    eor.w   r11, r14, r11, ror #24
    eor.w   r14, r9, r5, ror #16
    str.w   r14, [sp, #80]
    ldr.w   r14, [sp, #92]
    eor.w   r8, r8, r3, ror #16
    eor.w   r9, r9, r14, ror #8
    str.w   r9, [sp, #124]
    eor.w   r1, r14, r1, ror #8
    eor.w   r14, r11, r14, ror #16
    eor.w   r3, r14, r3, ror #8
    eor.w   r11, r10, r3, ror #24
    ldr.w   r10, [sp, #20]
    ldr.w   r9, [sp, #84]
    str.w   r3, [sp, #60]
    eor.w   r3, r10, r9, ror #16
    eor.w   r0, r0, r10, ror #8
    eor.w   r8, r9, r8, ror #8
    eor.w   r4, r4, r3
    eor.w   r12, r12, r0
    eor.w   r10, r12, r4, ror #8
    eor.w   r12, r2, r12, ror #16
    ldr.w   r2, [sp, #52]
    str.w   r12, [sp, #112]
    eor.w   r8, r8, r2, ror #24
    eor.w   r9, r0, r9, ror #24
    eor.w   r3, r3, r2, ror #8
    ldr.w   r12, [sp, #128]
    str.w   r8, [sp, #48]
    str.w   r10, [sp, #84]
    eor.w   r8, r4, r8, ror #16
    ldr.w   r4, [sp, #88]
    ldr.w   r10, [sp, #56]
    eor.w   r12, r12, r4, ror #24
    eor.w   r0, r0, r12
    eor.w   r4, r4, r10, ror #24
    eor.w   r9, r9, r4, ror #24
    eor.w   r1, r1, r4
    eor.w   r2, r0, r2, ror #16
    str.w   r9, [sp, #52]
    ldr.w   r9, [sp, #24]
    str.w   r2, [sp, #88]
    eor.w   r14, r14, r9
    eor.w   r12, r12, r9, ror #8
    eor.w   r2, r10, r12, ror #16
    eor.w   r10, r2, r14, ror #24
    eor.w   r3, r3, r2, ror #8
    eor.w   r10, r10, r11
    eor.w   r14, r14, r1, ror #16
    eor.w   r12, r12, r5
    eor.w   r1, r1, r12, ror #8
    eor.w   r12, r12, r11, ror #16
    str.w   r14, [sp, #120]
    eor.w   r9, r0, r3, ror #8
    eor.w   r3, r3, r4, ror #16
    @ Split the first key row into groups of three and five loads.
    @ Finish each group with a pending MixColumns store.
    ldr.w   r4, [sp, #132]
    str.w   r12, [sp, #56]
    ldr.w   r12, [sp, #144]
    ldr.w   r5, [sp, #136]
    ldr.w   r0, [r12, #4]
    ldr.w   r2, [r12, #8]
    ldr.w   r14, [r12, #12]
    str.w   r1, [sp, #92]
    eor.w   r4, r0, r4
    eor.w   r5, r2, r5, ror #16
    eor.w   r6, r14, r6, ror #8
    ldr.w   r0, [r12, #16]
    ldr.w   r2, [r12, #20]
    ldr.w   r14, [r12, #24]
    ldr.w   r1, [r12, #28]
    ldr.w   r12, [r12, #32]
    str.w   r3, [sp, #116]
    eor.w   r7, r0, r7, ror #8
    eor.w   r8, r2, r8
    eor.w   r9, r14, r9, ror #24
    eor.w   r10, r1, r10, ror #8
    eor.w   r11, r12, r11, ror #8
    sub_bytes

    next_row 32
    eor.w   r4, r0, r4, ror #8
    eor.w   r5, r1, r5, ror #16
    eor.w   r6, r2, r6, ror #16
    eor.w   r7, r3, r7
    key_high 32
    eor.w   r8, r0, r8, ror #16
    eor.w   r9, r1, r9, ror #24
    eor.w   r10, r2, r10, ror #24
    eor.w   r11, r3, r14
    sub_bytes

    next_row 64
    eor.w   r4, r0, r4, ror #24
    eor.w   r5, r1, r5, ror #24
    eor.w   r6, r2, r6
    eor.w   r7, r3, r7, ror #24
    key_high 64
    eor.w   r8, r0, r8, ror #24
    eor.w   r9, r1, r9, ror #24
    eor.w   r10, r2, r10, ror #16
    eor.w   r11, r3, r14, ror #8
    sub_bytes

    next_row 96
    eor.w   r4, r0, r4, ror #24
    eor.w   r5, r1, r5, ror #16
    eor.w   r6, r2, r6, ror #24
    eor.w   r7, r3, r7
    key_high 96
    eor.w   r8, r0, r8, ror #8
    eor.w   r9, r1, r9
    eor.w   r10, r2, r10
    eor.w   r11, r3, r14, ror #8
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
.size aes128_encrypt, .-aes128_encrypt
.balign 4
