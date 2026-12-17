/*
 * Rijndael-256 implementation by Runqing Xu et al. (2026).
 * Based on Alexandre Adomnicai's Cortex-M AES implementation (2020).
 *
 * SPDX-License-Identifier: MIT
 * See LICENSE for copyright and license information.
 */

@ One 32-byte block and the table-free key schedule.
@ Rijndael with Nb = 8, Nk = 4, 6 or 8 and 14 rounds. Little-endian Arm Cortex-M4.

.syntax unified
.cpu cortex-m4
.thumb
.section .text.rijndael256_encrypt,"ax",%progbits

@ The input contains eight columns. After the transpose, plane p in
@ r4+p holds bit 7-p of byte (row r, column c) at position 8*r + 7-c.
.macro swpmv out0, out1, in0, in1, m, n, tmp
    eor     \tmp, \in1, \in0, lsr #\n
    and.w   \tmp, \tmp, \m
    eor     \out1, \in1, \tmp
    eor     \out0, \in0, \tmp, lsl #\n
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

.macro unpack_planes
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
    swpmv   r11, r10, r11, r10, #0x55555555, 1, r0
.endm

@ Alternating layouts. In both layouts, bytes 0..3 hold rows 1,2,3,0.
@ Odd rounds shift rows 1 and 3 by another four columns in the encoding.
@ Apply the same partial ShiftRows (0,5,3,0) on the way in and out.
@ For the low bytes B,C, make [B,C,C,D] in r4 and [B,B,D,A] in x.
@ Bits 5..20 of r4 become B[3..7], B[0..2], C[5..7], C[0..4].
@ PKHTB appends these two rotated bytes below the untouched D and A.
.macro shift_rows x
    pkhbt   r4, \x, \x, lsl #8
    bfi     \x, \x, #8, #8
    bfi     r4, \x, #2, #11
    pkhtb   \x, \x, r4, asr #5
.endm

@ size114 computes S(x) XOR 0x63 on all 32 bytes at once.
@ Input planes r4-r11, output r1,r3,r6,r7,r8,r0,r2,r11 (MSB first).
.macro sub_bytes
    eor.w   r0, r9, r6
    eor.w   r3, r0, r10
    eor.w   r14, r3, r5
    eor.w   r1, r14, r8
    eors    r1, r4
    eor.w   r12, r1, r7
    orr.w   r10, r12, r0
    eors    r0, r1
    eor.w   r11, r11, r0
    eor.w   r2, r3, r11
    eors    r6, r2
    orrs    r3, r6
    eor.w   r9, r9, r1
    eors    r7, r2
    orrs    r2, r0
    orrs    r1, r7
    eor.w   r2, r2, r8
    eors    r1, r2
    eor.w   r2, r2, r10
    eor.w   r10, r7, r4
    eors    r0, r3
    eors    r0, r1
    orr.w   r7, r14, r4
    eors    r7, r0
    orr.w   r0, r8, r10
    eors    r4, r6
    eor.w   r8, r12, r5
    ands    r5, r4
    eors    r3, r5
    eors    r0, r3
    eors    r3, r2
    and.w   r2, r11, r9
    eor.w   r5, r9, r10
    eors    r1, r2
    orr.w   r2, r8, r5
    eors    r0, r2
    eors    r2, r1
    bic.w   r1, r7, r0
    eors    r1, r2
    orrs    r2, r3
    eors    r2, r1
    ands    r5, r2
    eors    r5, r6
    and.w   r6, r7, r3
    bics    r1, r6
    eors    r0, r1
    bic.w   r6, r8, r0
    eor.w   r12, r12, r6
    and.w   r6, r10, r0
    eors    r0, r2
    eors    r4, r6
    bic.w   r6, r0, r3
    eors    r1, r6
    orrs    r6, r7
    orrs    r3, r7
    and.w   r7, r9, r0
    eors    r4, r7
    eors    r7, r5
    eor.w   r5, r8, r11
    ands    r5, r0
    eor.w   r5, r5, r14
    eor.w   r14, r0, r3
    and.w   r0, r11, r2
    eors    r5, r0
    eor.w   r0, r0, r12
    bic.w   r12, r0, r1
    eor.w   r12, r12, r5
    ands    r5, r3
    eor.w   r8, r8, r5
    bic.w   r5, r7, r1
    eors    r5, r4
    ands    r4, r3
    eor.w   r9, r9, r4
    and.w   r4, r12, r6
    eors    r4, r0
    ands    r0, r3
    eor.w   r0, r0, r11
    eor.w   r11, r6, r2
    eors    r2, r1
    eors    r1, r6
    ands    r6, r5
    eors    r6, r7
    ands    r7, r3
    and.w   r3, r8, r1
    eors    r3, r0
    eor.w   r7, r7, r10
    and.w   r10, r3, r2
    and.w   r0, r9, r1
    eors    r7, r0
    ands    r2, r7
    eor.w   r0, r9, r2
    bic.w   r2, r0, r11
    eors    r7, r2
    eor.w   r8, r8, r10
    bic.w   r2, r8, r11
    eors    r3, r2
    bic.w   r2, r7, r14
    eors    r2, r6
    ands    r6, r1
    eors    r5, r6
    and.w   r6, r3, r14
    eors    r6, r4
    eors    r7, r6
    ands    r1, r4
    eor.w   r11, r6, r2
    eor.w   r4, r12, r1
    bic.w   r2, r0, r14
    bic.w   r1, r8, r14
    eors    r1, r4
    eors    r2, r5
    eors    r6, r2
    eors    r3, r6
    eors    r1, r6
    eors    r3, r0
.endm

@ At round boundaries the physical column of rows 1 and 3 alternates
@ by four. The effective row rotations are 0,5,3,0 in both directions.
@ The odd column map is W MC W, where W interchanges the two nibbles
@ of rows 1 and 3. Its row step is a word ROR 8 and a byte-local ROR 4.
@ These are the local 50-instruction MC1 and 26-instruction MC3 circuits.
.macro mix_odd
    eor.w   r5, r7, r7, ror #24
    and.w   r5, r5, #0x0f0f0f0f
    eor.w   r4, r6, r6, ror #8
    and.w   r4, r4, #0xf0f0f0f0
    eors    r5, r7
    eor.w   r10, r7, r5, ror #12
    eors    r4, r6
    eor.w   r9, r6, r4, ror #4
    eor.w   r7, r10, r9, ror #16
    eor.w   r6, r7, r4, ror #4
    eor.w   r10, r8, r10, ror #16
    eor.w   r7, r10, r5, ror #12
    eor.w   r10, r3, r3, ror #24
    and.w   r4, r10, #0x0f0f0f0f
    eors    r4, r3
    eor.w   r3, r3, r4, ror #12
    eor.w   r10, r1, r1, ror #24
    eor.w   r9, r9, r3, ror #16
    eor.w   r5, r9, r4, ror #12
    and.w   r4, r10, #0x0f0f0f0f
    eors    r4, r1
    eor.w   r10, r1, r4, ror #12
    eor.w   r9, r3, r10, ror #16
    eor.w   r4, r9, r4, ror #12
    eor.w   r9, r8, r8, ror #24
    and.w   r1, r9, #0x0f0f0f0f
    eor.w   r1, r8, r1
    eor.w   r3, r0, r8, ror #16
    eor.w   r1, r10, r1, ror #12
    eors    r7, r1
    eors    r1, r3
    eor.w   r8, r3, r3, ror #24
    and.w   r8, r8, #0xf0f0f0f0
    eor.w   r8, r3, r8, ror #8
    eor.w   r8, r1, r8, ror #4
    eor.w   r3, r2, r0, ror #16
    eors    r0, r3
    eor.w   r1, r0, r0, ror #8
    and.w   r1, r1, #0xf0f0f0f0
    eors    r0, r1
    eor.w   r9, r3, r0, ror #4
    eor.w   r0, r11, r2, ror #16
    eors    r2, r0
    eor.w   r3, r2, r2, ror #8
    and.w   r3, r3, #0xf0f0f0f0
    eors    r3, r2
    eor.w   r2, r10, r3, ror #4
    eor.w   r10, r0, r2
    eor.w   r2, r2, r11, ror #16
    eor.w   r11, r2, r3, ror #20
.endm

.macro mix_even
    eor.w   r11, r2, r11, ror #16
    eor.w   r5, r7, r7, ror #8
    eor.w   r10, r5, r7, ror #16
    eor.w   r7, r8, r10, ror #8
    eor.w   r9, r6, r6, ror #8
    eor.w   r10, r5, r9, ror #16
    eor.w   r6, r10, r6, ror #8
    eor.w   r5, r9, r3, ror #8
    eor.w   r3, r3, r3, ror #8
    eor.w   r5, r5, r3, ror #16
    eor.w   r10, r1, r1, ror #8
    eor.w   r4, r3, r10, ror #16
    eor.w   r4, r4, r1, ror #8
    eor.w   r3, r0, r8, ror #16
    eor.w   r1, r10, r8, ror #8
    eors    r7, r1
    eors    r1, r3
    eor.w   r8, r1, r3, ror #8
    eor.w   r1, r2, r0, ror #16
    eors    r0, r1
    eor.w   r9, r1, r0, ror #8
    eor.w   r2, r2, r11, ror #16
    eor.w   r1, r11, r2, ror #24
    eor.w   r10, r10, r1, ror #16
    eors    r2, r1
    eor.w   r11, r2, r10
.endm

.macro permute
    .irp plane, r1, r3, r6, r7, r8, r0, r2, r11
    shift_rows \plane
    .endr
.endm

.macro round_key off, advance
    ldr.w   r0, [r12, #(\off + 0)]
    ldr.w   r1, [r12, #(\off + 4)]
    ldr.w   r2, [r12, #(\off + 8)]
    ldr.w   r3, [r12, #(\off + 12)]
    eor.w   r4, r4, r0, ror #8
    eor.w   r5, r5, r1, ror #8
    eor.w   r6, r6, r2, ror #8
    eor.w   r7, r7, r3, ror #8
    ldr.w   r0, [r12, #(\off + 16)]
    ldr.w   r1, [r12, #(\off + 20)]
    ldr.w   r2, [r12, #(\off + 24)]
    .if \advance
    ldr.w   r3, [r12, #(\off + 28)]!
    str.w   r12, [sp, #4]
    .else
    ldr.w   r3, [r12, #(\off + 28)]
    .endif
    eor.w   r8, r8, r0, ror #8
    eor.w   r9, r9, r1, ror #8
    eor.w   r10, r10, r2, ror #8
    eor.w   r11, r11, r3, ror #8
.endm

@ Bias the key pointer by one word so the second key load can
@ advance it by exactly two keys. The saved words at SP+0, +4, +8
@ hold the destination, the cursor and the stop address.
.balign 4
.global rijndael256_encrypt
.type rijndael256_encrypt,%function
rijndael256_encrypt:
    add.w   r3, r1, #444
    sub.w   r1, r1, #4
    push.w  {r0, r1, r3, r4-r11, lr}
    ldm.w   r2, {r4-r11}
    pack_planes

    @ K0 is already rotated. Fold the initial row alignment into its XORs.
    ldr.w   r0, [r1, #4]
    ldr.w   r12, [r1, #8]
    ldr.w   r2, [r1, #12]
    ldr.w   r3, [r1, #16]
    eor.w   r4, r0, r4, ror #8
    eor.w   r5, r12, r5, ror #8
    eor.w   r6, r2, r6, ror #8
    eor.w   r7, r3, r7, ror #8
    ldr.w   r0, [r1, #20]
    ldr.w   r12, [r1, #24]
    ldr.w   r2, [r1, #28]
    ldr.w   r3, [r1, #32]
    eor.w   r8, r0, r8, ror #8
    eor.w   r9, r12, r9, ror #8
    eor.w   r10, r2, r10, ror #8
    eor.w   r11, r3, r11, ror #8
    b       .Linitial

.balign 4
.Lloop:
    mix_even
    round_key 4, 0
.Linitial:
    sub_bytes
    ldr.w   r12, [sp, #4]
    permute
    mix_odd
    round_key 36, 1
    sub_bytes
    ldrd    r12, r10, [sp, #4]
    permute
    cmp     r12, r10
    bne.w   .Lloop

    @ K14 is canonical. Rotate the state back while adding it.
    ldr.w   r4, [r12, #4]
    ldr.w   r5, [r12, #8]
    ldr.w   r10, [r12, #12]
    ldr.w   r14, [r12, #16]
    eor.w   r4, r4, r1, ror #24
    eor.w   r5, r5, r3, ror #24
    eor.w   r6, r10, r6, ror #24
    eor.w   r7, r14, r7, ror #24
    ldr.w   r1, [r12, #20]
    ldr.w   r3, [r12, #24]
    ldr.w   r10, [r12, #28]
    ldr.w   r14, [r12, #32]
    ldr.w   r12, [sp, #0]
    eor.w   r8, r1, r8, ror #24
    eor.w   r9, r3, r0, ror #24
    eor.w   r10, r10, r2, ror #24
    eor.w   r11, r14, r11, ror #24
    unpack_planes
    add     sp, #12
    stm.w   r12, {r4-r11}
    pop.w   {r4-r11, pc}
.size rijndael256_encrypt, .-rijndael256_encrypt

@ Table-free key expansion. A byte of a plane represents one row.
@ The earliest column occupies bit 7. SubWord returns S(x) XOR 0x63.
@ AND or BIC extracts the true bit in a selected column. RotWord then
@ moves it into the first bit of the preceding row. The output buffer
@ temporarily holds the raw group while the circuit uses all 14 registers.
@ The saved return address at SP+4 leaves lr available as a temporary.
.macro key_sub_word
    stm.w   r12, {r4-r11}
    strd    r12, lr, [sp, #0]
    sub_bytes
    ldr.w   r12, [sp, #0]
.endm

@ The four low padding bits in each row absorb both right shifts
@ in the Nk=4 prefix before the final mask. Nk=6 needs masked steps.
.macro scan dst, sub, old, invert, nk
    .if \invert
    bic.w   \dst, r9, \sub
    .else
    and.w   \dst, \sub, #(0x01010101 << (8 - \nk))
    .endif
    eor.w   \dst, \old, \dst, ror #(9 - \nk)
    .if \nk == 4
    eor.w   \dst, \dst, \dst, lsr #1
    eor.w   \dst, \dst, \dst, lsr #2
    and.w   \dst, \dst, #0xf0f0f0f0
    .else
    and.w   \old, \dst, #0xf8f8f8f8
    eor.w   \dst, \dst, \old, lsr #1
    and.w   \old, \dst, #0xf0f0f0f0
    eor.w   \dst, \dst, \old, lsr #2
    and.w   \old, \dst, #0xc0c0c0c0
    eor.w   \dst, \dst, \old, lsr #4
    .endif
.endm

@ W acts on the canonical key before the ROR 8 in AddRoundKey.
.macro odd_layout x, tmp
    eor.w   \tmp, \x, \x, lsr #4
    and.w   \tmp, \tmp, #0x0f000f00
    eor.w   \x, \x, \tmp
    eor.w   \x, \x, \tmp, lsl #4
.endm

@ Nk=8. Broadcast the substituted fourth column across the second half.
.macro finish dst, sub, old, invert
    .if \invert
    bic.w   \dst, r9, \sub
    .else
    and.w   \dst, \sub, #0x10101010
    .endif
    sub.w   \dst, \dst, \dst, lsr #4
    eor.w   \dst, \dst, \old
.endm

.macro advance_group nk
    key_sub_word
    mov.w   r9, #(0x01010101 << (8 - \nk))
    ldr.w   r10, [r12, #28]
    ldr.w   r5, [r12, #24]
    ldr.w   r4, [r12, #4]
    ldr.w   r14, [r12, #8]
    scan    r11, r11, r10, 1, \nk
    scan    r10, r2, r5, 1, \nk
    scan    r5, r3, r4, 1, \nk
    scan    r6, r6, r14, 1, \nk
    ldr.w   r9, [r12, #16]
    ldr.w   r2, [r12, #12]
    ldr.w   r3, [r12, #20]
    ldr.w   r14, [r12, #0]
    scan    r8, r8, r9, 0, \nk
    scan    r7, r7, r2, 0, \nk
    scan    r9, r0, r3, 0, \nk
    scan    r4, r1, r14, 0, \nk
    ldr.w   pc, [sp, #4]
.endm

.macro finish_group
    mov.w   r9, #0x10101010
    ldr.w   r10, [r12, #28]
    ldr.w   r5, [r12, #24]
    ldr.w   r4, [r12, #4]
    ldr.w   r14, [r12, #8]
    finish  r11, r11, r10, 1
    finish  r10, r2, r5, 1
    finish  r5, r3, r4, 1
    finish  r6, r6, r14, 1
    ldr.w   r9, [r12, #16]
    ldr.w   r2, [r12, #12]
    ldr.w   r3, [r12, #20]
    ldr.w   r14, [r12, #0]
    finish  r8, r8, r9, 0
    finish  r7, r7, r2, 0
    finish  r9, r0, r3, 0
    finish  r4, r1, r14, 0
.endm

.section .text.rijndael256_sub_word,"ax",%progbits
.balign 4
.Lsub_word:
    stm.w   r12, {r4-r11}
    strd    r12, lr, [sp, #0]
    sub_bytes
    ldrd    r12, lr, [sp, #0]
    bx      lr

.section .text.rijndael256_advance4,"ax",%progbits
.balign 4
.Ladvance4:
    advance_group 4

.section .text.rijndael256_advance6,"ax",%progbits
.balign 4
.Ladvance6:
    advance_group 6

@ Each paired update first completes the previous eight columns.
@ The next SubWord reuses the saved cursor and return address. Start
@ the next pair of length-four prefix scans from the raw group.
@ As soon as both old words are dead, fold 0x63 and W into the stores.
.macro prefix_pair x, tmp
    and.w   \tmp, \x, #0xeeeeeeee
    eor.w   \x, \x, \tmp, lsr #1
    and.w   \tmp, \x, #0xcccccccc
    eor.w   \x, \x, \tmp, lsr #2
.endm

.macro start_group8 odd
    stm.w   r12, {r4-r11}
    sub_bytes
    ldrd    r12, lr, [sp, #0]
    mov.w   r9, #0x01010101
    ldr.w   r4, [r12, #28]
    ldr.w   r5, [r12, #24]
    bic.w   r11, r9, r11
    eor.w   r11, r4, r11, ror #1
    bic.w   r10, r9, r2
    eor.w   r10, r5, r10, ror #1
    mvn.w   r4, r4
    mvn.w   r5, r5
    .if \odd
    odd_layout r4, r2
    odd_layout r5, r2
    .endif
    str.w   r4, [r12, #28]
    str.w   r5, [r12, #24]
    prefix_pair r11, r4
    prefix_pair r10, r5
    ldr.w   r4, [r12, #4]
    ldr.w   r2, [r12, #8]
    bic.w   r5, r9, r3
    eor.w   r5, r4, r5, ror #1
    bic.w   r6, r9, r6
    eor.w   r6, r2, r6, ror #1
    mvn.w   r4, r4
    mvn.w   r2, r2
    .if \odd
    odd_layout r4, r3
    odd_layout r2, r3
    .endif
    str.w   r4, [r12, #4]
    str.w   r2, [r12, #8]
    prefix_pair r5, r4
    prefix_pair r6, r2
    ldr.w   r4, [r12, #16]
    ldr.w   r2, [r12, #12]
    and.w   r8, r8, #0x01010101
    eor.w   r8, r4, r8, ror #1
    and.w   r7, r7, #0x01010101
    eor.w   r7, r2, r7, ror #1
    .if \odd
    odd_layout r4, r3
    odd_layout r2, r3
    str.w   r4, [r12, #16]
    str.w   r2, [r12, #12]
    .endif
    prefix_pair r8, r4
    prefix_pair r7, r2
    ldr.w   r3, [r12, #20]
    ldr.w   r2, [r12, #0]
    and.w   r9, r0, #0x01010101
    eor.w   r9, r3, r9, ror #1
    and.w   r4, r1, #0x01010101
    eor.w   r4, r2, r4, ror #1
    .if \odd
    odd_layout r3, r0
    odd_layout r2, r0
    str.w   r3, [r12, #20]
    str.w   r2, [r12, #0]
    .endif
    prefix_pair r9, r3
    prefix_pair r4, r2
    bx      lr
.endm

.section .text.rijndael256_advance8,"ax",%progbits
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
    start_group8 0

.balign 4
.Lpair8_odd:
    add.w   r12, r12, #32
    key_sub_word
    finish_group
    start_group8 1

@ Nk=4. Keep the new high nibble for the next group. Combine the two
@ live halves directly into the final key. GE selects bytes 0 and 2.
.macro half_key dst, sub, old, tmp, invert, odd
    scan    \dst, \sub, \old, \invert, 4
    .if \odd
    sel     \tmp, \old, \dst
    sel     \old, \dst, \old
    orr.w   \old, \tmp, \old, lsr #4
    .else
    orr.w   \old, \old, \dst, lsr #4
    .endif
    .if \invert
    mvn.w   \old, \old
    .endif
.endm

.macro store_pair odd
    mov.w   r9, #0x10101010
    ldr.w   r4, [r12, #28]
    ldr.w   r5, [r12, #24]
    half_key r11, r11, r4, r10, 1, \odd
    half_key r10, r2, r5, r2, 1, \odd
    str.w   r4, [r12, #28]
    str.w   r5, [r12, #24]
    ldr.w   r4, [r12, #4]
    ldr.w   r2, [r12, #8]
    half_key r5, r3, r4, r3, 1, \odd
    half_key r6, r6, r2, r3, 1, \odd
    str.w   r4, [r12, #4]
    str.w   r2, [r12, #8]
    ldr.w   r4, [r12, #16]
    ldr.w   r2, [r12, #12]
    half_key r8, r8, r4, r3, 0, \odd
    half_key r7, r7, r2, r3, 0, \odd
    str.w   r4, [r12, #16]
    str.w   r2, [r12, #12]
    ldr.w   r3, [r12, #20]
    ldr.w   r2, [r12, #0]
    half_key r9, r0, r3, r0, 0, \odd
    half_key r4, r1, r2, r1, 0, \odd
    str.w   r3, [r12, #20]
    str.w   r2, [r12, #0]
    add.w   r12, r12, #32
    bx      lr
.endm

.section .text.rijndael256_store4,"ax",%progbits
.balign 4
.Lstore4:
    store_pair 0

.balign 4
.Lstore4_odd:
    store_pair 1

@ Nk=6. A,B,C are in three consecutive slots, D in registers.
@ Each row of the three new round keys contains 6+2, 4+4 and 2+6 bits.
@ Keep D live as the input to the next group.
.macro join_groups odd
    sub.w   r12, r12, #64
    .irp reg, 4, 5, 6, 7, 8, 9, 10, 11
    ldr.w   r0, [r12, #(4 * (\reg - 4))]
    ldr.w   r1, [r12, #(4 * (\reg - 4) + 32)]
    ldr.w   r2, [r12, #(4 * (\reg - 4) + 64)]
    and.w   r3, r1, #0xc0c0c0c0
    orr.w   r0, r0, r3, lsr #6
    and.w   r1, r1, #0x3c3c3c3c
    and.w   r3, r2, #0xf0f0f0f0
    lsl.w   r1, r1, #2
    orr.w   r1, r1, r3, lsr #4
    and.w   r2, r2, #0x0c0c0c0c
    lsl.w   r2, r2, #4
    orr.w   r2, r2, r\reg, lsr #2
    .if (\reg == 5) || (\reg == 6) || (\reg == 10) || (\reg == 11)
    mvns    r0, r0
    mvns    r1, r1
    mvn.w   r2, r2
    .endif
    .if \odd
    odd_layout r0, r3
    odd_layout r2, r3
    .else
    odd_layout r1, r3
    .endif
    str.w   r0, [r12, #(4 * (\reg - 4))]
    str.w   r1, [r12, #(4 * (\reg - 4) + 32)]
    str.w   r2, [r12, #(4 * (\reg - 4) + 64)]
    .endr
    add.w   r12, r12, #96
    bx      lr
.endm

.section .text.rijndael256_join6,"ax",%progbits
.balign 4
.Ljoin6:
    join_groups 0

.balign 4
.Ljoin6_odd:
    join_groups 1

@ Rcon tests are resolved by the assembler. For a stored pair inject
@ Rcon before RotWord and the prefix. Bit 12 rotates into bit 7.
.macro complete4 fn, rc
    bl      .Lsub_word
    .if (\rc & 0x80)
    eor.w   r1, r1, #0x1000
    .endif
    .if (\rc & 0x40)
    eor.w   r3, r3, #0x1000
    .endif
    .if (\rc & 0x20)
    eor.w   r6, r6, #0x1000
    .endif
    .if (\rc & 0x10)
    eor.w   r7, r7, #0x1000
    .endif
    .if (\rc & 0x8)
    eor.w   r8, r8, #0x1000
    .endif
    .if (\rc & 0x4)
    eor.w   r0, r0, #0x1000
    .endif
    .if (\rc & 0x2)
    eor.w   r2, r2, #0x1000
    .endif
    .if (\rc & 0x1)
    eor.w   r11, r11, #0x1000
    .endif
    bl      \fn
.endm

.macro advance fn, rc, mask=0xf0
    bl      \fn
    .irp reg, 4, 5, 6, 7, 8, 9, 10, 11
    .if (\rc & (1 << (11 - \reg)))
    eor.w   r\reg, r\reg, #\mask
    .endif
    .endr
.endm

.section .text.rijndael256_keyschedule_128,"ax",%progbits
.balign 4
.global rijndael256_keyschedule_128
.type rijndael256_keyschedule_128,%function
rijndael256_keyschedule_128:
    push.w  {r4-r12, lr}
    sub     sp, #8
    mov     r12, r0
    ldm.w   r1, {r4-r7}
    swpmv   r5, r4, r5, r4, #0x55555555, 1, r14
    swpmv   r7, r6, r7, r6, #0x55555555, 1, r14
    swpmv   r6, r4, r6, r4, #0x33333333, 2, r14
    swpmv   r7, r5, r7, r5, #0x33333333, 2, r14
    and.w   r8, r4, #0x0f0f0f0f
    eor.w   r4, r4, r8
    lsl.w   r8, r8, #4
    and.w   r9, r5, #0x0f0f0f0f
    eor.w   r5, r5, r9
    lsl.w   r9, r9, #4
    and.w   r10, r6, #0x0f0f0f0f
    eor.w   r6, r6, r10
    lsl.w   r10, r10, #4
    and.w   r11, r7, #0x0f0f0f0f
    eor.w   r7, r7, r11
    lsl.w   r11, r11, #4

    @ Set GE to 0101 once. The following logical instructions preserve GE.
    mov.w   r0, #0xff00ff00
    movs    r1, #0
    usub8   r0, r1, r0

    complete4 .Lstore4, 0x01
    advance .Ladvance4, 0x02
    complete4 .Lstore4_odd, 0x04
    advance .Ladvance4, 0x08
    complete4 .Lstore4, 0x10
    advance .Ladvance4, 0x20
    complete4 .Lstore4_odd, 0x40
    advance .Ladvance4, 0x80
    complete4 .Lstore4, 0x1b
    advance .Ladvance4, 0x36
    complete4 .Lstore4_odd, 0x6c
    advance .Ladvance4, 0xd8
    complete4 .Lstore4, 0xab
    advance .Ladvance4, 0x4d
    complete4 .Lstore4_odd, 0x9a
    advance .Ladvance4, 0x2f
    complete4 .Lstore4, 0x5e
    advance .Ladvance4, 0xbc
    complete4 .Lstore4_odd, 0x63
    advance .Ladvance4, 0xc6
    complete4 .Lstore4, 0x97
    advance .Ladvance4, 0x35
    complete4 .Lstore4_odd, 0x6a
    advance .Ladvance4, 0xd4
    complete4 .Lstore4, 0xb3
    advance .Ladvance4, 0x7d
    complete4 .Lstore4_odd, 0xfa
    advance .Ladvance4, 0xef
    complete4 .Lstore4, 0xc5
    sub.w   r12, r12, #480
    b.w     .Lfirst_key
.size rijndael256_keyschedule_128, .-rijndael256_keyschedule_128

.section .text.rijndael256_keyschedule_192,"ax",%progbits
.balign 4
.global rijndael256_keyschedule_192
.type rijndael256_keyschedule_192,%function
rijndael256_keyschedule_192:
    push.w  {r4-r12, lr}
    sub     sp, #8
    mov     r12, r0
    ldm.w   r1, {r4-r9}
    swpmv   r5, r4, r5, r4, #0x55555555, 1, r14
    swpmv   r7, r6, r7, r6, #0x55555555, 1, r14
    swpmv   r9, r8, r9, r8, #0x55555555, 1, r14
    swpmv   r6, r4, r6, r4, #0x33333333, 2, r14
    swpmv   r7, r5, r7, r5, #0x33333333, 2, r14
    and.w   r10, r8, #0x33333333
    eor.w   r8, r8, r10
    lsl.w   r10, r10, #2
    and.w   r11, r9, #0x33333333
    eor.w   r9, r9, r11
    lsl.w   r11, r11, #2
    swpmv   r8, r4, r8, r4, #0x0f0f0f0f, 4, r14
    swpmv   r9, r5, r9, r5, #0x0f0f0f0f, 4, r14
    swpmv   r10, r6, r10, r6, #0x0f0f0f0f, 4, r14
    swpmv   r11, r7, r11, r7, #0x0f0f0f0f, 4, r14

    advance .Ladvance6, 0x01, 0xfc
    add.w   r12, r12, #32
    advance .Ladvance6, 0x02, 0xfc
    add.w   r12, r12, #32
    advance .Ladvance6, 0x04, 0xfc
    bl      .Ljoin6
    advance .Ladvance6, 0x08, 0xfc
    advance .Ladvance6, 0x10, 0xfc
    add.w   r12, r12, #32
    advance .Ladvance6, 0x20, 0xfc
    add.w   r12, r12, #32
    advance .Ladvance6, 0x40, 0xfc
    bl      .Ljoin6_odd
    advance .Ladvance6, 0x80, 0xfc
    advance .Ladvance6, 0x1b, 0xfc
    add.w   r12, r12, #32
    advance .Ladvance6, 0x36, 0xfc
    add.w   r12, r12, #32
    advance .Ladvance6, 0x6c, 0xfc
    bl      .Ljoin6
    advance .Ladvance6, 0xd8, 0xfc
    advance .Ladvance6, 0xab, 0xfc
    add.w   r12, r12, #32
    advance .Ladvance6, 0x4d, 0xfc
    add.w   r12, r12, #32
    advance .Ladvance6, 0x9a, 0xfc
    bl      .Ljoin6_odd
    advance .Ladvance6, 0x2f, 0xfc
    advance .Ladvance6, 0x5e, 0xfc
    add.w   r12, r12, #32
    advance .Ladvance6, 0xbc, 0xfc
    add.w   r12, r12, #32
    advance .Ladvance6, 0x63, 0xfc
    bl      .Ljoin6
    sub.w   r12, r12, #480
    b.w     .Lfirst_key
.size rijndael256_keyschedule_192, .-rijndael256_keyschedule_192

.section .text.rijndael256_keyschedule_256,"ax",%progbits
.balign 4
.global rijndael256_keyschedule_256
.type rijndael256_keyschedule_256,%function
rijndael256_keyschedule_256:
    push.w  {r4-r12, lr}
    sub     sp, #8
    mov     r12, r0
    ldm.w   r1, {r4-r11}
    pack_planes

    advance .Lfirst8, 0x01
    advance .Lpair8_odd, 0x02
    advance .Lpair8, 0x04
    advance .Lpair8_odd, 0x08
    advance .Lpair8, 0x10
    advance .Lpair8_odd, 0x20
    advance .Lpair8, 0x40
    advance .Lpair8_odd, 0x80
    advance .Lpair8, 0x1b
    advance .Lpair8_odd, 0x36
    advance .Lpair8, 0x6c
    advance .Lpair8_odd, 0xd8
    advance .Lpair8, 0xab
    advance .Lpair8_odd, 0x4d
    add.w   r12, r12, #32
    bl      .Lsub_word
    finish_group
    mvn.w   r5, r5
    mvn.w   r6, r6
    mvn.w   r10, r10
    mvn.w   r11, r11
    stm.w   r12, {r4-r11}
    sub.w   r12, r12, #448
    b.w     .Lfirst_key
.size rijndael256_keyschedule_256, .-rijndael256_keyschedule_256

@ The ordinary output path complemented planes 1, 2, 6 and 7.
@ Undo the bias for K0 only, and rotate its four rows at the same time.
.section .text.rijndael256_first_key,"ax",%progbits
.balign 4
.Lfirst_key:
    ldm.w   r12, {r4-r11}
    ror.w   r4, r4, #8
    mvn.w   r5, r5, ror #8
    mvn.w   r6, r6, ror #8
    ror.w   r7, r7, #8
    ror.w   r8, r8, #8
    ror.w   r9, r9, #8
    mvn.w   r10, r10, ror #8
    mvn.w   r11, r11, ror #8
    stm.w   r12, {r4-r11}
    add     sp, #8
    pop.w   {r4-r12, pc}

.section .note.GNU-stack,"",%progbits
