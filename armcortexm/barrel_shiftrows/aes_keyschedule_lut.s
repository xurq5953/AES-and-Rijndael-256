/******************************************************************************
* Assembly implementations of the AES-128 and AES-256 key schedules to match
* the barrel-shiftrows representation. Note that those implementations rely on
* Look-Up Tables (LUT).
*
* See the paper at https://eprint.iacr.org/2020/1123.pdf for more details.
*
* @author   Alexandre Adomnicai, Nanyang Technological University, Singapore
*           alexandre.adomnicai@ntu.edu.sg
*
* @date     August 2020
******************************************************************************/

@ Little-endian Cortex-M4, word-aligned key and output.
@ r0 = 352 or 480 words of round keys, r1 = 16 or 32 bytes of key.
@ This LUT variant performs key-dependent aligned loads. The table and
@ the order of the four lookups per SubWord are unchanged.

.syntax unified
.thumb
.section .rodata.aes_barrel_sbox,"a",%progbits

/******************************************************************************
* LUT of the AES Sbox used in the key schedule.
******************************************************************************/
.align 2
.type AES_Sbox_compact,%object
AES_Sbox_compact:
    .word   0x7b777c63, 0xc56f6bf2, 0x2b670130, 0x76abd7fe
    .word   0x7dc982ca, 0xf04759fa, 0xafa2d4ad, 0xc072a49c
    .word   0x2693fdb7, 0xccf73f36, 0xf1e5a534, 0x1531d871
    .word   0xc323c704, 0x9a059618, 0xe2801207, 0x75b227eb
    .word   0x1a2c8309, 0xa05a6e1b, 0xb3d63b52, 0x842fe329
    .word   0xed00d153, 0x5bb1fc20, 0x39becb6a, 0xcf584c4a
    .word   0xfbaaefd0, 0x85334d43, 0x7f02f945, 0xa89f3c50
    .word   0x8f40a351, 0xf5389d92, 0x21dab6bc, 0xd2f3ff10
    .word   0xec130ccd, 0x1744975f, 0x3d7ea7c4, 0x73195d64
    .word   0xdc4f8160, 0x88902a22, 0x14b8ee46, 0xdb0b5ede
    .word   0x0a3a32e0, 0x5c240649, 0x62acd3c2, 0x79e49591
    .word   0x6d37c8e7, 0xa94ed58d, 0xeaf4566c, 0x08ae7a65
    .word   0x2e2578ba, 0xc6b4a61c, 0x1f74dde8, 0x8a8bbd4b
    .word   0x66b53e70, 0x0ef60348, 0xb9573561, 0x9e1dc186
    .word   0x1198f8e1, 0x948ed969, 0xe9871e9b, 0xdf2855ce
    .word   0x0d89a18c, 0x6842e6bf, 0x0f2d9941, 0x16bb54b0
.size AES_Sbox_compact, .-AES_Sbox_compact

@ Transpose a pair of key columns without overwriting the ordinary key.
.macro split_columns even, odd, a, b
    eor.w   \odd, \b, \a, lsr #8
    and.w   \odd, \odd, #0x00ff00ff
    eor.w   \even, \a, \odd, lsl #8
    eor.w   \odd, \b, \odd
.endm

@ Each byte of tmp contains a single bit after AND or BIC. Multiplying
@ by 255 with one reverse subtraction broadcasts the bit into all eight
@ lanes independently. r0 points to the first plane of the current key.
.macro key_plane logic, tmp, src, shift, off, store=str.n
    .if \shift
    \logic  \tmp, r2, \src, lsr #\shift
    .else
    \logic  \tmp, r2, \src
    .endif
    rsb.w   \tmp, \tmp, \tmp, lsl #8
    \store  \tmp, [r0, #(\off)]
.endm

@ Only the whitening key uses AND on every plane. The later keys invert
@ planes 1, 2, 6 and 7 to supply the S-box affine constant 0x63.
@ Emit plane 0 of row 0 last to advance r0 with the store. Use exactly
@ 30 short stores per round key to keep the next load group aligned.
.macro key_row src, tmp, base, flip, restore=none
    .if \base
    key_plane and.w, \tmp, \src, 7, \base
    .endif
    key_plane \flip, \tmp, \src, 6, (\base + 4)
    key_plane \flip, \tmp, \src, 5, (\base + 8)
    key_plane and.w, \tmp, \src, 4, (\base + 12)
    key_plane and.w, \tmp, \src, 3, (\base + 16)
    key_plane and.w, \tmp, \src, 2, (\base + 20)
    key_plane \flip, \tmp, \src, 1, (\base + 24)
    .if \base
    key_plane \flip, \tmp, \src, 0, (\base + 28)
    .else
    key_plane \flip, \tmp, \src, 0, 28, str.w
    and.w   \tmp, r2, \src, lsr #7
    rsb.w   \tmp, \tmp, \tmp, lsl #8
    .ifnc \restore, none
    ldr.w   \restore, [sp, #4]
    .endif
    str.w   \tmp, [r0], #128
    .endif
.endm

@ AES-256 holds eight key words in r4-r11. Borrow one word of the
@ inactive half while transposing. Recover it before the last store.
.macro emit_half a, b, c, d, spare, flip
    str.w   \spare, [sp, #4]
    split_columns r3, r1, \a, \b
    split_columns lr, r12, \c, \d
    pkhtb   \spare, lr, r3, asr #16
    pkhbt   lr, r3, lr, lsl #16
    mov.w   r2, #0x01010101
    key_row \spare, r3, 64, \flip
    pkhbt   \spare, r1, r12, lsl #16
    pkhtb   r12, r12, r1, asr #16
    key_row \spare, r3, 32, \flip
    key_row r12, r3, 96, \flip
    key_row lr, r3, 0, \flip, \spare
.endm

@ Compute SubWord(RotWord(src)) in lr. The upper six bits of each
@ byte select a word and the low two bits select its byte by shifting.
.macro rot_sub_word src
    movw    r3, #:lower16:AES_Sbox_compact
    movt    r3, #:upper16:AES_Sbox_compact
    mov.w   r2, #24
    ubfx    lr, \src, #10, #6
    and.w   r1, r2, \src, lsr #5
    ldr.w   lr, [r3, lr, lsl #2]
    lsr.w   lr, lr, r1
    ubfx    r12, \src, #18, #6
    and.w   r1, r2, \src, lsr #13
    ldr.w   r12, [r3, r12, lsl #2]
    lsr.w   r12, r12, r1
    bfi     lr, r12, #8, #8
    ubfx    r12, \src, #26, #6
    and.w   r1, r2, \src, lsr #21
    ldr.w   r12, [r3, r12, lsl #2]
    lsr.w   r12, r12, r1
    bfi     lr, r12, #16, #8
    ubfx    r12, \src, #2, #6
    and.w   r1, r2, \src, lsl #3
    ldr.w   r12, [r3, r12, lsl #2]
    lsr.w   r12, r12, r1
    bfi     lr, r12, #24, #8
.endm

.section .text.aes256_keyschedule_lut,"ax",%progbits
.align 2
.global aes256_keyschedule_lut
.type aes256_keyschedule_lut,%function
aes256_keyschedule_lut:
    @ The two caller-saved slots at sp and sp+4 hold Rcon and scratch.
    push.w  {r2-r11, r12, lr}
    ldm.w   r1, {r4-r11}
    mov.w   r1, #1
    str.w   r1, [sp]
    emit_half r4, r5, r6, r7, r11, and.w
    b.w     .Lhigh

.align 2
.Lexpand:
    rot_sub_word r7
    eor.w   r8, r8, lr, ror #24     @ Undo RotWord for the high half.
    eor.w   r9, r9, r8
    eor.w   r10, r10, r9
    eor.w   r11, r11, r10
.Lhigh:
    emit_half r8, r9, r10, r11, r7, bic.w
    ldr.w   r1, [sp]
    eor.w   r4, r4, r1
    lsl.w   r1, r1, #1
    cmp.w   r1, #128                @ Seven low-half updates. Preserve Z.
    str.w   r1, [sp]
    rot_sub_word r11
    eor.w   r4, r4, lr
    eor.w   r5, r5, r4
    eor.w   r6, r6, r5
    eor.w   r7, r7, r6
    emit_half r4, r5, r6, r7, r11, bic.w
    bne.w   .Lexpand
    pop.w   {r2-r11, r12, pc}
.size aes256_keyschedule_lut, .-aes256_keyschedule_lut

@ AES-128 has enough registers to keep the table base, both masks and
@ all four key columns live, and issue four consecutive word loads.
.macro emit_128 flip
    split_columns r9, r1, r4, r5
    split_columns lr, r10, r6, r7
    pkhbt   r12, r9, lr, lsl #16
    pkhtb   lr, lr, r9, asr #16
    pkhbt   r9, r1, r10, lsl #16
    pkhtb   r10, r10, r1, asr #16
    key_row lr, r1, 64, \flip
    key_row r9, r1, 32, \flip
    key_row r10, r1, 96, \flip
    key_row r12, r1, 0, \flip
.endm

.section .text.aes128_keyschedule_lut,"ax",%progbits
.align 2
.global aes128_keyschedule_lut
.type aes128_keyschedule_lut,%function
aes128_keyschedule_lut:
    push.w  {r4-r10, lr}
    ldm.w   r1, {r4-r7}
    movw    r3, #:lower16:AES_Sbox_compact
    movt    r3, #:upper16:AES_Sbox_compact
    mov.w   r8, #24
    mov.w   r2, #0x01010101
    emit_128 and.w

    .irp rc, 1, 2, 4, 8, 16, 32, 64, 128, 27, 54
    eor.w   r4, r4, #\rc
    ubfx    r1, r7, #10, #6
    ubfx    r9, r7, #18, #6
    ubfx    r10, r7, #26, #6
    ubfx    lr, r7, #2, #6
    ldr.w   r1, [r3, r1, lsl #2]
    ldr.w   r9, [r3, r9, lsl #2]
    ldr.w   r10, [r3, r10, lsl #2]
    ldr.w   lr, [r3, lr, lsl #2]
    and.w   r12, r8, r7, lsr #5
    lsr.w   r1, r1, r12
    and.w   r12, r8, r7, lsr #13
    lsr.w   r9, r9, r12
    bfi     r1, r9, #8, #8
    and.w   r12, r8, r7, lsr #21
    lsr.w   r10, r10, r12
    bfi     r1, r10, #16, #8
    and.w   r12, r8, r7, lsl #3
    lsr.w   lr, lr, r12
    bfi     r1, lr, #24, #8
    eor.w   r4, r4, r1
    eor.w   r5, r5, r4
    eor.w   r6, r6, r5
    eor.w   r7, r7, r6
    emit_128 bic.w
    .endr
    pop.w   {r4-r10, pc}
.size aes128_keyschedule_lut, .-aes128_keyschedule_lut
