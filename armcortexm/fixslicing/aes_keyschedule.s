/******************************************************************************
* ARM assembly implementations of the AES-128 and AES-256 key schedule to
* match fixslicing.
* Note that those implementations are fully bitsliced and do not rely on any
* Look-Up Table (LUT).
*
* See the paper at https://eprint.iacr.org/2020/1123.pdf for more details.
*
* @author   Alexandre Adomnicai, Nanyang Technological University, Singapore
*           alexandre.adomnicai@ntu.edu.sg
*
* @date     October 2020
******************************************************************************/

.syntax unified
.thumb

/******************************************************************************
* SWAPMOVE exchanges the bits selected by m with those selected by m << n.
* All masks here fit a Thumb-2 immediate.
******************************************************************************/
.macro swpmv out0, out1, in0, in1, m, n, tmp
    eor     \tmp, \in1, \in0, lsr \n
    and.w   \tmp, \tmp, \m
    eor     \out1, \in1, \tmp
    eor     \out0, \in0, \tmp, lsl \n
.endm

// Interleave key0 (r4-r7) and key1 (r8-r11). Preserve both input pointers
// in r1 and r2 for the second half of AES-256, and the output cursor in r12.
.section .text.aes_pack_key,"ax",%progbits
.align 2
pack_key:
    swpmv   r8, r4, r8, r4, #0x55555555, #1, r3
    swpmv   r9, r5, r9, r5, #0x55555555, #1, r3
    swpmv   r10, r6, r10, r6, #0x55555555, #1, r3
    swpmv   r11, r7, r11, r7, #0x55555555, #1, r3
    swpmv   r7, r0, r7, r6, #0x33333333, #2, r3
    swpmv   r6, r4, r5, r4, #0x33333333, #2, r3
    swpmv   r9, r5, r9, r8, #0x33333333, #2, r3
    swpmv   r11, r8, r11, r10, #0x33333333, #2, r3
    swpmv   r10, r6, r7, r6, #0x0f0f0f0f, #4, r3
    swpmv   r11, r7, r11, r9, #0x0f0f0f0f, #4, r3
    swpmv   r9, r5, r8, r5, #0x0f0f0f0f, #4, r3
    swpmv   r8, r4, r0, r4, #0x0f0f0f0f, #4, r3
    bx      lr

// The core preserves the round-key pointer in r12 and returns in lr.
.extern aes_fixslicing_sbox

// Insert the two key bits from SubWord into the first column of each byte.
// A scan with strides 1 and 2 generates all four 2-bit column prefixes.
// The mask in r4 and BIC account for the four complemented S-box planes.
.macro key_prefix dst, prev, subword, tmp, shift, invert
    .if \invert
        bic.w   \dst, r4, \subword
    .else
        and.w   \dst, \subword, #0x03030303
    .endif
    eor.w   \dst, \prev, \dst, ror #\shift
    and.w   \tmp, \dst, #0xfcfcfcfc
    eor.w   \dst, \dst, \tmp, lsr #2
    and.w   \tmp, \dst, #0xf0f0f0f0
    eor.w   \dst, \dst, \tmp, lsr #4
.endm

// shift = 2 includes RotWord, shift = 26 keeps the column in the same row.
// For last_key, r4 holds the output address and r12 addresses the source.
.macro expand_key shift, back, unbias=1
    .if \unbias
        mov.w   r4, #0x03030303
    .endif
    ldrd    r5, r10, [r12, #(24-\back)]
    key_prefix r11, r10, r11, r9, \shift, \unbias
    key_prefix r10, r5, r2, r9, \shift, \unbias
    ldrd    r2, r5, [r12, #(16-\back)]
    key_prefix r9, r5, r0, r0, \shift, 0
    key_prefix r8, r2, r8, r0, \shift, 0
    ldrd    r0, r2, [r12, #(8-\back)]
    key_prefix r7, r2, r7, r5, \shift, 0
    key_prefix r6, r0, r6, r5, \shift, \unbias
    ldrd    r0, r2, [r12, #(-\back)]
    key_prefix r5, r2, r3, r3, \shift, \unbias
    .if \unbias
        add.w   r12, r12, #32
    .else
        mov     r12, r4
    .endif
    key_prefix r4, r0, r1, r1, \shift, 0
    stm.w   r12, {r4-r11}
    .if \unbias
        b       aes_fixslicing_sbox
    .else
        bx      lr
    .endif
.endm

// Keep the expanded planes unpermuted until all SubWord calls are complete.
// r12 advances by one round and is preserved by aes_fixslicing_sbox.
.section .text.aes128_key_update,"ax",%progbits
.align 2
aes128_xorcolumns_rotword:
    expand_key 2, 0

.section .text.aes256_key_update,"ax",%progbits
.align 2
aes256_xorcolumns_rotword:
    expand_key 2, 32

.align 2
aes256_xorcolumns:
    expand_key 26, 32

// The final subkey needs the folded affine constant. Its prefix scan
// propagates the four omitted SubWord complements to every column.
.section .text.aes_last_key,"ax",%progbits
.align 2
last_key:
    expand_key 2, 0, 0

// Apply inverse ShiftRows and fold the omitted affine constant into each
// encryption round key except the initial AddRoundKey.
.macro convert_key twice
    ldm.w   r12, {r4-r11}
    .irp x, r4, r5, r6, r7, r8, r9, r10, r11
        eor.w   r0, \x, \x, lsr #4
        .if \twice
            and.w   r0, r0, #0x0f000f00
        .else
            ands    r0, r1
        .endif
        eor.w   \x, \x, r0
        eor.w   \x, \x, r0, lsl #4
        .if !\twice
            eor.w   r0, \x, \x, lsr #2
            and.w   r0, r0, #0x33003300
            eor.w   \x, \x, r0
            eor.w   \x, \x, r0, lsl #2
        .endif
    .endr
    mvns    r5, r5
    mvns    r6, r6
    mvn.w   r10, r10
    mvn.w   r11, r11
    stm.w   r12!, {r4-r11}
.endm

.section .text.aes_keys_inv_sr3,"ax",%progbits
.align 2
inv_shiftrows_3:
    mov     r1, r2
    b.w     convert_odd

.section .text.aes_keys_convert_odd,"ax",%progbits
.align 2
inv_shiftrows_1:
    mov     r1, r3
convert_odd:
    convert_key 0
    bx      lr

.macro fold_only
    ldrd    r4, r5, [r12, #4]
    ldrd    r6, r7, [r12, #24]
    mvns    r4, r4
    mvns    r5, r5
    mvns    r6, r6
    mvns    r7, r7
    strd    r4, r5, [r12, #4]
    strd    r6, r7, [r12, #24]
    add.w   r12, r12, #32
.endm

.section .text.aes_keys_inv_sr2,"ax",%progbits
.align 2
inv_shiftrows_2:
    convert_key 1
    bx      lr

// r12 advances through the expanded keys. As in encryption, reserve two
// words for the S-box to save r12 and lr, plus one word for alignment.
.macro load_key_half offset=0
    ldr     r4, [r1, #\offset]
    ldr     r5, [r1, #\offset+4]
    ldr     r6, [r1, #\offset+8]
    ldr     r7, [r1, #\offset+12]
    ldr     r8, [r2, #\offset]
    ldr     r9, [r2, #\offset+4]
    ldr     r10, [r2, #\offset+8]
    ldr     r11, [r2, #\offset+12]
    bl      pack_key
    stm.w   r12, {r4-r11}
.endm

.macro start_keys
    push.w  {r4-r11, lr}
    sub     sp, #12
    mov     r12, r0
    load_key_half
.endm

// For all but the last subkey, expand_key tail-calls the same S-box that
// encryption uses. Each round constant affects two packed bits per plane.
.macro keys_128
    start_keys
    bl      aes_fixslicing_sbox
    .irp plane, r11, r2, r0, r8, r7, r6, r3, r1
        eor.w   \plane, \plane, #0x300
        bl      aes128_xorcolumns_rotword
    .endr
    .irp plane, r11, r2, r8, r7          // Rcon = 0x1b
        eor.w   \plane, \plane, #0x300
    .endr
    bl      aes128_xorcolumns_rotword
    .irp plane, r2, r0, r7, r6           // Rcon = 0x36
        eor.w   \plane, \plane, #0x300
    .endr
    add.w   r4, r12, #32
    bl      last_key
    sub.w   r12, r12, #288               // return to round key 1
.endm

.macro keys_256
    start_keys
    add.w   r12, r12, #32
    load_key_half 16
    bl      aes_fixslicing_sbox
    .irp plane, r11, r2, r0, r8, r7, r6
        eor.w   \plane, \plane, #0x300
        bl      aes256_xorcolumns_rotword
        bl      aes256_xorcolumns
    .endr
    eor.w   r3, r3, #0x300               // Rcon = 0x40
    add.w   r4, r12, #32                 // write round key 14
    sub.w   r12, r12, #32                // read round key 12
    bl      last_key
    sub.w   r12, r12, #416               // return to round key 1
.endm

// The last subkey already has its affine constant. Only the intermediate
// subkeys need conversion. FFS repeats four layouts and SFS repeats two.
.macro format_keys groups, full
    movw    r3, #0x0300
    movt    r3, #0x0c0f
    .if \full
        movw    r2, #0x0c00
        movt    r2, #0x030f
    .endif
    .rept \groups
        bl      inv_shiftrows_1
        .if \full
            bl      inv_shiftrows_2
            bl      inv_shiftrows_3
        .endif
        fold_only
    .endr
    bl      inv_shiftrows_1
    add     sp, #12
    pop.w   {r4-r11, pc}
.endm

.section .text.aes128_keyschedule_ffs,"ax",%progbits
.global aes128_keyschedule_ffs
.type   aes128_keyschedule_ffs,%function
.align 2
aes128_keyschedule_ffs:
    keys_128
    format_keys 2, 1
.size aes128_keyschedule_ffs, .-aes128_keyschedule_ffs

.section .text.aes256_keyschedule_ffs,"ax",%progbits
.global aes256_keyschedule_ffs
.type   aes256_keyschedule_ffs,%function
.align 2
aes256_keyschedule_ffs:
    keys_256
    format_keys 3, 1
.size aes256_keyschedule_ffs, .-aes256_keyschedule_ffs

.section .text.aes128_keyschedule_sfs,"ax",%progbits
.global aes128_keyschedule_sfs
.type   aes128_keyschedule_sfs,%function
.align 2
aes128_keyschedule_sfs:
    keys_128
    format_keys 4, 0
.size aes128_keyschedule_sfs, .-aes128_keyschedule_sfs

.section .text.aes256_keyschedule_sfs,"ax",%progbits
.global aes256_keyschedule_sfs
.type   aes256_keyschedule_sfs,%function
.align 2
aes256_keyschedule_sfs:
    keys_256
    format_keys 6, 0
.size aes256_keyschedule_sfs, .-aes256_keyschedule_sfs
