/******************************************************************************
* Assembly fixsliced implementation of AES-128 and AES-256 (encryption only).
*
* Fully-fixsliced implementation runs faster than the semi-fixsliced variant
* at the cost of a larger code size.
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
    eor.w   \tmp, \in1, \in0, lsr \n
    and.w   \tmp, \tmp, \m
    eor.w   \out1, \in1, \tmp
    eor.w   \out0, \in0, \tmp, lsl \n
.endm

/******************************************************************************
* Packs two 128-bit input blocks stored in r4-r7 and r8-r11, respectively, into
* the 256-bit internal state in the following order.
* r4 = b_24 b_56 b_88 b_120 || ... || b_0 b_32 b_64 b_96
* r5 = b_25 b_57 b_89 b_121 || ... || b_1 b_33 b_65 b_97
* r6 = b_26 b_58 b_90 b_122 || ... || b_2 b_34 b_66 b_98
* r7 = b_27 b_59 b_91 b_123 || ... || b_3 b_35 b_67 b_99
* r8 = b_28 b_60 b_92 b_124 || ... || b_4 b_36 b_68 b_100
* r9 = b_29 b_61 b_93 b_125 || ... || b_5 b_37 b_69 b_101
* r10 = b_30 b_62 b_94 b_126 || ... || b_6 b_38 b_70 b_102
* r11 = b_31 b_63 b_95 b_127 || ... || b_7 b_39 b_71 b_103
******************************************************************************/
.section .text.aes_pack_first_round,"ax",%progbits
.align 2
pack_first_round:
    swpmv   r8, r4, r8, r4, #0x55555555, #1, r3
    swpmv   r9, r5, r9, r5, #0x55555555, #1, r3
    swpmv   r10, r6, r10, r6, #0x55555555, #1, r3
    swpmv   r11, r7, r11, r7, #0x55555555, #1, r3
    swpmv   r0, r4, r5, r4, #0x33333333, #2, r3
    swpmv   r9, r5, r9, r8, #0x33333333, #2, r3
    swpmv   r7, r8, r7, r6, #0x33333333, #2, r3
    swpmv   r11, r2, r11, r10, #0x33333333, #2, r3
    swpmv   r8, r4, r8, r4, #0x0f0f0f0f, #4, r3
    swpmv   r10, r6, r7, r0, #0x0f0f0f0f, #4, r3
    swpmv   r11, r7, r11, r9, #0x0f0f0f0f, #4, r3
    swpmv   r9, r5, r2, r5, #0x0f0f0f0f, #4, r3
    ldr.w   r12, [sp, #56]           // fifth argument, round-key pointer
    b.w     ark_sbox

// MixColumns in the four fixsliced representations. R rotates every byte
// right by k bits, then rotates the word right by 8. For plane i (MSB first)
// D[i] = X[i] ^ R(X[i]), Y[i] = R(X[i]) ^ R^2(D[i]) ^ D[(i+1) mod 8].
// Also XOR D[0] into planes 3, 4 and 6 for reduction modulo the AES polynomial.
// The schedules below share intermediates across planes and fold word rotations
// into EOR. All take the S-box outputs to r4-r11 and preserve r12 and lr.
//
// For k = 6 and 2 the same sequence works with complementary byte masks.
// If u = x ^ ROR(x,8), BYTE_ROR(x,k) equals ROR(x ^ ROR(u & low,24),k).
// The complementary form is ROR(x ^ (u & high),k-8). Sharing u across
// two masks gives 27 XORs plus 45 instructions for the byte rotations.
.macro mc_0_2 k, low, high
    eor.w   r10, r1, r1, ror #8
    and.w   r5, r10, #\high
    and.w   r4, r10, #0xf0f0f0f0
    eors    r4, r1
    eor.w   r4, r3, r4, ror #12
    eors    r5, r1
    eor.w   r10, r1, r5, ror #\k
    eors    r1, r4
    eor.w   r9, r1, r1, ror #24
    and.w   r5, r9, #0x0f0f0f0f
    eors    r5, r1
    eor.w   r5, r5, r6, ror #12
    and.w   r6, r9, #\high
    eor.w   r5, r1, r5, ror #20
    eor.w   r9, r1, r6, ror #8
    eor.w   r4, r4, r9, ror #\k
    eor.w   r6, r7, r7, ror #24
    and.w   r6, r6, #\low
    eors    r6, r7
    eor.w   r1, r7, r6, ror #(8+\k)
    eor.w   r7, r8, r6, ror #(8+\k)
    eor.w   r9, r8, r8, ror #24
    eor.w   r6, r2, r2, ror #24
    and.w   r6, r6, #0x0f0f0f0f
    eors    r6, r2
    eor.w   r11, r11, r6, ror #20
    eor.w   r6, r5, r5, ror #8
    and.w   r6, r6, #\high
    eors    r6, r5
    eor.w   r3, r3, r6, ror #\k
    eors    r5, r3
    eors    r3, r1
    eor.w   r6, r5, r5, ror #24
    and.w   r6, r6, #0xf0f0f0f0
    eor.w   r6, r5, r6, ror #8
    eor.w   r6, r3, r6, ror #12
    and.w   r3, r9, #0xf0f0f0f0
    and.w   r9, r9, #\low
    eor.w   r3, r8, r3, ror #8
    eor.w   r8, r8, r9
    eor.w   r8, r10, r8, ror #(8+\k)
    eor.w   r3, r0, r3, ror #12
    eor.w   r9, r8, r7
    eor.w   r7, r3, r3, ror #8
    and.w   r7, r7, #\high
    eors    r7, r3
    eor.w   r7, r3, r7, ror #\k
    eor.w   r8, r7, r8
    eor.w   r3, r0, r0, ror #24
    and.w   r3, r3, #0x0f0f0f0f
    eors    r3, r0
    eor.w   r3, r2, r3, ror #20
    eors    r0, r3
    eor.w   r2, r2, r11
    eor.w   r7, r1, r1, ror #24
    and.w   r7, r7, #0x0f0f0f0f
    eors    r1, r7
    eor.w   r7, r9, r1, ror #20
    eor.w   r1, r2, r2, ror #24
    and.w   r1, r1, #\low
    eors    r1, r2
    eor.w   r1, r11, r1, ror #(8+\k)
    eor.w   r10, r1, r10
    eor.w   r11, r2, r10
    eor.w   r9, r0, r0, ror #24
    and.w   r2, r9, #\low
    eors    r2, r0
    eor.w   r9, r3, r2, ror #(8+\k)
    eor.w   r0, r1, r1, ror #8
    and.w   r2, r0, #0xf0f0f0f0
    eors    r1, r2
    eor.w   r11, r11, r1, ror #12
.endm

// Every MixColumns is immediately followed by AddRoundKey and SubBytes.
// Fall through on the most frequent path, including all even SFS rounds.
.section .text.aes_mc0_ark_sbox,"ax",%progbits
.align 2
mixcolumns_0:
    mc_0_2  6, 0x3f3f3f3f, 0xc0c0c0c0
ark_sbox:
    ldmia   r12!, {r0, r1, r2, r3}
    eors    r4, r0
    eors    r5, r1
    eors    r6, r2
    eors    r7, r3
    ldmia   r12!, {r0, r1, r2, r3}
    eor     r8, r0
    eor     r9, r1
    eor     r10, r2
    eor     r11, r3

.global aes_fixslicing_sbox
.hidden aes_fixslicing_sbox
.type   aes_fixslicing_sbox,%function
aes_fixslicing_sbox:
    // size114 computes S(x) XOR 0x63 on 32 bytes using only registers.
    // MSB first, r4-r11 in, r1,r3,r6,r7,r8,r0,r2,r11 out.
    // Save the key cursor and return address in the caller's frame.
    strd    r12, lr, [sp, #0]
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
    ldrd    r12, lr, [sp, #0]
    bx      lr
.size aes_fixslicing_sbox, .-aes_fixslicing_sbox

// k = 4. R squared is a word rotation by 16 bits.
.section .text.aes_ffs_mc1,"ax",%progbits
.align 2
mixcolumns_1:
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
    b.w     ark_sbox

.section .text.aes_ffs_mc2,"ax",%progbits
.align 2
mixcolumns_2:
    mc_0_2  2, 0x03030303, 0xfcfcfcfc
    b.w     ark_sbox

// Swap the two nibbles of each odd byte to apply ShiftRows twice.
.macro double_shiftrows
    swpmv   r0, r0, r0, r0, #0x0f000f00, #4, r4
    swpmv   r1, r1, r1, r1, #0x0f000f00, #4, r4
    swpmv   r2, r2, r2, r2, #0x0f000f00, #4, r4
    swpmv   r3, r3, r3, r3, #0x0f000f00, #4, r4
    swpmv   r6, r6, r6, r6, #0x0f000f00, #4, r4
    swpmv   r7, r7, r7, r7, #0x0f000f00, #4, r4
    swpmv   r8, r8, r8, r8, #0x0f000f00, #4, r4
    swpmv   r11, r11, r11, r11, #0x0f000f00, #4, r4
.endm

// k = 0. All row rotations are free as second operands of EOR.
.macro mc_3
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
    b.w     ark_sbox
.endm

.section .text.aes_sfs_mc3,"ax",%progbits
.align 2
sfs_mixcolumns_3:
    double_shiftrows
    mc_3

.section .text.aes_ffs_mc3,"ax",%progbits
.align 2
mixcolumns_3:
    mc_3

// Save the two destinations and the AAPCS callee-saved registers.
// Two words for r12 and lr plus alignment put the fifth argument at SP+56.
.macro begin_encryption
    push.w  {r0, r1, r4-r11, lr}
    sub     sp, #12
    ldr.w   r4, [r2]
    ldr     r5, [r2, #4]
    ldr     r6, [r2, #8]
    ldr     r7, [r2, #12]
    ldr.w   r8, [r3]
    ldr     r9, [r3, #4]
    ldr     r10, [r3, #8]
    ldr     r11, [r3, #12]
    bl      pack_first_round
.endm

.macro ffs_group
    bl      mixcolumns_0
    bl      mixcolumns_1
    bl      mixcolumns_2
    bl      mixcolumns_3
.endm

.macro sfs_pair
    bl      mixcolumns_0
    bl      sfs_mixcolumns_3
.endm

.section .text.aes256_encrypt_sfs,"ax",%progbits
.global aes256_encrypt_sfs
.type   aes256_encrypt_sfs,%function
.align 2
aes256_encrypt_sfs:
    begin_encryption
    .rept 6
        sfs_pair
    .endr
    b.w     .Llast_round
.size aes256_encrypt_sfs, .-aes256_encrypt_sfs

.section .text.aes128_encrypt_sfs,"ax",%progbits
.global aes128_encrypt_sfs
.type   aes128_encrypt_sfs,%function
.align 2
aes128_encrypt_sfs:
    begin_encryption
    .rept 4
        sfs_pair
    .endr
    b.w     .Llast_round
.size aes128_encrypt_sfs, .-aes128_encrypt_sfs

.section .text.aes256_encrypt_ffs,"ax",%progbits
.global aes256_encrypt_ffs
.type   aes256_encrypt_ffs,%function
.align 2
aes256_encrypt_ffs:
    begin_encryption
    .rept 3
        ffs_group
    .endr
    b.w     .Llast_round
.size aes256_encrypt_ffs, .-aes256_encrypt_ffs

.section .text.aes128_encrypt_ffs,"ax",%progbits
.global aes128_encrypt_ffs
.type   aes128_encrypt_ffs,%function
.align 2
aes128_encrypt_ffs:
    begin_encryption
    .rept 2
        ffs_group
    .endr
    b.w     .Llast_round
.size aes128_encrypt_ffs, .-aes128_encrypt_ffs

.section .text.aes_last_round,"ax",%progbits
.align 2
.Llast_round:
    bl      mixcolumns_0
    double_shiftrows

    // Last AddRoundKey
    ldmia   r12!, {r4, r5, r10, lr}
    eors    r4, r1
    eors    r5, r3
    eor     r6, r10
    eor     r7, lr
    ldmia   r12!, {r1, r3, r10, lr}
    eor     r8, r1
    eor     r9, r0, r3
    eor     r10, r2
    eor     r11, lr

    // Unpack both blocks before writing either one, including in-place calls.
    swpmv   r2, r5, r9, r5, #0x0f0f0f0f, #4, r12
    swpmv   r11, r9, r11, r7, #0x0f0f0f0f, #4, r12
    swpmv   r7, r1, r10, r6, #0x0f0f0f0f, #4, r12
    swpmv   r8, r4, r8, r4, #0x0f0f0f0f, #4, r12
    swpmv   r11, r10, r11, r2, #0x33333333, #2, r12
    swpmv   r7, r6, r7, r8, #0x33333333, #2, r12
    swpmv   r9, r8, r9, r5, #0x33333333, #2, r12
    swpmv   r5, r4, r1, r4, #0x33333333, #2, r12
    swpmv   r8, r4, r8, r4, #0x55555555, #1, r12
    swpmv   r9, r5, r9, r5, #0x55555555, #1, r12
    swpmv   r10, r6, r10, r6, #0x55555555, #1, r12
    swpmv   r11, r7, r11, r7, #0x55555555, #1, r12
    add     sp, #12
    pop     {r0, r1}
    str.w   r4, [r0]
    str     r5, [r0, #4]
    str     r6, [r0, #8]
    str     r7, [r0, #12]
    str.w   r8, [r1]
    str     r9, [r1, #4]
    str     r10, [r1, #8]
    str     r11, [r1, #12]
    pop.w   {r4-r11, pc}
