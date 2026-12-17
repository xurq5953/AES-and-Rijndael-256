# Barrel-shiftrows on Cortex-M4 and Cortex-M4F

The default build uses only general-purpose registers. For Cortex-M4F,
define the assembler symbol `BSR_USE_M4F=1` when assembling the encryption
files. Both variants use the same entry points, key formats and 192-byte
encryption stack frame. Each object contains only the selected schedule.

Run these commands from `armcortexm` to build the M4F variant with GCC.
Omit `-Wa,--defsym,BSR_USE_M4F=1` for the default Cortex-M4 build.

```sh
arm-none-eabi-gcc -mcpu=cortex-m4 -mthumb -Wa,--defsym,BSR_USE_M4F=1 -c barrel_shiftrows/aes_encrypt.s -o aes_encrypt.o
arm-none-eabi-gcc -mcpu=cortex-m4 -mthumb -c barrel_shiftrows/aes_keyschedule_lut.s -o aes_keyschedule_lut.o
arm-none-eabi-gcc -mcpu=cortex-m4 -mthumb -Wa,--defsym,BSR_USE_M4F=1 -c rijndael256/rijndael256_x4.s -o rijndael256_x4.o
```

With GNU `as`, pass `--defsym BSR_USE_M4F=1` directly. Enable FPU access
before calling the M4F routines. They use `s0` through `s9` to carry ten
32-bit words between SubBytes and the linear layer. All arithmetic uses
integer instructions.

AES processes eight blocks under one AES-128 or AES-256 key. Rijndael-256
processes four blocks under one 128-, 192- or 256-bit key. The switch has
no effect on fixsliced AES or single-block Rijndael-256.

The two schedules use the same 88-XOR MixColumns circuit derived from
the circuits on [line 1079](https://github.com/kste/mixcolumns_xor/blob/3ecc5029d314aaf6f8b690809ff2caf3222132a8/circuits_3.txt#L1079)
and [line 1685](https://github.com/kste/mixcolumns_xor/blob/3ecc5029d314aaf6f8b690809ff2caf3222132a8/circuits_3.txt#L1685)
of Stefan Kölbl's collection.

# Linking selected AES and Rijndael-256 routines

Pass `-Wl,--gc-sections` at the final GCC link step. The assembly files
place entry points and shared routines in separate input sections. A
custom linker script should collect `*(.text .text.*)` and
`*(.rodata .rodata.*)` without applying `KEEP` to all of them. Reference
only the key schedules and encryption routines you need. For example,
an application using `rijndael256_keyschedule_256` and
`rijndael256_encrypt` can discard the 128- and 192-bit key schedules.

The AES lookup tables use link-time addresses. Link them at their
runtime addresses, including when the tables are copied to RAM at
startup. The table-free fixsliced key schedules share the S-box with
encryption. Its section also contains the preceding MixColumns and
AddRoundKey code so that encryption can fall through into the S-box.

To measure the ROM cost of a particular combination, inspect the
retained code and read-only data in the final link map. Shared routines
count once, and alignment padding occupies space in the image.
