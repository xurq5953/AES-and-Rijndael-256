# AES and Rijndael-256 on ARM Cortex-M4

This repository contains assembly implementations of AES-128, AES-256
and Rijndael-256 encryption and key expansion. Rijndael-256 uses a
256-bit block and accepts 128-, 192- and 256-bit keys.

| Implementation | Blocks per call | Source |
| --- | ---: | --- |
| Fully-fixsliced and semi-fixsliced AES | 2 | [fixslicing](armcortexm/fixslicing/) |
| Barrel-shiftrows AES | 8 | [barrel_shiftrows](armcortexm/barrel_shiftrows/) |
| Fixsliced Rijndael-256 | 1 | [rijndael256.s](armcortexm/rijndael256/rijndael256.s) |
| Barrel-shiftrows Rijndael-256 | 4 | [rijndael256_x4.s](armcortexm/rijndael256/rijndael256_x4.s) |

See the [build and linking instructions](armcortexm/README.md) for
the optional Cortex-M4F schedules and for linking selected routines.

## Origins and contributions

The AES implementations build on Alexandre Adomnicai's
[Cortex-M assembly code](https://github.com/aadomn/aes/tree/368cb107c2bda158a277cd34b77d1d5a1c4d6e4b/armcortexm).
Runqing Xu and collaborators developed the 114-gate S-box, optimized
the linear layers and key schedules, and extended the implementations
to Rijndael-256. The single-block Rijndael-256 implementation uses
two MixColumns variants.

The barrel-shiftrows MixColumns circuit was derived from two circuits
in Stefan Kölbl's [AES MixColumns XOR Circuits](https://github.com/kste/mixcolumns_xor/tree/3ecc5029d314aaf6f8b690809ff2caf3222132a8).
The [implementation notes](armcortexm/README.md) link to the two inputs.

## License

The code in this repository is distributed under the [MIT License](LICENSE).
The license file preserves the copyright notices and MIT terms from
[Alexandre Adomnicai's AES implementation](https://github.com/aadomn/aes/blob/368cb107c2bda158a277cd34b77d1d5a1c4d6e4b/LICENSE)
and [kste's MixColumns circuit collection](https://github.com/kste/mixcolumns_xor/blob/3ecc5029d314aaf6f8b690809ff2caf3222132a8/LICENSE).
Include the license text and copyright notices when
redistributing copies or substantial portions of the software.
