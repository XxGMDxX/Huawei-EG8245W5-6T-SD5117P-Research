# Consolidated technical findings

## Platform and evidence

The target is a Huawei EchoLife EG8245W5-6T on HG8245WK VER A, with a
HiSilicon SD5117P identification. ARMv7 little-endian is supported by the
candidate code and Linux images; exact Cortex-A9 and peripheral attribution
remain inferences until primary hardware documentation or a valid device tree
is recovered.

The working SPI-NAND identification is XTX XT26G01C, ID `00 0B 11`, with
2048-byte MAIN pages and 128-byte OOB. A working PEB contains 64 MAIN pages.
Original acquisitions preserve MAIN and OOB separately, while PNDR records ECC
status as metadata.

## UBI reconstruction

The reconstruction keeps physical PEB offset, logical LEB, volume and byte
provenance separate. EC and VID headers are checked by magic and CRC before a
PEB is selected. UBI v2 considers volume, LEB, `sqnum`, `copy_flag`, size and
data CRC when available.

Area A reconstructs 364 LEBs. Area B has 362 of 364 identified LEBs; LEB 91
and 157 remain absent and are never filled with invented bytes. UBI v2 matched
the earlier selector for relevant blocks. This supports logical selection, not
complete physical integrity.

## SquashFS and Linux

The root filesystem has a SquashFS 4.0 superblock using LZMA, 6680 declared
inodes and 446 fragments. Four metadata blocks decompress and serve as positive
controls. The root inode gives a structural constraint: `file_size - 3 = 274`,
and `offset 2394 + 274 = 2668`, matching the declared directory-block output.

The root-directory block begins at rootfs offset `0x2601026`, physical page
19506, column 186. Its 1463 bytes do not yield a complete LZMA output with the
tested decoders. RAW and PNDR differ by one bit inside the stream, but neither
variant supports declaring the directory recovered.

The observed fragment index pointer is `0xC2C5A987F43F4A3D`, outside
`bytes_used`. It is identical across compared sources and is therefore not
attributed to A/B selection. Fragment 445 and its four dependent files remain
blocked.

## Acquisition and ECC findings

PNDR showed stable MAIN in control tests and stable OOB during repeated reads
of one cache load. Across independent PAGE READ operations, 52 OOB bytes
changed, exactly the documented ECC-parity region for the studied variant.
C0 `0xF0` is retained as a possible uncorrectable-ECC state; it is not treated
as proof that the returned data is correct.

PNDR transport CRC protects the USB message only. It is distinct from NAND ECC
and from kernel, UBI or uImage data CRCs. RAW1/RAW2 and PNDR are compared byte by
byte without majority correction.

## U-Boot and boot chain

Both areas contain an observed `whwh` record with a version label, a 0x54-byte
header and a 487340-byte ARM payload. The copies are homologous, but their
differences do not resolve the problematic ARM region.

The candidate contains U-Boot 2020.01 strings, UBI-related static references,
A/B selection messages, a `ttyAMA1` console literal and bootargs construction.
These facts establish code and data presence, not actual execution or proof
that a string is a function call.

Five direct ARM calls to `0x81F1DBBC` are statically verified. Ghidra stops the
nominal function at undecodable bytes; Capstone finds ARM-looking code before
and after, but continuity from prologue `0x81F1DBA0` to `0x81F1DBCC` is not
demonstrated. No bytes were patched and the candidate was never executed.

## Recovery status

| Component | Status | Reason |
|---|---|---|
| UBI EC/VID headers | CONFIRMED | Valid magic, geometry and CRC samples |
| UBI area A map | CONFIRMED | 364 LEBs reconstructed |
| UBI area B map | PARTIAL | LEB 91 and 157 absent |
| SquashFS superblock | CONFIRMED | Recognizable format and parameters |
| Positive metadata blocks | CONFIRMED | Structurally valid decompression |
| Root directory | BLOCKED | Complete LZMA stream unavailable |
| Fragment table/445 | BLOCKED | Index pointer out of bounds |
| Kernel header | CONFIRMED | Recognizable uImage header |
| Kernel data CRC | BLOCKED | Stored and calculated values disagree |
| Complete Device Tree | BLOCKED | Candidates fail full FDT validation |
| U-Boot candidate | PARTIAL | ARM code and framing observed; execution unproven |

## Reproducibility

Run parsers on operator-supplied copies. Full private reproduction requires
local fixtures intentionally excluded from this repository: MAIN/OOB dumps,
PEB/LEB maps, reconstructed volumes and Ghidra exports. Published tests use
synthetic controls or do not require those files.
