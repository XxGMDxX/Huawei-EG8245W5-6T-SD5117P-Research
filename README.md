# Huawei EG8245W5-6T / SD5117P Research

This repository contains the public, offline portion of a hardware and
firmware reverse-engineering study of the Huawei EchoLife EG8245W5-6T, PCB
HG8245WK VER A. The investigation examines the suspected HiSilicon SD5117P
ARMv7 platform, SPI-NAND layout, UBI volumes, SquashFS metadata, Linux boot
components and the relationship between a Huawei U-Boot candidate and Linux.

The working evidence identified a 2048-byte MAIN page and 128-byte OOB region,
UBI eraseblocks of 131072 bytes, and two logical firmware areas commonly
referred to as `allsystemA` and `allsystemB`. The root filesystem is identified
as SquashFS 4.0 using LZMA. A Linux 4.4.219 kernel is present in a uImage
container; its header is structurally recognizable while payload integrity
remains unresolved.

Static analysis also found U-Boot candidates in both areas. Each has an
observed `whwh` record, a version label, a 0x54-byte header and a bounded
487340-byte ARM payload. The A/B copies are strongly homologous. ARM call
sites, UBI-related strings and boot argument construction were investigated
with independent byte parsing, Capstone and Ghidra. Static references are not
treated as proof that the device executed those paths.

The most difficult open problems are the damaged or undecodable SquashFS root
directory, an invalid fragment-table pointer, the fragment-445 files, kernel
payload CRC mismatch and the absence of a fully validated Device Tree. These
limitations are part of the result: the project does not claim to have
recovered an intact firmware image or demonstrated custom Linux booting.

## Method and safety

The workflow preserves original acquisitions, records SHA-256 and physical
provenance, validates UBI EC/VID headers, reconstructs logical volumes, and
separates observed bytes from inferred structures. Results use the labels
CONFIRMED, PARTIAL, HYPOTHESIS and BLOCKED. The public tree contains parsers,
tests and methodology only; dumps, extracted firmware, private device data and
Ghidra databases remain excluded.

The tools are offline analysis tools. They do not write NAND, flash hardware,
alter ECC/B0, or execute extracted firmware.

## Tests

```powershell
py -3 -m unittest discover -s tests -p "test_*.py" -q
```

See [README.es.md](README.es.md), the bilingual documentation under `docs/`,
and [LICENSE_STATUS.md](LICENSE_STATUS.md) before redistribution.

## Step-by-step workflow

1. **Preserve acquisition.** Keep MAIN and OOB immutable, record SHA-256,
   geometry, page, PEB and ECC metadata, and compare repeated reads byte by
   byte without treating agreement as absolute integrity proof.
2. **Map physical geometry.** Relate 2048-byte MAIN pages and 128-byte OOB to
   64-page, 131072-byte PEBs while keeping physical offsets, PEBs, LEBs,
   volumes and image offsets distinct.
3. **Reconstruct UBI.** Validate EC/VID magic and CRC, group by volume and LEB,
   compare `sqnum`, `copy_flag`, sizes and data CRCs, and explain every PEB
   selection. Missing LEBs are never filled with invented data.
4. **Locate Linux components.** Validate superblocks, uImage containers,
   kernel, rootfs and boundaries. Record offset, size, hash and provenance for
   every derived component. Signature scanners are only cross-checks.
5. **Walk SquashFS metadata.** Parse the two-byte metadata headers per block,
   distinguish compressed/uncompressed blocks, respect bounds and decode LZMA
   streams independently. Decompressed offsets are never treated as physical
   offsets.
6. **Validate recovery.** A block is recovered only when decompression ends,
   output size matches and internal structures validate. Positive controls
   include 428-, 8192-, 4288- and 912-byte metadata outputs. The 2668-byte root
   directory and fragment 445 remain blocked rather than repaired speculatively.
7. **Audit boot code.** Analyze the U-Boot candidate as ARM32 little-endian
   with Capstone and Ghidra without executing it. Separate CALL, DATA and
   string references, and treat boot messages as clues rather than runtime proof.
8. **Compare A/B.** Find homologous records independently rather than assuming
   offsets. The two observed `whwh` U-Boot records share a 487340-byte ARM
   payload; matching and differing regions are both retained.
9. **Classify conclusions.** Use CONFIRMED, PARTIAL, HYPOTHESIS and BLOCKED so
   unresolved integrity and boot questions remain visible.

The scripts and tests under `scripts/` and `tests/` implement these stages.
Analyses requiring private fixtures accept operator-supplied paths; those
fixtures are intentionally absent from this repository.

## Timeline and data model

The investigation began by preserving MAIN and OOB separately, calculating
hashes and recording page, PEB, ECC state and reader. Reproducible conversions
were then built between physical pages, PEBs, LEBs, volumes and image offsets.
This prevents a rootfs position from being mistaken for a physical NAND address.

UBI reconstruction validates EC and VID magic/CRC first. It then groups by
volume and LEB, compares `sqnum`, `copy_flag`, sizes and data CRCs where
available, and records the reason for each selection. Incomplete areas are
never filled with zeroes or bytes borrowed from another area.

The SquashFS superblock was validated before walking inodes, directories,
fragments, IDs and XAttrs. Each metadata block is handled as an independent
stream with its own bounds. Four positive controls produce 428, 8192, 4288 and
912 bytes. Partial LZMA output is diagnostic only and is never presented as a
recovered directory.

The PNDR reader separated one NAND cache load from repeated cache reads. MAIN
was stable on the control page while 52 OOB bytes in the ECC-parity region
varied between independent loads. This is a reproducible observation, not a
certificate of which physical representation is correct.

## Provenance of conclusions

```text
source → volume → PEB → LEB → page → column → offset → bytes → SHA-256
```

An UBI header CRC does not certify LEB contents. A PNDR transport CRC does not
certify NAND ECC or filesystem integrity. A reconstructed-image hash does not
replace the physical-source hash.

## Reproduction commands

```powershell
py -3 scripts/parse-ubi-main.py --help
py -3 scripts/reconstruct-ubi-volume-v2.py --help
py -3 scripts/squashfs-deterministic-walk.py --help
py -3 scripts/analyze-uboot-arm.py --help
py -3 -m unittest discover -s tests -p "test_*.py" -q
```

Analyses requiring dumps, maps or Ghidra exports need private fixtures supplied
by the operator. Those fixtures are excluded from the public repository while
the method and parsers remain available.

## Open questions

| Question | Current evidence | Status |
|---|---|---|
| Is UBI selection correct? | Headers and v2 comparison | Partial |
| Is the rootfs intact? | Superblock and positive metadata | Blocked |
| Why does the root directory fail? | LZMA stream and acquisition discrepancy | Open hypothesis |
| Where is fragment 445? | Index outside `bytes_used` | Blocked |
| Are A/B U-Boot candidates homologous? | Framing, label, size and vectors | Partially confirmed |
| Is the payload transformed before execution? | Static strings and paths | Not demonstrated |
| Is a complete Device Tree available? | Incomplete candidates | Blocked |

The highest-value new evidence would be a truly independent read of pages
holding the root directory, fragment index and affected metadata, preserving
MAIN, OOB and ECC status, or a separate StartCode artifact with real references
to the `whwh` record and its length field.
