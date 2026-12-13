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
