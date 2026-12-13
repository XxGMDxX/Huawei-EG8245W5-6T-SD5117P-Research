# Public research status

## Confirmed

- Working SPI-NAND geometry: 2048-byte MAIN and 128-byte OOB.
- UBI reconstruction with EC/VID headers, header CRCs, volume, LEB and PEB.
- Root filesystem identified as SquashFS 4.0 with LZMA.
- Linux ARM 4.4.219 identified inside a uImage container.
- A/B U-Boot candidates with observable `whwh` framing, label, length and bounds.
- Offline comparison tools and regression tests.

## Partial or blocked

Root directory recovery, the fragment table, kernel data integrity, a complete
Device Tree and actual bootloader execution remain unresolved. Private evidence
supporting these states is intentionally excluded from this repository.
