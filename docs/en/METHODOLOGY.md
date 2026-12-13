# Methodology

The project separates five layers:

1. **Evidence:** MAIN/OOB acquisitions, hashes, physical provenance and ECC state.
2. **Reconstruction:** page–PEB–LEB conversion and UBI selection.
3. **Filesystem:** SquashFS superblock, metadata, LZMA, inodes, directories and fragments.
4. **Boot:** uImage, candidate U-Boot, ARM code, bootargs and Device Tree.
5. **Validation:** acquisition comparison, CRC, SHA-256, tests and provenance.

Every conclusion is labelled as byte-confirmed, structurally supported,
statically inferred or blocked by missing evidence. Matching acquisitions do
not by themselves prove physical integrity.

The tools operate on operator-supplied copies. They do not write NAND or run
extracted firmware.
