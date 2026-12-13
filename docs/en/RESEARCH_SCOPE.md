# Public research scope

The private working tree contains preserved NAND evidence, Ghidra databases and
phase-specific audits. Those fixtures are intentionally absent here. Public
tests use synthetic inputs or self-contained parsers; analyses requiring a
private dump remain documented in the private master report and are not claimed
as runnable from this repository alone.

The project is static/offline analysis. It does not establish that a candidate
bootloader executes, that a root filesystem is intact, or that a device can
boot custom Linux.
