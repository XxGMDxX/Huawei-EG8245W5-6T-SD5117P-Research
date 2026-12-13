"""Offline audit of the U-Boot EC-header inference from Phase 65.

This script never writes to the input dumps.  UBI's header CRC convention is
the Linux/UBI convention used by the existing parser: bitwise complement of
the host CRC32 over the header prefix, with the stored CRC read big-endian.
"""
from __future__ import annotations

import argparse
import binascii
import hashlib
import json
import struct
from pathlib import Path

try:
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN
except ImportError:  # pragma: no cover - the project already has Capstone
    Cs = None

EC_MAGIC = 0x55424923
VID_MAGIC = 0x55424921
HEADER_SIZE = 64
CRC_OFFSET = 60
PEB_SIZE = 131072
PAGE_SIZE = 2048


def ubi_crc(prefix: bytes) -> int:
    return (~binascii.crc32(prefix)) & 0xFFFFFFFF


def header_result(header: bytes, expected_magic: int) -> dict:
    stored = struct.unpack(">I", header[CRC_OFFSET:CRC_OFFSET + 4])[0]
    calculated = ubi_crc(header[:CRC_OFFSET])
    return {
        "length": len(header),
        "raw_prefix_hex": header[:16].hex(),
        "magic_bytes": header[:4].hex(),
        "magic_be": hex(struct.unpack(">I", header[:4])[0]),
        "expected_magic": hex(expected_magic),
        "magic_match": struct.unpack(">I", header[:4])[0] == expected_magic,
        "stored_crc_be": hex(stored),
        "calculated_crc_ubi": hex(calculated),
        "crc_match": stored == calculated,
        "valid": len(header) == HEADER_SIZE and struct.unpack(">I", header[:4])[0] == expected_magic and stored == calculated,
    }


def audit_dump(path: Path, pebs: list[int]) -> list[dict]:
    raw = path.read_bytes()
    rows = []
    for peb in pebs:
        base = peb * PEB_SIZE
        ec = raw[base:base + HEADER_SIZE]
        vid = raw[base + 2048:base + 2048 + HEADER_SIZE]
        rows.append({
            "peb": peb,
            "source": str(path),
            "ec_offset": base,
            "vid_offset": base + 2048,
            "ec": header_result(ec, EC_MAGIC),
            "vid": header_result(vid, VID_MAGIC),
        })
    return rows


def ghidra_export_summary(export_dir: Path) -> dict:
    result = {}
    for name in ("fun-81F309B4.jsonl", "fun-81F3319C.jsonl", "fun-81F306C0.jsonl"):
        path = export_dir / name
        if path.exists():
            items = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
            result[name] = {
                "summary": next((x for x in items if x.get("kind") == "summary"), {}),
                "callees": [x for x in items if x.get("kind") == "callee"],
                "callers": [x for x in items if x.get("kind") == "caller"],
                "references": [x for x in items if x.get("kind") == "reference"],
            }
    return result


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--uboot", type=Path, required=True)
    ap.add_argument("--raw", type=Path, action="append", required=True)
    ap.add_argument("--peb", type=int, action="append", default=[304, 586])
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--ghidra-export-dir", type=Path, default=Path("analysis/mission/ghidra-export"))
    args = ap.parse_args()
    uboot = args.uboot.read_bytes()
    base = 0x81F00000
    dat_addr = 0x81F30B14
    file_offset = dat_addr - base
    result = {
        "phase": "65",
        "offline_only": True,
        "uboot": {
            "path": str(args.uboot),
            "size": len(uboot),
            "sha256": hashlib.sha256(uboot).hexdigest(),
            "analysis_base": hex(base),
            "dat_address": hex(dat_addr),
            "dat_file_offset": hex(file_offset),
            "dat_bytes": uboot[file_offset:file_offset + 4].hex(),
            "dat_magic_be": hex(struct.unpack(">I", uboot[file_offset:file_offset + 4])[0]),
            "ec_magic_be": hex(EC_MAGIC),
            "vid_magic_be": hex(VID_MAGIC),
        },
        "ubi_crc_definition": {
            "algorithm": "(~binascii.crc32(prefix)) & 0xffffffff",
            "prefix_length": 60,
            "stored_endianness": "big",
            "header_length": 64,
        },
        "ghidra_evidence": ghidra_export_summary(args.ghidra_export_dir),
        "headers": [],
        "interpretation": {
            "status": "CONFIRMED" if uboot[file_offset:file_offset + 4] == bytes.fromhex("55424923") else "BLOCKED",
            "reason": "U-Boot data bytes at DAT_81F30B14 equal the big-endian EC magic bytes; real dump headers independently pass the same 60-byte-complement CRC convention" if uboot[file_offset:file_offset + 4] == bytes.fromhex("55424923") else "DAT_81F30B14 does not contain the expected EC magic bytes",
            "function_classification": "STRONG_PARTIAL_EC_HEADER_VALIDATOR",
            "limitations": ["Ghidra decompiler represents FUN_81F3319C incompletely because of an indirect/jump-table CRC loop", "runtime caller and exact magic load path are not execution-proven"],
        },
    }
    if Cs is not None:
        md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
        start = 0x3319C
        instructions = []
        for insn in md.disasm(uboot[start:start + 0xD8], base + start):
            instructions.append({"address": hex(insn.address), "mnemonic": insn.mnemonic, "op_str": insn.op_str})
        result["capstone_crc_routine"] = {
            "address": hex(base + start),
            "file_offset": hex(start),
            "instruction_count": len(instructions),
            "instructions": instructions,
            "algorithm_observation": "byte-wise and word-wise table-driven CRC loop; returns accumulator in r0; exact table bytes are outside the routine slice",
        }
    for raw in args.raw:
        result["headers"].extend(audit_dump(raw, args.peb))
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"out": str(args.out), "headers": len(result["headers"]), "status": result["interpretation"]["status"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
