#!/usr/bin/env python3
"""Forensic UBI volume selector modeled on Linux ubi_compare_lebs().

This is a separate working implementation.  It never changes source dumps.
Ambiguous duplicate LEBs are reported instead of being silently resolved.
"""
from __future__ import annotations

import argparse, csv, hashlib, json, zlib
from collections import defaultdict
from pathlib import Path

PEB_SIZE = 0x20000
DATA_OFFSET_DEFAULT = 0x1000
LEB_SIZE_DEFAULT = PEB_SIZE - DATA_OFFSET_DEFAULT


def kernel_crc32(data: bytes) -> int:
    """Best-effort UBI data CRC adapter.

    Header CRCs are already validated by parse-ubi-main.py.  Data CRC is only
    decisive when data_size is present and this convention matches the stored
    value; otherwise the decision remains unknown rather than guessed.
    """
    return zlib.crc32(data, 0xFFFFFFFF) ^ 0xFFFFFFFF


def data_crc_status(candidate: dict, raw: bytes | None) -> str:
    size = int(candidate.get("data_size") or 0)
    stored = int(candidate.get("data_crc") or 0)
    if not size or not stored:
        return "not_required"
    off = int(candidate["peb_offset"]) + int(candidate.get("data_offset") or DATA_OFFSET_DEFAULT)
    if raw is None or off < 0 or off + size > len(raw):
        return "unknown_incomplete"
    return "valid" if kernel_crc32(raw[off:off + size]) == stored else "invalid"


def _num(x, default=0):
    try:
        return int(x)
    except (TypeError, ValueError):
        return default


def select_candidates(items: list[dict], raw: bytes | None = None) -> dict:
    """Return a reproducible decision for one (vol_id, lnum) group."""
    valid = [x for x in items if x.get("ec_crc_valid") and x.get("vid_crc_valid")]
    for x in valid:
        x["data_crc_status"] = data_crc_status(x, raw)
    base = {"status": "missing", "selected": None, "reason": "no_valid_ec_vid", "candidates": valid}
    if not valid:
        return base
    if len(valid) == 1:
        base.update(status="selected_unique", selected=valid[0], reason="single_valid_peb")
        return base
    ordered = sorted(valid, key=lambda x: (_num(x.get("sqnum")), _num(x.get("peb_index"))), reverse=True)
    newer, older = ordered[0], ordered[1]
    snew, sold = _num(newer.get("sqnum")), _num(older.get("sqnum"))
    if snew == sold and snew != 0:
        return {**base, "status": "ambiguous_equal_sqnum", "reason": "nonzero_equal_sqnum_is_ubi_error"}
    if snew == sold == 0:
        return {**base, "status": "ambiguous_legacy_zero_sqnum", "reason": "zero_sqnum_duplicate_requires_data_comparison"}
    if not _num(newer.get("copy_flag")):
        base.update(status="selected_newer_no_copy", selected=newer, reason="newer_sqnum_copy_flag_clear")
        return base
    crc = newer.get("data_crc_status")
    if crc == "valid":
        base.update(status="selected_newer_copy_crc_valid", selected=newer, reason="newer_copy_data_crc_valid")
    elif crc == "invalid":
        base.update(status="selected_older_newer_copy_crc_bad", selected=older, reason="newer_copy_data_crc_invalid")
    else:
        base.update(status="undecidable_newer_copy_crc", reason="newer_copy_crc_unknown_or_incomplete")
    return base


def load_groups(map_json: Path, vol_id: int) -> dict[int, list[dict]]:
    obj = json.loads(map_json.read_text(encoding="utf-8"))
    groups = defaultdict(list)
    for item in obj.get("pebs", []):
        if _num(item.get("vol_id"), -1) == vol_id:
            groups[_num(item.get("lnum"))].append(dict(item))
    return groups


def reconstruct(raw_path: Path, map_json: Path, vol_id: int, out_path: Path, csv_path: Path, expected_lebs: int | None = None):
    raw = raw_path.read_bytes()
    groups = load_groups(map_json, vol_id)
    max_lnum = max(groups, default=-1)
    count = expected_lebs if expected_lebs is not None else max_lnum + 1
    rows, output = [], bytearray()
    for lnum in range(count):
        decision = select_candidates(groups.get(lnum, []), raw)
        selected = decision.get("selected")
        if selected:
            off = _num(selected.get("peb_offset"))
            data_offset = _num(selected.get("data_offset"), DATA_OFFSET_DEFAULT)
            end = off + PEB_SIZE
            if off < 0 or end > len(raw) or off + data_offset > end:
                selected = None
                decision.update(status="selected_data_out_of_range", reason="PEB_data_bounds_invalid")
        if selected:
            off = _num(selected["peb_offset"]); data_offset = _num(selected.get("data_offset"), DATA_OFFSET_DEFAULT)
            data = raw[off + data_offset:off + PEB_SIZE]
            output.extend(data)
            source_hash = hashlib.sha256(data).hexdigest()
            row_status = decision["status"]
            peb = selected.get("peb_index", "")
            peb_offset = hex(off)
        else:
            output.extend(b"\xff" * LEB_SIZE_DEFAULT)
            source_hash = ""; peb = ""; peb_offset = ""
            row_status = decision["status"]
        rows.append({"vol_id": vol_id, "lnum": lnum, "peb_index": peb, "peb_offset": peb_offset,
                     "status": row_status, "reason": decision["reason"],
                     "candidate_pebs": ";".join(str(x.get("peb_index", "")) for x in decision.get("candidates", [])),
                     "sqnum": selected.get("sqnum", "") if selected else "",
                     "copy_flag": selected.get("copy_flag", "") if selected else "",
                     "data_crc_status": selected.get("data_crc_status", "") if selected else "",
                     "source_sha256": source_hash})
    out_path.parent.mkdir(parents=True, exist_ok=True); csv_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(output)
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
    summary = {"vol_id": vol_id, "leb_size": LEB_SIZE_DEFAULT, "mapped": sum(bool(r["peb_index"] or r["status"].startswith("selected")) for r in rows),
               "missing_or_ambiguous": sum(not r["peb_index"] for r in rows), "bytes": len(output),
               "sha256": hashlib.sha256(output).hexdigest(), "out": str(out_path), "csv": str(csv_path)}
    return summary


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--main", type=Path, required=True); ap.add_argument("--map-json", type=Path, required=True)
    ap.add_argument("--vol-id", type=int, required=True); ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--csv", type=Path, required=True); ap.add_argument("--expected-lebs", type=int)
    args = ap.parse_args()
    print(json.dumps(reconstruct(args.main, args.map_json, args.vol_id, args.out, args.csv, args.expected_lebs), indent=2))


if __name__ == "__main__": main()
