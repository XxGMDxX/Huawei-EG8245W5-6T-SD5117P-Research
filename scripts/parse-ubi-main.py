#!/usr/bin/env python3
"""Parse UBI EC/VID headers from the main-data-only NAND image.

This is deliberately independent of Binwalk/Unblob. It validates header CRCs
where the main-data dump contains enough bytes, but does not reconstruct UBI
volumes or apply ECC correction.
"""

import argparse
import binascii
import json
import struct
from collections import Counter, defaultdict
from pathlib import Path


PEB = 0x20000
EC_OFF = 0
EC_SIZE = 64
VID_SIZE = 64


def crc_ok(raw, expected):
    # ubi-reader uses the UBI convention: bitwise complement of zlib CRC32
    # with an initial CRC value of 0xffffffff.
    return ((~binascii.crc32(raw[:60])) & 0xFFFFFFFF) == expected


def parse(path):
    result = {"source": str(path), "peb_size": PEB, "pebs": [], "runs": [], "summary": {}}
    with path.open("rb") as f:
        data = f.read()
    for off in range(0, len(data) - PEB + 1, PEB):
        ec = data[off:off + EC_SIZE]
        if ec[:4] != b"UBI#":
            continue
        fields = struct.unpack(">4sB3sQII I32sI".replace(" ", ""), ec)
        _, version, padding, erase_counter, vid_offset, data_offset, image_seq, padding2, ec_crc = fields
        item = {"peb_offset": off, "peb_index": off // PEB, "version": version, "erase_counter": erase_counter, "vid_offset": vid_offset, "data_offset": data_offset, "image_seq": image_seq, "ec_crc_expected": ec_crc, "ec_crc_valid": crc_ok(ec, ec_crc)}
        vid_start = off + vid_offset
        vid = data[vid_start:vid_start + VID_SIZE]
        if len(vid) == VID_SIZE and vid[:4] == b"UBI!":
            v = struct.unpack(">4sBBBBII4sIIII4sQ12sI", vid)
            _, vv, vol_type, copy_flag, compat, vol_id, lnum, padding_v, data_size, used_ebs, data_pad, data_crc, padding2_v, sqnum, padding3_v, vid_crc = v
            item.update({"vid_version": vv, "vol_type": vol_type, "copy_flag": copy_flag, "compat": compat, "vol_id": vol_id, "lnum": lnum, "data_size": data_size, "used_ebs": used_ebs, "data_pad": data_pad, "data_crc": data_crc, "sqnum": sqnum, "vid_crc_expected": vid_crc, "vid_crc_valid": crc_ok(vid, vid_crc)})
        else:
            item["vid"] = "missing-or-non-UBI"
        result["pebs"].append(item)

    result["summary"] = {
        "ec_headers": len(result["pebs"]),
        "valid_ec_crc": sum(x["ec_crc_valid"] for x in result["pebs"]),
        "valid_vid_crc": sum(x.get("vid_crc_valid", False) for x in result["pebs"]),
        "image_sequences": dict(Counter(str(x["image_seq"]) for x in result["pebs"])),
        "volumes": dict(Counter(str(x["vol_id"]) for x in result["pebs"] if "vol_id" in x)),
        "peb_offsets": [x["peb_offset"] for x in result["pebs"]],
    }
    offsets = result["summary"]["peb_offsets"]
    if offsets:
        start = prev = offsets[0]
        for current in offsets[1:]:
            if current != prev + PEB:
                result["runs"].append({"start": start, "end_exclusive": prev + PEB, "pebs": (prev - start) // PEB + 1})
                start = current
            prev = current
        result["runs"].append({"start": start, "end_exclusive": prev + PEB, "pebs": (prev - start) // PEB + 1})
    return result


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--main", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    result = parse(args.main)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps({"summary": result["summary"], "runs": result["runs"], "output": str(args.out)}, indent=2))


if __name__ == "__main__":
    main()
