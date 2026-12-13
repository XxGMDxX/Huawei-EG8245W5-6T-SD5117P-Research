#!/usr/bin/env python3
"""Offline ARMv7/ARM32 static inspection of the carved U-Boot candidate.

This tool does not execute the candidate.  Addresses are reported as file
offsets unless an explicit image base is supplied by the caller; no load
address is inferred from a branch alone.
"""
import argparse, hashlib, json, struct
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN

ROOT = Path(__file__).resolve().parents[1]

def sha(b): return hashlib.sha256(b).hexdigest()

def inspect(path, count=96):
    data = Path(path).read_bytes()
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM + CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    insns = list(md.disasm(data[:count * 4], 0))
    branches = []
    literals = []
    for ins in insns:
        m = ins.mnemonic.lower()
        if m.startswith('b'):
            target = None
            if ins.operands and ins.operands[0].type == 2:
                target = ins.operands[0].imm
            branches.append({'offset': ins.address, 'bytes': ins.bytes.hex(), 'mnemonic': ins.mnemonic, 'op_str': ins.op_str, 'target_file_offset_if_base_zero': target})
        if m == 'ldr' and '[pc' in ins.op_str.lower():
            literals.append({'offset': ins.address, 'bytes': ins.bytes.hex(), 'mnemonic': ins.mnemonic, 'op_str': ins.op_str, 'pc_relative_target_if_base_zero': ins.address + 8})
    printable = []
    start = None
    for i, x in enumerate(data + b'\0'):
        ok = 32 <= x < 127
        if ok and start is None: start = i
        if not ok and start is not None:
            if i - start >= 8: printable.append({'offset': start, 'length': i-start, 'text': data[start:i].decode('ascii','replace')[:200]})
            start = None
    vector_literals = []
    for o in range(0x20, min(0x40, len(data)), 4):
        value = struct.unpack_from('<I', data, o)[0]
        vector_literals.append({'file_offset': o, 'value': hex(value)})
    bases = []
    for v in vector_literals:
        value = int(v['value'], 16)
        if 0 <= value < 0xFFFFFFFF:
            candidate = value - (v['file_offset'] - 0x20 + 0x460)
            # Handler literals in this vector table are expected at file
            # offsets 0x460, 0x4c0, ...; only retain a common aligned base.
            if candidate >= 0 and candidate % 0x1000 == 0:
                bases.append(candidate)
    return {
        'path': str(Path(path)), 'size': len(data), 'sha256': sha(data),
        'decoder': 'Capstone 5 ARM little-endian ARM mode',
        'disassembled_count': len(insns),
        'first_instructions': [{'offset': i.address, 'bytes': i.bytes.hex(), 'mnemonic': i.mnemonic, 'op_str': i.op_str} for i in insns[:count]],
        'branches': branches[:128], 'pc_relative_ldr': literals[:128],
        'vector_literal_pointers': vector_literals,
        'common_vector_base_candidates': sorted(set(hex(x) for x in bases)),
        'printable_strings_first_64k': [x for x in printable if x['offset'] < 0x10000][:200],
        'interpretation': 'File offsets are reported with base zero. A physical/runtime load address is not inferred.'
    }

def main():
    ap = argparse.ArgumentParser(); ap.add_argument('path', nargs='?', default=str(ROOT/'analysis/ubi/reconstructed/vol4-carved/uboot-payload-candidate.bin')); ap.add_argument('--out', default=str(ROOT/'analysis/mission/UBOOT_ARM_STATIC_AUDIT.json')); args=ap.parse_args()
    r=inspect(args.path); Path(args.out).write_text(json.dumps(r, indent=2), encoding='utf-8'); print(json.dumps({'path':r['path'],'sha256':r['sha256'],'size':r['size'],'disassembled_count':r['disassembled_count'],'first':r['first_instructions'][:8],'branches':r['branches'][:8]},indent=2))
if __name__ == '__main__': main()
