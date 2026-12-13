"""Centralized logical-rootfs to physical NAND mapping."""
from pathlib import Path
import csv

ROOTFS_BASE=0x289094
LEB_SIZE=0x1F000
DATA_OFFSET=0x1000
PAGE_SIZE=2048

def load_vol4_map(path):
    out={}
    with Path(path).open(encoding='utf-8-sig',newline='') as f:
        for row in csv.DictReader(f):
            if int(row['vol_id'])==4: out[int(row['lnum'])]=row
    return out

def map_rootfs_offset(rootfs_offset, map_csv):
    allsystem_offset=ROOTFS_BASE+rootfs_offset
    leb, within=divmod(allsystem_offset,LEB_SIZE)
    row=load_vol4_map(map_csv).get(leb)
    if row is None: raise KeyError(f'No vol_id=4 map entry for LEB {leb}')
    nand_offset=int(row['peb_offset'],16)+DATA_OFFSET+within
    return {'rootfs_offset':rootfs_offset,'allsystemA_offset':allsystem_offset,'leb':leb,
      'peb':int(row['peb_index']),'nand_offset':nand_offset,'page':nand_offset//PAGE_SIZE,
      'column':nand_offset%PAGE_SIZE,'page_in_peb':(DATA_OFFSET+within)//PAGE_SIZE}
