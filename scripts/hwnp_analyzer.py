#!/usr/bin/env python3
"""Safe, read-only Huawei HWNP analyzer.

The parser is independent of HuaweiFirmwareTool. It never writes its input;
extraction is allowed only after all declared ranges have been validated.
"""
import argparse, hashlib, json, struct, zlib
from pathlib import Path

HEADER = struct.Struct('<5I2BH3I')
ITEM = struct.Struct('<4I256s16s64s2I')
MAGIC = b'HWNP'

def sha(b): return hashlib.sha256(b).hexdigest()
def crc(b): return zlib.crc32(b) & 0xffffffff
def cstr(b): return b.split(b'\0',1)[0].decode('utf-8','replace')

def parse(path, extract_dir=None):
    p=Path(path); data=p.read_bytes(); result={'path':str(p),'size':len(data),'sha256':sha(data),'format':'unknown','valid':False,'errors':[]}
    if len(data)<4 or data[:4]!=MAGIC:
        result['status']='NOT_HWNP'; return result
    result['format']='HWNP'
    if len(data)<HEADER.size:
        result['status']='TRUNCATED_HEADER'; result['errors'].append('header<36'); return result
    vals=HEADER.unpack_from(data,0)
    keys=['magic','raw_sz_field','raw_crc32','hdr_sz','hdr_crc32','item_count','unknown1','unknown2','prod_list_sz','item_sz','reserved']
    h=dict(zip(keys,vals)); result['header']={k:(hex(v) if k in ('magic','raw_crc32','hdr_crc32','reserved') else v) for k,v in h.items()}
    if h['magic'] != 0x504e5748: result['errors'].append('magic_value')
    if h['item_sz'] != ITEM.size: result['errors'].append(f'unsupported_item_size:{h["item_sz"]}')
    if h['item_count']>100000: result['errors'].append('item_count_unreasonable')
    if h['prod_list_sz']>65535: result['errors'].append('product_list_unreasonable')
    logical_raw=h['raw_sz_field']; raw_candidates=[logical_raw, int.from_bytes(struct.pack('<I',logical_raw),'big')]
    raw_size=next((x for x in raw_candidates if HEADER.size<=x<=len(data)),None)
    result['raw_size_candidates']=raw_candidates; result['raw_size']=raw_size
    table_end=HEADER.size+h['prod_list_sz']+h['item_count']*h['item_sz']
    if table_end>len(data): result['errors'].append('header_table_out_of_bounds'); result['status']='INVALID_BOUNDS'; return result
    result['product_list']=cstr(data[HEADER.size:HEADER.size+h['prod_list_sz']])
    items=[]; valid_ranges=[]
    pos=HEADER.size+h['prod_list_sz']
    for i in range(h['item_count']):
        q=ITEM.unpack_from(data,pos+i*h['item_sz']); it,ic,off,size,rawitem,section,version,policy,res=q
        entry={'index':i,'iter':it,'item_crc32':hex(ic),'data_off':off,'data_sz':size,'item':cstr(rawitem),'section':cstr(section),'version':cstr(version),'policy':policy}
        end=off+size
        if off<table_end or end<off or end>len(data): entry['range_valid']=False; result['errors'].append(f'item_{i}_range')
        else: entry['range_valid']=True; valid_ranges.append((i,off,end))
        items.append(entry)
    result['items']=items; result['table_end']=table_end
    header_crc_bytes=data[0x14:HEADER.size]+data[HEADER.size:table_end]
    full_crc_bytes=data[0x0c:HEADER.size]+data[HEADER.size:table_end]
    for i,off,end in valid_ranges: full_crc_bytes += data[off:end]
    result['header_crc32_calculated']=hex(crc(header_crc_bytes)); result['header_crc32_valid']=(crc(header_crc_bytes)==h['hdr_crc32'])
    result['full_crc32_calculated']=hex(crc(full_crc_bytes)); result['full_crc32_valid']=(crc(full_crc_bytes)==h['raw_crc32'])
    result['structural_valid']=not result['errors']
    for i,off,end in valid_ranges:
        raw=data[off:end]; items[i]['sha256']=sha(raw); items[i]['crc32_calculated']=hex(crc(raw)); items[i]['crc32_valid']=(crc(raw)==int(items[i]['item_crc32'],16))
    result['status']='VALIDATED' if result['structural_valid'] and result['header_crc32_valid'] and result['full_crc32_valid'] else ('STRUCTURAL_ONLY' if result['structural_valid'] else 'INVALID')
    if extract_dir and result['structural_valid']:
        out=Path(extract_dir); out.mkdir(parents=True,exist_ok=True); manifest=[]
        for i,off,end in valid_ranges:
            name=f'item-{i:04d}.bin'; (out/name).write_bytes(data[off:end]); manifest.append({'index':i,'path':str(out/name),'sha256':items[i]['sha256'],'size':end-off})
        result['extracted']=manifest
    return result

def main():
    ap=argparse.ArgumentParser(); ap.add_argument('path'); ap.add_argument('--extract-dir'); ap.add_argument('--json-out'); a=ap.parse_args(); r=parse(a.path,a.extract_dir); print(json.dumps(r,indent=2));
    if a.json_out: Path(a.json_out).write_text(json.dumps(r,indent=2),encoding='utf-8')
    raise SystemExit(0 if r.get('status') in ('NOT_HWNP','VALIDATED') else 2)
if __name__=='__main__': main()
