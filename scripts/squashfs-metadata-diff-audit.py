#!/usr/bin/env python3
"""Independent, bounded SquashFS metadata framing audit for A/B differences."""
import csv, hashlib, json, lzma, struct
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]; MAX_META=8192

def header(data, off, limit):
    if off<0 or off+2>limit: return None
    h=struct.unpack_from('<H',data,off)[0]; size=h&0x7fff; compressed=not bool(h&0x8000); end=off+2+size
    if size==0 or size>MAX_META or end>limit or end>len(data): return None
    return {'header':h,'size':size,'compressed':compressed,'end':end}

def decode(data, off, limit):
    h=header(data,off,limit)
    if not h: return {'status':'HEADER_INVALID'}
    body=data[off+2:h['end']]
    if not h['compressed']:
        return {'status':'STRUCTURE_VALID','output_size':len(body),'header':h}
    if len(body)<13: return {'status':'DECOMPRESSION_FAILED','detail':'short LZMA-alone header','header':h}
    expected=int.from_bytes(body[5:13],'little')
    try: out=lzma.decompress(body,format=lzma.FORMAT_ALONE)
    except Exception as e: return {'status':'DECOMPRESSION_FAILED','detail':type(e).__name__,'expected':expected,'header':h}
    status='STRUCTURE_VALID' if len(out)<=MAX_META and expected in (0,0xffffffffffffffff,len(out)) else 'STRUCTURE_INVALID'
    return {'status':status,'output_size':len(out),'output_sha256':hashlib.sha256(out).hexdigest(),'expected':expected,'header':h}

def candidates(data, diff, start, limit, window=32768):
    rows=[]
    for off in range(max(start,diff-window),min(diff+1,limit)):
        x=decode(data,off,limit)
        # Uncompressed two-byte headers are too easy to match in arbitrary
        # metadata; keep them as diagnostics, not as an identified block.
        if x.get('status')=='STRUCTURE_VALID' and x['header']['end']>diff and x['header']['compressed']:
            rows.append({'offset':off,'end':x['header']['end'],'stored_size':x['header']['size']+2,**x})
    return rows

def main():
    out=ROOT/'analysis/phase4i'; out.mkdir(parents=True,exist_ok=True)
    a=(ROOT/'analysis/ubi/reconstructed/vol4-carved/rootfsA.squashfs').read_bytes(); v5=(ROOT/'analysis/ubi/reconstructed/vol5.bin').read_bytes(); b=v5[0x289094:0x289094+len(a)]
    diffs=list(csv.DictReader((ROOT/'analysis/phase4h/ALLSYSTEM_AB_METADATA_DIFFS.csv').open(encoding='utf-8'))); rows=[]
    for d in diffs:
        ro=int(d['rootfs_offset'],16); start=0x25e7104 if d['region']=='inode_table' else 0x25f2aea; limit=0x25f2aea if d['region']=='inode_table' else 0x2603b85
        ca=candidates(a,ro,start,limit); cb=candidates(b,ro,start,limit)
        rows.append({'region':d['region'],'rootfs_offset':d['rootfs_offset'],'a_value':d['a_value'],'b_value':d['b_value'],'a_candidates':json.dumps(ca),'b_candidates':json.dumps(cb),'a_status':'LZMA_CANDIDATE_NOT_UNIQUE' if ca else 'NO_COMPLETE_BLOCK_FOUND','b_status':'LZMA_CANDIDATE_NOT_UNIQUE' if cb else 'NO_COMPLETE_BLOCK_FOUND'})
    controls=[]
    for off,size in ((0x25f2a40,428),(0x2602fdb,8192),(0x260380b,4288),(0x2603ba9,912)):
        x=decode(a,off,0x2603c94); controls.append({'offset':hex(off),'expected':size,'result':x,'matches_size':x.get('output_size')==size})
    p=out/'SQUASHFS_METADATA_DIFF_AUDIT.csv'; fields=list(rows[0]) if rows else ['region']
    with p.open('w',newline='',encoding='utf-8') as f:
        w=csv.DictWriter(f,fieldnames=fields); w.writeheader(); w.writerows(rows)
    result={'difference_rows':len(rows),'candidate_a':sum(x['a_status']=='LZMA_CANDIDATE_NOT_UNIQUE' for x in rows),'candidate_b':sum(x['b_status']=='LZMA_CANDIDATE_NOT_UNIQUE' for x in rows),'positive_controls':controls,'csv':str(p)}
    (out/'SQUASHFS_METADATA_DIFF_AUDIT.json').write_text(json.dumps(result,indent=2),encoding='utf-8'); print(json.dumps(result,indent=2))
if __name__=='__main__': main()
