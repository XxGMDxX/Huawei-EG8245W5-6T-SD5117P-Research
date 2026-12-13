#!/usr/bin/env python3
"""Per-PEB, read-only contrast with ubi-reader.

The ubi-reader CLI aborts on malformed/short VID headers in this dump. This
adapter isolates each 0x20000 MAIN-only PEB and catches that condition, so a
bad block cannot hide the valid-block inventory. It does not rewrite the dump.
"""
import argparse, hashlib, json
from pathlib import Path
from ubireader.ubi.block import description

PEB=131072; MAGIC=b'UBI#'
def scan(path):
    p=Path(path); data=p.read_bytes(); out={'path':str(p),'size':len(data),'sha256':hashlib.sha256(data).hexdigest(),'peb_size':PEB,'main_only_input':True,'blocks':[],'errors':[]}
    for n in range(0,len(data)//PEB):
        buf=data[n*PEB:(n+1)*PEB]
        if not buf.startswith(MAGIC): continue
        try:
            d=description(buf); e=d.ec_hdr; v=d.vid_hdr
            rec={'peb':n,'is_valid':bool(d.is_valid),'ec_errors':list(e.errors or [])}
            if v is None:
                rec['vid_present']=False; rec['vid_errors']=['missing_or_short']; out['errors'].append({'peb':n,'error':'missing_or_short_vid'}); out['blocks'].append(rec); continue
            rec.update({'vid_present':True,'vid_errors':list(v.errors or []),'vol_id':v.vol_id,'lnum':v.lnum,'sqnum':v.sqnum,'copy_flag':v.copy_flag,'vol_type':v.vol_type,'data_size':v.data_size,'data_crc':v.data_crc,'ec':e.ec,'image_seq':e.image_seq,'vid_hdr_offset':e.vid_hdr_offset,'data_offset':e.data_offset})
            out['blocks'].append(rec)
        except Exception as ex:
            out['errors'].append({'peb':n,'error':type(ex).__name__+': '+str(ex)}); out['blocks'].append({'peb':n,'is_valid':False,'exception':type(ex).__name__})
    groups={}
    for b in out['blocks']:
        if 'vol_id' in b and 'lnum' in b: groups.setdefault(f"{b['vol_id']}:{b['lnum']}",[]).append(b['peb'])
    out['groups']=groups; out['summary']={'ec_or_vid_candidates':len(out['blocks']),'valid_blocks':sum(1 for x in out['blocks'] if x.get('is_valid')),'parse_errors':len(out['errors']),'vol4_l334':groups.get('4:334',[]),'vol5_l334':groups.get('5:334',[])}
    return out
def main():
    ap=argparse.ArgumentParser(); ap.add_argument('raw'); ap.add_argument('--out',required=True); a=ap.parse_args(); r=scan(a.raw); Path(a.out).write_text(json.dumps(r,indent=2),encoding='utf-8'); print(json.dumps(r['summary'],indent=2))
if __name__=='__main__': main()
