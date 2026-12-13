#!/usr/bin/env python3
"""Deterministic SquashFS table walk; never searches arbitrary headers."""
import csv, hashlib, json, lzma, struct
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]; MAX_META=8192

def u16(b,o): return struct.unpack_from('<H',b,o)[0]
def u32(b,o): return struct.unpack_from('<I',b,o)[0]
def u64(b,o): return struct.unpack_from('<Q',b,o)[0]
def sha(b): return hashlib.sha256(b).hexdigest()

def superblock(b):
    return {'magic':b[:4].decode('ascii','replace'),'inodes':u32(b,4),'block_size':u32(b,12),'fragments':u32(b,16),'root_inode':u64(b,32),'bytes_used':u64(b,40),'id_table_start':u64(b,48),'xattr_id_table_start':u64(b,56),'inode_table_start':u64(b,64),'directory_table_start':u64(b,72),'fragment_table_start':u64(b,80),'export_table_start':u64(b,88)}

def parse_header(b,off,limit):
    if off<0 or off+2>limit or off+2>len(b): return {'status':'HEADER_INVALID','offset':off}
    h=u16(b,off); size=h&0x7fff; end=off+2+size
    if size==0 or size>MAX_META or end>limit or end>len(b): return {'status':'HEADER_INVALID','offset':off,'header':hex(h),'size':size,'end':end}
    return {'status':'HEADER_VALID','offset':off,'header':hex(h),'size':size,'end':end,'compressed':not bool(h&0x8000)}

def decode(b,rec):
    if rec['status']!='HEADER_VALID': return {**rec,'decode_status':'NOT_TESTED'}
    body=b[rec['offset']+2:rec['end']]
    if rec['compressed']:
        if len(body)<13: return {**rec,'decode_status':'DECOMPRESSION_FAILED','detail':'short LZMA header'}
        expected=int.from_bytes(body[5:13],'little')
        try: out=lzma.decompress(body,format=lzma.FORMAT_ALONE)
        except Exception as e: return {**rec,'decode_status':'DECOMPRESSION_FAILED','detail':type(e).__name__,'expected':expected}
        return {**rec,'decode_status':'DECOMPRESSION_OK' if expected in (0,0xffffffffffffffff,len(out)) and len(out)<=MAX_META else 'STRUCTURE_INVALID','output_size':len(out),'output_sha256':sha(out),'expected':expected}
    return {**rec,'decode_status':'DECOMPRESSION_OK','output_size':len(body),'output_sha256':sha(body)}

def walk_table(b,name,start,limit,max_blocks=10000):
    rows=[]; off=start
    for i in range(max_blocks):
        rec=decode(b,parse_header(b,off,limit)); rec.update({'table':name,'sequence':i,'next_offset':rec.get('end','')})
        rows.append(rec)
        if rec['status']!='HEADER_VALID': break
        off=rec['end']
    return rows

def fragment_index(b,s):
    off=s['fragment_table_start']; n=(s['fragments']+511)//512
    if off+8*n>len(b): return {'status':'INDEX_OUT_OF_FILE','offset':hex(off),'count':n}
    vals=[u64(b,off+8*i) for i in range(n)]
    result={'status':'INDEX_VALID' if all(x<s['bytes_used'] for x in vals) else 'INDEX_POINTER_INVALID','offset':hex(off),'count':n,'values':[hex(x) for x in vals],'bytes_used':hex(s['bytes_used'])}
    if result['status']=='INDEX_VALID':
        target=vals[445//512] if len(vals)>445//512 else None
        result['fragment_445']={'entry_offset':445*16,'status':'PENDING_METADATA_BLOCK','metadata_block':hex(target) if target is not None else ''}
    else:
        result['fragment_445']={'entry_offset':445*16,'status':'BLOCKED_INDEX_INVALID'}
    return result

def root_check(b,s):
    ref=s['root_inode']; block=ref>>16; inode_off=ref&0xffff; abs_off=s['inode_table_start']+block
    # The known root metadata block is independently decoded below.
    ctrl=decode(b,parse_header(b,abs_off,s['directory_table_start']))
    result={'root_reference':hex(ref),'metadata_block':hex(block),'inode_offset':hex(inode_off),'metadata_absolute':hex(abs_off),'metadata_status':ctrl.get('decode_status',ctrl.get('status'))}
    if ctrl.get('decode_status')=='DECOMPRESSION_OK':
        body=b[abs_off+2:ctrl['end']]; packed=body
        if ctrl.get('compressed'):
            packed=lzma.decompress(body,format=lzma.FORMAT_ALONE)
        if inode_off+32<=len(packed):
            vals=struct.unpack_from('<HHHHIIIIHHI',packed,inode_off); result.update({'inode_type':vals[0],'mode':vals[1],'uid':vals[2],'guid':vals[3],'inode_number':vals[5],'start_block':vals[6],'size':vals[8],'offset':vals[9],'parent_inode':vals[10],'directory_bytes':vals[8]-3,'directory_end':vals[9]+vals[8]-3})
    return result

def run(label,path):
    b=path.read_bytes(); s=superblock(b); result={'source':label,'path':str(path),'sha256':sha(b),'superblock':s,'root_check':root_check(b,s),'fragment_index':fragment_index(b,s)}
    result['inode_walk']=walk_table(b,'inode',s['inode_table_start'],s['directory_table_start'])
    result['directory_walk']=walk_table(b,'directory',s['directory_table_start'],s['fragment_table_start'])
    result['controls']=[]
    for off,size in ((0x25f2a40,428),(0x2602fdb,8192),(0x260380b,4288),(0x2603ba9,912)):
        x=decode(b,parse_header(b,off,s['bytes_used'])); result['controls'].append({'offset':hex(off),'expected':size,'status':x.get('decode_status',x.get('status')),'output_size':x.get('output_size'),'sha256':x.get('output_sha256',''),'matches':x.get('output_size')==size})
    return result

def main():
    out=ROOT/'analysis/phase4j'; out.mkdir(parents=True,exist_ok=True)
    paths={'A':ROOT/'analysis/ubi/reconstructed/vol4-carved/rootfsA.squashfs','B':ROOT/'analysis/ubi/reconstructed/vol5.bin'}
    results=[]
    for label,p in paths.items():
        raw=p.read_bytes(); source=raw if label=='A' else raw[0x289094:0x289094+39861396]
        temp=out/f'{label}-rootfs.bin'; temp.write_bytes(source); results.append(run(label,temp)); temp.unlink()
    (out/'DETERMINISTIC_SQUASHFS_WALK.json').write_text(json.dumps(results,indent=2),encoding='utf-8')
    rows=[]
    for r in results:
        for table in ('inode_walk','directory_walk'):
            for x in r[table]: rows.append({'source':r['source'],'table':x['table'],'sequence':x['sequence'],'offset':hex(x['offset']),'end':hex(x['end']) if x.get('end')!='' else '','status':x['status'],'decode_status':x.get('decode_status',''),'output_size':x.get('output_size',''),'detail':x.get('detail','')})
    with (out/'DETERMINISTIC_METADATA_WALK.csv').open('w',newline='',encoding='utf-8') as f:
        fields=list(rows[0]); w=csv.DictWriter(f,fieldnames=fields); w.writeheader(); w.writerows(rows)
    print(json.dumps({'output':str(out/'DETERMINISTIC_SQUASHFS_WALK.json'),'sources':[(r['source'],r['fragment_index'],r['root_check']) for r in results]},indent=2))
if __name__=='__main__': main()
