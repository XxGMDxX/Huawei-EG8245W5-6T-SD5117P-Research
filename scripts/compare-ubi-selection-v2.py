#!/usr/bin/env python3
"""Run the forensic selector on both captures and compare old map choices."""
import argparse, csv, json
from pathlib import Path
import importlib.util

ROOT = Path(__file__).resolve().parents[1]
sp = importlib.util.spec_from_file_location('ubi_v2', Path(__file__).with_name('reconstruct-ubi-volume-v2.py'))
ubi = importlib.util.module_from_spec(sp); sp.loader.exec_module(ubi)

def old_map(path):
    if not path.exists(): return {}
    with path.open(encoding='utf-8-sig', newline='') as f:
        return {(int(r.get('vol_id', 0)), int(r.get('lnum', 0))): r.get('peb_index', '') for r in csv.DictReader(f) if r.get('peb_index','')}

def run_one(label, main, meta, vol, outdir, old):
    out = outdir / f'{label}-vol{vol}-v2.bin'; report = outdir / f'{label}-vol{vol}-v2.csv'
    summary = ubi.reconstruct(main, meta, vol, out, report)
    diffs=[]
    with report.open(encoding='utf-8', newline='') as f:
        for r in csv.DictReader(f):
            key=(vol,int(r['lnum'])); before=old.get(key,'')
            if before != r['peb_index']:
                diffs.append({'source':label,'vol_id':vol,'lnum':r['lnum'],'old_peb':before,'new_peb':r['peb_index'],'status':r['status'],'reason':r['reason']})
    return summary, diffs

def main():
    ap=argparse.ArgumentParser(); ap.add_argument('--outdir',type=Path,default=ROOT/'analysis/phase4h/ubi-v2'); args=ap.parse_args()
    args.outdir.mkdir(parents=True,exist_ok=True); all_diffs=[]; summaries=[]
    for label in ('raw1','raw2'):
        main_path=ROOT/'firmware/original'/f'eg8245w5-6t_pico_raw_main{"_2" if label=="raw2" else ""}.bin'
        meta=ROOT/'analysis/phase4c'/f'{label}-ubi.json'
        for vol, old_path in ((4, ROOT/'MAPA_PEB_LEB_VERIFICADO.csv'), (5, ROOT/'analysis/ubi/reconstructed/vol5-map.csv')):
            summary,diffs=run_one(label,main_path,meta,vol,args.outdir,old_map(old_path)); summaries.append(summary); all_diffs.extend(diffs)
    with (args.outdir/'selection-differences.csv').open('w',newline='',encoding='utf-8') as f:
        fields=['source','vol_id','lnum','old_peb','new_peb','status','reason']; w=csv.DictWriter(f,fieldnames=fields); w.writeheader(); w.writerows(all_diffs)
    (args.outdir/'summary.json').write_text(json.dumps({'summaries':summaries,'selection_differences':len(all_diffs)},indent=2),encoding='utf-8')
    print(json.dumps({'summaries':summaries,'selection_differences':len(all_diffs),'outdir':str(args.outdir)},indent=2))
if __name__=='__main__': main()
