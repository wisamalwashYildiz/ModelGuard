"""Conditional source-equivalence certificates for pinned-upstream release variants.

The baseline is the REPAIRED reference, not the upstream vulnerable original.
Certificates support evidence reuse only for the restricted source-equivalence case.
Use the HTTP release gate independently to FIND violations in noncertified variants.
"""
from __future__ import annotations
import argparse
import csv
import json
from pathlib import Path
from experiments.upstream_api_contract import obtain_upstream, COMMIT, REPOSITORY
from experiments.upstream_release_gate import release_sources
from modelguard.source_certificate import certificate


def run(source_dir='upstream/network-anomaly-detector-pinned', output='results/source_certificate',offline=False):
    root=Path(source_dir); hashes=obtain_upstream(root,offline)
    variants=release_sources(root)
    reference=variants['hardened']
    results=[]
    for name,files in variants.items():
        verdict=certificate(reference,files)
        results.append({'release':name,**verdict})
    path=Path(output);path.mkdir(parents=True,exist_ok=True)
    summary={'repository':REPOSITORY,'commit':COMMIT,'verified_original_git_blobs':hashes,
        'approved_reference':'hardened','total':len(results),
        'certified_relative':sum(r['status']=='CERTIFIED_RELATIVE' for r in results),
        'review_required':sum(r['status']=='REVIEW_REQUIRED' for r in results),
        'records':results,
        'limitations':['Relative syntactic certificate, not a proof of correct reference policy',
        'One fixed set of upstream Python modules and approved metadata exception',
        'Frozen model, dependencies, Python version, environment, and configuration required',
        'No universal security statement from finite HTTP testing',
        'Review-required does not imply exploitable or unsafe',
        'No original algorithm or Q1 claim established']}
    (path/'source_certificate_summary.json').write_text(json.dumps(summary,indent=2),encoding='utf-8')
    with (path/'source_certificate_releases.csv').open('w',newline='',encoding='utf-8') as f:
        writer=csv.DictWriter(f,fieldnames=['release','status','reason','baseline_source_digest','candidate_source_digest','unresolved_files'])
        writer.writeheader()
        for r in results:writer.writerow({k:';'.join(r[k]) if k=='unresolved_files' and k in r else r.get(k,'') for k in writer.fieldnames})
    return {k:v for k,v in summary.items() if k!='records'}|{'statuses':{r['release']:r['status'] for r in results}}

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--source-dir',default='upstream/network-anomaly-detector-pinned');p.add_argument('--output',default='results/source_certificate');p.add_argument('--offline',action='store_true'); a=p.parse_args();print(json.dumps(run(a.source_dir,a.output,a.offline),indent=2))
