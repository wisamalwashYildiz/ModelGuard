"""Semantically nontrivial, restricted source certificates for pinned IDS code."""
from __future__ import annotations
import argparse,csv,json
from pathlib import Path
from experiments.upstream_api_contract import obtain_upstream,COMMIT,REPOSITORY
from experiments.upstream_release_gate import release_sources,mutate_file
from modelguard.semantic_certificate import semantic_certificate
from modelguard.source_certificate import certificate

BASE_EXPR='prediction = int(attack_probability >= self.threshold)'
BASE_LABEL='"prediction_label": "attack" if prediction == 1 else "normal",'

def semantic_variants(root):
    base=release_sources(root)
    h=base['hardened']
    base['equivalent_ternary']=mutate_file(h,'app/inference.py',BASE_EXPR,
        'prediction = 1 if attack_probability >= self.threshold else 0')
    base['equivalent_complement']=mutate_file(h,'app/inference.py',BASE_EXPR,
        'prediction = int(not (attack_probability < self.threshold))')
    base['equivalent_complement']=mutate_file(base['equivalent_complement'],'app/inference.py',BASE_LABEL,
        '"prediction_label": "normal" if prediction == 0 else "attack",')
    base['equivalent_boundary']=mutate_file(h,'app/inference.py',BASE_EXPR,
        'prediction = int((attack_probability > self.threshold) or (attack_probability == self.threshold))')
    base['strict_greater_bug']=mutate_file(h,'app/inference.py',BASE_EXPR,
        'prediction = int(attack_probability > self.threshold)')
    return base

def run(source_dir='upstream/network-anomaly-detector-pinned',output='results/semantic_certificate',offline=False):
    root=Path(source_dir);hashes=obtain_upstream(root,offline)
    variants=semantic_variants(root);reference=variants['hardened'];records=[]
    for name,files in variants.items():
        syntactic=certificate(reference,files)
        semantic=semantic_certificate(reference,files)
        records.append({'release':name,'syntactic_status':syntactic['status'],**semantic})
    path=Path(output);path.mkdir(parents=True,exist_ok=True)
    summary={'repository':REPOSITORY,'commit':COMMIT,'source_blobs':hashes,
             'variants':len(records), 'semantic_certified':sum(r['status']=='CERTIFIED_SEMANTIC_RELATIVE' for r in records),
             'semantic_counterexamples':sum(r['status']=='COUNTEREXAMPLE' for r in records),
             'review_required':sum(r['status']=='REVIEW_REQUIRED' for r in records),
             'syntactic_certified':sum(r['syntactic_status']=='CERTIFIED_RELATIVE' for r in records),
             'results':records,
             'limitations':['Only two pure prediction/label expressions may differ',
              'Reference approval not proved; all other application code and dependencies sealed',
              'No NaN/infinite scores; no numeric threshold validation changes permitted',
              'Finite three-way comparison abstraction is complete only for allowlisted syntax',
              'Not a new mathematical theorem or demonstration of originality',
              'No direct published state-of-the-art verifier comparison']}
    (path/'semantic_certificate_summary.json').write_text(json.dumps(summary,indent=2),encoding='utf-8')
    with (path/'semantic_certificate_releases.csv').open('w',newline='',encoding='utf-8') as f:
        writer=csv.DictWriter(f,fieldnames=['release','status','reason','syntactic_status','witness'])
        writer.writeheader()
        for r in records:writer.writerow({k:json.dumps(r[k],sort_keys=True) if k=='witness' and k in r else r.get(k,'') for k in writer.fieldnames})
    return {k:v for k,v in summary.items() if k!='results'}|{'statuses':{r['release']:r['status'] for r in records}}

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--source-dir',default='upstream/network-anomaly-detector-pinned');p.add_argument('--output',default='results/semantic_certificate');p.add_argument('--offline',action='store_true');a=p.parse_args()
    print(json.dumps(run(a.source_dir,a.output,a.offline),indent=2))
