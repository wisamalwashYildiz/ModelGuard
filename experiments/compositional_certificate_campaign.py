"""Pinned-upstream compositional source-certificate campaign, frozen literature."""
from __future__ import annotations
import argparse,csv,json
from pathlib import Path
from experiments.upstream_api_contract import obtain_upstream,COMMIT,REPOSITORY
from experiments.semantic_certificate_campaign import semantic_variants
from experiments.upstream_release_gate import mutate_file
from modelguard.compositional_certificate import compositional_certificate
from modelguard.semantic_certificate import semantic_certificate
from modelguard.source_certificate import certificate

BASE='features = payload.model_dump()'

def compositional_variants(root):
    variants=semantic_variants(root)
    h=variants['hardened']
    variants['feature_dict_unpack']=mutate_file(h,'app/inference.py',BASE,
                 'features = {**payload.model_dump()}')
    variants['feature_dict_copy']=mutate_file(h,'app/inference.py',BASE,
                 'features = payload.model_dump().copy()')
    variants['feature_and_decision_rewrite']=mutate_file(
        variants['feature_dict_unpack'],'app/inference.py',
        'prediction = int(attack_probability >= self.threshold)',
        'prediction = 1 if attack_probability >= self.threshold else 0')
    variants['feature_and_boundary_bug']=mutate_file(
        variants['feature_dict_copy'],'app/inference.py',
        'prediction = int(attack_probability >= self.threshold)',
        'prediction = int(attack_probability > self.threshold)')
    variants['feature_wrong_key']=mutate_file(h,'app/inference.py',BASE,
        'features = payload.model_dump()\n        features["sbytes"] = features["dbytes"]')
    variants['feature_substitute_value']=mutate_file(h,'app/inference.py',BASE,
        'features = {"sbytes": 0, **payload.model_dump()}')
    return variants


def run(source_dir='upstream/network-anomaly-detector-pinned',output='results/compositional_certificate',offline=False):
    root=Path(source_dir);hashes=obtain_upstream(root,offline)
    variants=compositional_variants(root);ref=variants['hardened']
    records=[]
    for name,files in variants.items():
        r=compositional_certificate(ref,files)
        records.append({'release':name,'syntactic':certificate(ref,files)['status'],
                        'semantic':semantic_certificate(ref,files)['status'],**r})
    path=Path(output);path.mkdir(parents=True,exist_ok=True)
    summary={'repository':REPOSITORY,'commit':COMMIT,'source_blobs':hashes,
         'variants':len(records),'compositional_certified':sum(x['status']=='CERTIFIED_COMPOSITIONAL_RELATIVE' for x in records),
         'semantic_certified':sum(x['semantic']=='CERTIFIED_SEMANTIC_RELATIVE' for x in records),
         'syntactic_certified':sum(x['syntactic']=='CERTIFIED_RELATIVE' for x in records),
         'counterexamples':sum(x['status']=='COUNTEREXAMPLE' for x in records),
         'review_required':sum(x['status']=='REVIEW_REQUIRED' for x in records),
         'results':records,
         'limitations':['Research-authored release changes; not real upstream commit history',
              'Feature rewrites assume model_dump returns a plain dict and preserved model input values',
              'No guarantee for allocation failure, object identity observation, reflection, or monkey patching',
              'Threshold validation, HTTP routing, errors, model call, and schema remain sealed',
              'Finite-real score orderings only; no nonfinite score guarantee',
              'No evidence this approach is original relative to all existing research',
              'No new literature included: frozen review policy']}
    (path/'compositional_certificate_summary.json').write_text(json.dumps(summary,indent=2),encoding='utf-8')
    with (path/'compositional_certificate_releases.csv').open('w',encoding='utf-8',newline='') as f:
        w=csv.DictWriter(f,fieldnames=['release','status','reason','syntactic','semantic','feature_candidate','witness']);w.writeheader()
        for r in records:w.writerow({k:(json.dumps(r[k],sort_keys=True) if k=='witness' and k in r else r.get(k,'')) for k in w.fieldnames})
    return {k:v for k,v in summary.items() if k!='results'}|{'statuses':{r['release']:r['status'] for r in records}}

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--source-dir',default='upstream/network-anomaly-detector-pinned');p.add_argument('--output',default='results/compositional_certificate');p.add_argument('--offline',action='store_true');a=p.parse_args()
    print(json.dumps(run(a.source_dir,a.output,a.offline),indent=2))
