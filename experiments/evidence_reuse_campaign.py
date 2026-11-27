"""Offline/pinned upstream evidence dependency invalidation campaign."""
from __future__ import annotations
import argparse,csv,json
from pathlib import Path
from experiments.upstream_api_contract import obtain_upstream,COMMIT,REPOSITORY
from experiments.compositional_certificate_campaign import compositional_variants
from modelguard.evidence_reuse import (OBLIGATIONS,seal_approved_evidence,assess_reuse)

CONTEXT={
 'model_artifact':'sha256:reference-approved-model-v1',
 'runtime':'python-3.12-pydantic-2-locked',
 'feature_schema':'sha256:approved-schema-v1',
 'threshold':'sha256:validated-threshold-config-v1',
 'http_policy':'sha256:approved-response-policy-v1',
 'error_policy':'sha256:fail-closed-v1',
 'reference_set':'sha256:fixed-audit-set-v1',
 'label_policy':'sha256:correct-label-interpretation-v1',
}

def run(source_dir='upstream/network-anomaly-detector-pinned',output='results/evidence_reuse',offline=False):
    root=Path(source_dir)
    upstream=obtain_upstream(root,offline)
    variants=compositional_variants(root)
    baseline=variants['hardened']
    # Illustrative *prior* approvals. This is not a proof they are justified.
    approved=seal_approved_evidence(baseline,CONTEXT,{k:True for k in OBLIGATIONS})
    cases=[(name,files,dict(CONTEXT)) for name,files in variants.items()]
    for name,overrides in [
        ('feature_rewrite_new_model',{'model_artifact':'sha256:updated-model'}),
        ('feature_rewrite_new_schema',{'feature_schema':'sha256:updated-schema'}),
        ('feature_rewrite_threshold_change',{'threshold':'sha256:updated-threshold'}),
        ('decision_rewrite_new_http_policy',{'http_policy':'sha256:updated-http'}),
        ('decision_rewrite_new_error_policy',{'error_policy':'sha256:updated-error'}),
        ('decision_rewrite_new_reference_set',{'reference_set':'sha256:updated-audit-set'}),
        ('decision_rewrite_new_runtime',{'runtime':'python-runtime-different'}),
        ('decision_rewrite_new_labels',{'label_policy':'sha256:updated-labels'}),
        ('coordinated_multiple_dependency_change',{
            'model_artifact':'sha256:updated-model','threshold':'sha256:updated-threshold',
            'reference_set':'sha256:updated-audit-set'}),
    ]:
        variant=variants['feature_and_decision_rewrite']
        changed=dict(CONTEXT);changed.update(overrides)
        cases.append((name,variant,changed))
    records=[]
    for name,files,ctx in cases:
        report=assess_reuse(baseline,files,CONTEXT,ctx,approved)
        records.append({'release':name,**report})
    folder=Path(output);folder.mkdir(parents=True,exist_ok=True)
    summary={'repository':REPOSITORY,'commit':COMMIT,'source_blobs':upstream,
        'cases':len(records),'obligations_per_case':len(OBLIGATIONS),
        'reused_evidence_claims':sum(r['reused'] for r in records),
        'invalidated_evidence_claims':sum(r['invalidated'] for r in records),
        'review_required_evidence_claims':sum(r['review_required'] for r in records),
        'records':records,
        'limitations':['Every claimed reference approval in this campaign is illustrative, not measured',
           'All software mutations are researcher-authored, not real release history',
           'Dependency identities are supplied as fixture values, not checked from an actual deployment',
           'Hash-based invalidation and conditional reuse are standard principles; originality unproven',
           'Frozen prior literature; no new references introduced']}
    (folder/'evidence_reuse_summary.json').write_text(json.dumps(summary,indent=2),encoding='utf-8')
    with (folder/'evidence_reuse_cases.csv').open('w',newline='',encoding='utf-8') as f:
        w=csv.writer(f);w.writerow(['release','source_proof','reused','invalidated','review_required','details'])
        for r in records:w.writerow([r['release'],r['source_proof'],r['reused'],r['invalidated'],r['review_required'],json.dumps(r['obligations'],sort_keys=True)])
    return {'cases':summary['cases'],'obligations_per_case':summary['obligations_per_case'],
        'reused_evidence_claims':summary['reused_evidence_claims'],
        'invalidated_evidence_claims':summary['invalidated_evidence_claims'],
        'review_required_evidence_claims':summary['review_required_evidence_claims'],
        'cases_overview':{r['release']:{'source':r['source_proof'],'reused':r['reused'],
                          'invalidated':r['invalidated'],'review':r['review_required']} for r in records}}

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--source-dir',default='upstream/network-anomaly-detector-pinned');p.add_argument('--output',default='results/evidence_reuse');p.add_argument('--offline',action='store_true')
    a=p.parse_args();print(json.dumps(run(a.source_dir,a.output,a.offline),indent=2))
