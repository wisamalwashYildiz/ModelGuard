"""Offline, fail-closed audit of the 20-variant ModelGuard source certificate campaign.

Reconstructs all researcher-authored variants from Git-blob-verified source;
recomputes all three checker outcomes; cross-checks recorded outcomes and
validates expression-level witness coordinates against the checker signatures.
No modified application code or HTTP endpoint is executed by this audit.
"""
from __future__ import annotations
import argparse
from collections import Counter
import csv
import json
from pathlib import Path

from experiments.upstream_api_contract import obtain_upstream, COMMIT, REPOSITORY
from experiments.compositional_certificate_campaign import compositional_variants
from modelguard.compositional_certificate import compositional_certificate, _source_components
from modelguard.semantic_certificate import semantic_certificate
from modelguard.source_certificate import certificate

BASE = Path('results/compositional_certificate')
EXPECTED = {'variants':20, 'syntactic_certified':3, 'semantic_certified':6,
            'compositional_certified':9, 'counterexamples':5, 'review_required':6}
REGIONS = {(0.25,0.75):0, (0.5,0.5):1, (0.75,0.25):2}


def _classification(reason: str, detail: str = '') -> str:
    if reason == 'UNPROVEN_DEPENDENCY_OR_COMPONENT_CHANGE':
        return 'changed_or_unsealed_source_dependency'
    if reason == 'UNSUPPORTED_COMPONENT_SOURCE':
        return 'unsupported_feature_or_decision_grammar'
    if reason == 'FILE_SET_MISMATCH':
        return 'missing_or_unexpected_artifact'
    return 'other_unresolved_' + reason.lower()


def audit(source_dir: str = 'upstream/network-anomaly-detector-pinned',
          prior: str = str(BASE / 'compositional_certificate_summary.json'),
          output: str = 'results/source_certificate_audit_phase2') -> dict:
    root = Path(source_dir)
    hashes = obtain_upstream(root, offline=True)
    variants = compositional_variants(root)
    if 'hardened' not in variants:
        raise AssertionError('Missing hardened reference')
    reference = variants['hardened']
    recorded = json.loads(Path(prior).read_text(encoding='utf-8'))
    old_rows = {x['release']:x for x in recorded['results']}
    if len(old_rows) != len(recorded['results']) or set(old_rows) != set(variants):
        raise AssertionError('Recorded and reconstructed variant IDs do not match')
    if recorded['commit'] != COMMIT or recorded['source_blobs'] != hashes:
        raise AssertionError('Pinned source provenance disagreement')
    _, reference_signature, _ = _source_components(reference['app/inference.py'])
    rows = []
    for name, files in variants.items():
        composite = compositional_certificate(reference, files)
        syntax = certificate(reference, files)
        semantic = semantic_certificate(reference, files)
        stored = old_rows[name]
        for key, fresh in [('status', composite['status']),('reason',composite['reason']),
                           ('syntactic',syntax['status']),('semantic',semantic['status'])]:
            if stored.get(key) != fresh:
                raise AssertionError(f'{name}: stored {key}={stored.get(key)!r} != reconstructed {fresh!r}')
        witness = composite.get('witness')
        if stored.get('witness') != witness:
            raise AssertionError(f'{name}: stored witness differs')
        if witness:
            coordinate=(witness['attack_probability'],witness['threshold'])
            if coordinate not in REGIONS:
                raise AssertionError(f'{name}: witness coordinate outside allowlisted three-way ordering examples')
            idx=REGIONS[coordinate]
            _, candidate_signature, _ = _source_components(files['app/inference.py'])
            left={'prediction':reference_signature[idx][0], 'prediction_label':reference_signature[idx][1]}
            right={'prediction':candidate_signature[idx][0], 'prediction_label':candidate_signature[idx][1]}
            if left != witness['reference'] or right != witness['candidate'] or left == right:
                raise AssertionError(f'{name}: witness not corroborated by decision signature')
        rows.append({'release':name,'syntactic':syntax['status'],'semantic':semantic['status'],
                     'status':composite['status'],'reason':composite['reason'],
                     'unresolved_category':_classification(composite['reason'],composite.get('detail','')) if composite['status']=='REVIEW_REQUIRED' else '',
                     'witness':json.dumps(witness,sort_keys=True) if witness else '',
                     'source_kind':'unchanged_reference' if name=='hardened' else 'researcher_authored_or_pinned_original'})
    counts={'variants':len(rows),
            'syntactic_certified':sum(x['syntactic']=='CERTIFIED_RELATIVE' for x in rows),
            'semantic_certified':sum(x['semantic']=='CERTIFIED_SEMANTIC_RELATIVE' for x in rows),
            'compositional_certified':sum(x['status']=='CERTIFIED_COMPOSITIONAL_RELATIVE' for x in rows),
            'counterexamples':sum(x['status']=='COUNTEREXAMPLE' for x in rows),
            'review_required':sum(x['status']=='REVIEW_REQUIRED' for x in rows)}
    if counts != EXPECTED:
        raise AssertionError(f'Campaign outcome drift: {counts}')
    breakdown=dict(sorted(Counter(x['unresolved_category'] for x in rows if x['unresolved_category']).items()))
    out=Path(output);out.mkdir(parents=True,exist_ok=True)
    report={'repository':REPOSITORY,'commit':COMMIT,'git_blobs_verified':hashes,
            'counts':counts,'certified_modified':counts['compositional_certified']-1,
            'unresolved_by_verifier_reason':breakdown,'rows':rows,
            'limitations':['All variants are reconstructed from one pinned repository with controlled changes.',
                           'Signature witnesses are checked at restricted expression level, not as HTTP reachability.',
                           'The unresolved categories are checker rejection reasons, not diagnosed root causes.',
                           'No full program semantics or environment/production attestation is claimed.']}
    (out/'source_certificate_audit.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    with (out/'source_certificate_matrix.csv').open('w',newline='',encoding='utf-8') as fh:
        wr=csv.DictWriter(fh,fieldnames=list(rows[0]));wr.writeheader();wr.writerows(rows)
    lines=['# Source-certificate campaign audit','',f'Pinned commit: `{COMMIT}`','',
           'Reconstructed all 20 source variants offline, verified source blobs, and matched stored checker outcomes.','',
           '| Metric | Verified |','|---|---:|']
    lines.extend(f'| {key} | {val} |' for key,val in counts.items())
    lines.extend(['',f'Certified changed variants: **{counts["compositional_certified"]-1}** (plus unchanged reference).','',
                  '## Unresolved checker-reason categories',''])
    lines.extend(f'- {key}: {val}' for key,val in breakdown.items())
    lines.extend(['','Witnesses were validated against the restricted three-way decision signature.','',
                  '**Not demonstrated:** HTTP reachability of semantic witnesses; correctness of arbitrary modified Python; classification of all environmental faults.'])
    (out/'source_certificate_audit.md').write_text('\n'.join(lines)+'\n',encoding='utf-8')
    return {k:report[k] for k in ('repository','commit','counts','certified_modified','unresolved_by_verifier_reason')}

if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--source-dir',default='upstream/network-anomaly-detector-pinned')
    p.add_argument('--prior',default=str(BASE/'compositional_certificate_summary.json'))
    p.add_argument('--output',default='results/source_certificate_audit_phase2')
    a=p.parse_args()
    print(json.dumps(audit(a.source_dir,a.prior,a.output),indent=2))
