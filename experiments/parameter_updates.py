"""Reproducible selective-vs-full anchored verification benchmark."""
import json, csv, sys
from pathlib import Path
from copy import deepcopy
import numpy as np
from modelguard.ids_adapter import create_local_ids, FEATURES, score
from modelguard.contracts import Deployment, SecurityContract
from modelguard.parameter_update import create_parameter_evidence, verify_parameter_update


def run(output='results', seed=1701, updates=180):
    folder=Path(output);folder.mkdir(parents=True,exist_ok=True)
    baseline,x,y=create_local_ids(seed=seed)
    deploy=Deployment(.5,feature_order=FEATURES)
    contract=SecurityContract(.8,.3,100,100)
    evidence=create_parameter_evidence(baseline,x,y,deploy,'trusted-baseline-digest')
    rng=np.random.default_rng(seed+41)
    rows=[]
    for i in range(updates):
        updated=deepcopy(baseline)
        intensity=['tiny','moderate','large'][i%3]
        amplitude={'tiny':.00001,'moderate':.02,'large':.3}[intensity]
        c=updated.named_steps['clf']
        c.coef_ += rng.normal(size=c.coef_.shape)*amplitude
        c.intercept_ += rng.normal(size=c.intercept_.shape)*amplitude
        outcome=verify_parameter_update(evidence,baseline,updated,x,y,deploy,contract,
            baseline_artifact_sha256='trusted-baseline-digest')
        fresh=score(updated,x)
        expected=np.asarray(fresh>=deploy.threshold)
        full_tp=int(np.sum(expected & (y==1)));full_fp=int(np.sum(expected & (y==0)))
        full_recall=full_tp/int(np.sum(y==1));full_fpr=full_fp/int(np.sum(y==0))
        verdict='ACCEPT' if full_recall>=contract.min_attack_recall-1e-12 and full_fpr<=contract.max_false_positive_rate+1e-12 else 'REJECT'
        agrees=outcome['verdict']==verdict and outcome['tp']==full_tp and outcome['fp']==full_fp
        rows.append({'update':i,'intensity':intensity,'verdict':outcome['verdict'],
            'full_verdict':verdict,'agree':agrees,'rescored_rows':outcome['rescored_rows'],
            'certified_unchanged_rows':outcome['certified_unchanged_rows']})
    with (folder/'parameter_updates.csv').open('w',newline='',encoding='utf-8') as f:
        writer=csv.DictWriter(f,fieldnames=list(rows[0]));writer.writeheader();writer.writerows(rows)
    summary={'seed':seed,'updates':len(rows),'reference_cases':len(x),
        'disagreements':sum(not r['agree'] for r in rows),
        'full_scoring_rows':len(rows)*len(x),'selectively_scored_rows':sum(r['rescored_rows'] for r in rows),
        'per_intensity':{t:{'updates':sum(r['intensity']==t for r in rows),
            'selectively_scored_rows':sum(r['rescored_rows'] for r in rows if r['intensity']==t)}
            for t in ('tiny','moderate','large')},
        'limitations':['synthetic anchor data', 'trusted in-process model instances',
          'fixed StandardScaler and feature order','binary logistic regression only',
          'fixed anchored empirical contract, no real traffic guarantee',
          'standard norm-bound reasoning, no novelty claim']}
    (folder/'parameter_summary.json').write_text(json.dumps(summary,indent=2),encoding='utf-8')
    return summary

if __name__=='__main__': print(json.dumps(run(sys.argv[1] if len(sys.argv)>1 else 'results'),indent=2))
