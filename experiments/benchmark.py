"""Deterministic security-contract update benchmark; only built-in, sklearn, numpy."""
import csv, json, os, sys, time
from dataclasses import replace
from pathlib import Path
import numpy as np
from modelguard.contracts import Deployment, SecurityContract
from modelguard.ids_adapter import FEATURES,create_local_ids,save_trusted_model,score
from modelguard.verifier import make_evidence,verify_update,evaluate_evidence,dependencies_fingerprint


def run(out_dir='results',seed=1701,updates=240):
    out=Path(out_dir);out.mkdir(parents=True,exist_ok=True)
    model,x,y=create_local_ids(seed=seed)
    artifact_hash=save_trusted_model(model,out/'trusted_demo_model.joblib')
    contract=SecurityContract(min_attack_recall=.80,max_false_positive_rate=.30,min_attack_cases=100,min_benign_cases=100)
    base=Deployment(.5,feature_order=FEATURES)
    evidence=make_evidence(artifact_hash,x,y,base,lambda q:score(model,q))
    rng=np.random.default_rng(seed+9)
    rows=[]; errors=0
    # Deliberately compare against full scoring ground truth, including attack metadata.
    for k in range(updates):
        kind=['threshold','metadata','preprocess','feature_order','threshold_invalid','disabled'][k%6]
        dep=base
        if kind=='threshold': dep=replace(base,threshold=float(rng.uniform(.1,.95)))
        elif kind=='metadata': dep=replace(base,threshold=float(rng.uniform(.1,.95)))
        elif kind=='preprocess': dep=replace(base,preprocess_tag='altered')
        elif kind=='feature_order': dep=replace(base,feature_order=tuple(reversed(FEATURES)))
        elif kind=='threshold_invalid': dep=replace(base,threshold=float('nan'))
        elif kind=='disabled': dep=replace(base,enabled=False)
        # Our verification adapter for altered preprocessing/feature order executes
        # the respective actual effective transform (not merely a metadata label).
        def changed_score(q):
            if kind=='preprocess':return score(model,np.asarray(q)*1.15+0.25)
            if kind=='feature_order':return score(model,np.asarray(q)[:,::-1])
            return score(model,q)
        t0=time.perf_counter()
        actual=verify_update(evidence,old_artifact_sha=artifact_hash,new_artifact_sha=artifact_hash,
            anchor_x=x,anchor_y=y,new_deployment=dep,contract=contract,fresh_score_fn=changed_score)
        elapsed=time.perf_counter()-t0
        # Independent full-rescoring reference for valid configuration.
        try:
            dep.validate()
            fresh=make_evidence(artifact_hash,x,y,dep,changed_score)
            ref=evaluate_evidence(fresh,dep.threshold,contract)
        except ValueError:
            ref={'verdict':'REJECT'}
        agree=actual['verdict']==ref['verdict']
        errors+=not agree
        rows.append({'id':k,'update_kind':kind,'verdict':actual['verdict'],'oracle':ref['verdict'],
                     'agree':agree,'path':actual['path'],'scored_rows':actual['scored_rows'],
                     'seconds':round(elapsed,7)})
    with (out/'updates.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
    paths={k:sum(r['path']==k for r in rows) for k in sorted({r['path'] for r in rows})}
    summary={'seed':seed,'updates':updates,'anchor_cases':len(x),'label_counts':{'normal':int(sum(y==0)),'attack':int(sum(y==1))},
       'errors_vs_full_oracle':int(errors),'paths':paths,'scored_rows':int(sum(r['scored_rows'] for r in rows)),
       'full_reference_rows_if_valid_config':int(sum(r['path']!='config_rejected' for r in rows)*len(y)),
       'accepted':sum(r['verdict']=='ACCEPT' for r in rows),
       'limitations':['synthetic classifier data','fixed anchor set only','no real UNSW-NB15 traffic','no comparison to IVAN/Olive runtime',
                      'artifact behavior binding assumes trusted local deployment code']}
    (out/'summary.json').write_text(json.dumps(summary,indent=2))
    return summary

if __name__=='__main__':
    print(json.dumps(run(sys.argv[1] if len(sys.argv)>1 else 'results'),indent=2))
