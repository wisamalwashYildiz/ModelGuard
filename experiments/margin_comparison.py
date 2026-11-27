"""Compare full verification, the v0.4 Holder envelope, and partial-sum envelopes.

The baseline is the same trained synthetic IDS used in v0.4. Time measurements
include envelope construction + predictions on ambiguous rows (but not initial
training/evidence creation); operation counts are reported independently.
"""
from __future__ import annotations
import csv,json,sys,time
from copy import deepcopy
from pathlib import Path
import numpy as np
from modelguard.ids_adapter import create_local_ids
from modelguard.margin_envelopes import ambiguous_rows


def run(output='results',seed=1701,updates=180):
    path=Path(output);path.mkdir(parents=True,exist_ok=True)
    model,x,y=create_local_ids(seed=seed)
    scaler=model.named_steps['scale'];clf=model.named_steps['clf'];z=scaler.transform(x)
    old_logits=z@clf.coef_[0]+clf.intercept_[0]
    old_predictions=(model.predict_proba(x)[:,1]>=.5)
    rng=np.random.default_rng(seed+41)
    rows=[]; methods=('global','partial_2','partial_4','partial_8','full')
    for i in range(updates):
        intensity=('tiny','moderate','large')[i%3]
        amp={'tiny':.00001,'moderate':.02,'large':.3}[intensity]
        updated=deepcopy(model)
        c=updated.named_steps['clf'];c.coef_ +=rng.normal(size=c.coef_.shape)*amp
        c.intercept_ +=rng.normal(size=c.intercept_.shape)*amp
        dw=c.coef_[0]-clf.coef_[0];db=float(c.intercept_[0]-clf.intercept_[0])
        tic=time.perf_counter(); truth=updated.predict_proba(x)[:,1]>=.5
        full_time=time.perf_counter()-tic
        for name in methods:
            if name=='full':
                pred=truth;num=len(x); dt=full_time; work=0
            else:
                k={'global':0,'partial_2':2,'partial_4':4,'partial_8':8}[name]
                tic=time.perf_counter()
                ambiguous,certified,stats=ambiguous_rows(old_logits,z,dw,db,.5,top_k=k)
                pred=certified.copy();num=int(ambiguous.sum())
                if num:pred[ambiguous]=updated.predict_proba(x[ambiguous])[:,1]>=.5
                dt=time.perf_counter()-tic;work=stats['evaluated_coordinates']
            rows.append({'update':i,'intensity':intensity,'method':name,'rescored':num,
                         'bound_multiplies':work,'errors':int(np.count_nonzero(pred!=truth)),
                         'elapsed_ms':round(1000*dt,5)})
    with (path/'margin_comparison.csv').open('w',newline='',encoding='utf-8') as f:
        writer=csv.DictWriter(f,fieldnames=list(rows[0]));writer.writeheader();writer.writerows(rows)
    summary={'seed':seed,'updates':updates,'anchor_cases':len(x),'feature_count':z.shape[1],
             'methods':{n:{'rescored_rows':sum(r['rescored'] for r in rows if r['method']==n),
                          'bound_multiplies':sum(r['bound_multiplies'] for r in rows if r['method']==n),
                          'errors_vs_full':sum(r['errors'] for r in rows if r['method']==n),
                          'total_elapsed_ms':round(sum(r['elapsed_ms'] for r in rows if r['method']==n),3)} for n in methods},
             'limitations':['synthetic data','fixed StandardScaler','logistic regression only',
                            'observed runtime depends on hardware and BLAS','not formal comparison with IVAN/Olive',
                            'standard interval bounds; no novelty established']}
    (path/'margin_summary.json').write_text(json.dumps(summary,indent=2),encoding='utf-8')
    return summary

if __name__=='__main__':print(json.dumps(run(sys.argv[1] if len(sys.argv)>1 else 'results'),indent=2))
