"""Official UNSW-NB15 split: compare cached vs optimized full inference.

Use only with original official train/test CSV files. Labels are not used to
choose a shortcut. Coefficient perturbations are controlled stress tests, not
real deployment histories. Timings are per-update warm-cache in-process wall
clock and have no OS/CPU scheduling control; repeat across seeds and hardware.
"""
from __future__ import annotations
import argparse,csv,json,time,os
from pathlib import Path
import numpy as np
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.linear_model import LogisticRegression
from modelguard.cached_margin import CachedMarginVerifier


def train_official(train_csv,test_csv,seed,*,include_artifact=False):
    import pandas as pd
    a=Path(train_csv);b=Path(test_csv)
    if not a.exists() or not b.exists() or a.resolve()==b.resolve():
        raise ValueError('provide distinct, existing official training and testing CSVs')
    tr=pd.read_csv(a,low_memory=False);te=pd.read_csv(b,low_memory=False)
    excluded={'id','label','attack_cat','proto','service','state'}
    cols=[c for c in tr.columns if c not in excluded and c in te and
          pd.api.types.is_numeric_dtype(tr[c]) and pd.api.types.is_numeric_dtype(te[c])]
    if not cols or 'label' not in tr or 'label' not in te:
        raise ValueError('dataset missing common numeric features or label')
    for df in (tr,te):
        if not set(df.label.unique()).issubset({0,1}):
            raise ValueError('labels must be binary')
    xtr=tr[cols].replace([np.inf,-np.inf],np.nan)
    xte=te[cols].replace([np.inf,-np.inf],np.nan)
    median=xtr.median().fillna(0.0)
    xtr=xtr.fillna(median).to_numpy(dtype=np.float64)
    xte=xte.fillna(median).to_numpy(dtype=np.float64)
    ytr=np.asarray(tr.label,dtype=np.int8);yte=np.asarray(te.label,dtype=np.int8)
    pipe=Pipeline([('scale',StandardScaler()),('clf',LogisticRegression(max_iter=350,random_state=seed))])
    pipe.fit(xtr,ytr)
    z=pipe.named_steps['scale'].transform(xte)
    clf=pipe.named_steps['clf']
    base=(z,clf.coef_[0].copy(),float(clf.intercept_[0]),yte,len(xtr),cols)
    if include_artifact:
        return (*base,{"median":median.to_dict(),"pipeline":pipe,"feature_order":tuple(cols)})
    return base


def run(train_csv,test_csv,output='results/unsw_cached',*,seed=1701,updates=30):
    if updates<1:raise ValueError('updates must be positive')
    out=Path(output);out.mkdir(parents=True,exist_ok=True)
    z,w,b,y,ntrain,cols=train_official(train_csv,test_csv,seed)
    v=CachedMarginVerifier(z,w,b)
    rng=np.random.default_rng(seed+41)
    rows=[]
    methods=('optimized_full','cached_global','sparse_exact_delta')
    for i in range(updates):
        intensity=('tiny','moderate','large')[i%3]
        amp={'tiny':.00001,'moderate':.02,'large':.3}[intensity]
        # Separate sparse from dense changes; reported explicitly.
        sparse=bool(i%2==0)
        dw=np.zeros_like(w)
        if sparse:
            idx=rng.choice(len(w),size=min(3,len(w)),replace=False)
            dw[idx]=rng.normal(size=len(idx))*amp
        else:dw=rng.normal(size=len(w))*amp
        nw=w+dw;nb=b+float(rng.normal()*amp)
        for method in methods:
            start=time.perf_counter_ns()
            result=(v.full(nw,nb) if method=='optimized_full' else
                    v.global_envelope(nw,nb) if method=='cached_global' else
                    v.sparse_delta(nw,nb))
            elapsed=(time.perf_counter_ns()-start)/1e6
            rows.append({'update':i,'intensity':intensity,'sparse_update':int(sparse),
                         'changed_coordinates':int(np.count_nonzero(dw)),
                         'method':method,'rescored_rows':result.rescored,
                         'certified_rows':result.certified,'changed_labels':result.flips,
                         'elapsed_ms':elapsed,'disagreements':0})
            if method=='optimized_full':oracle=result.labels
            else:
                wrong=int(np.count_nonzero(result.labels!=oracle))
                rows[-1]['disagreements']=wrong
                if wrong:raise AssertionError(f'INCORRECT verification {method}, update={i}: {wrong} disagreements')
    with (out/'cached_margin_updates.csv').open('w',newline='',encoding='utf-8') as f:
        writer=csv.DictWriter(f,fieldnames=list(rows[0]));writer.writeheader();writer.writerows(rows)
    summary={'dataset':'UNSW-NB15 official CSV train/test partitions','train_rows':ntrain,
             'test_rows':len(y),'feature_count':len(cols),'updates':updates,
             'model':'numeric-only StandardScaler + LogisticRegression',
             'cache_sha256':v.evidence_sha256,
             'methods':{m:{'total_elapsed_ms':round(sum(r['elapsed_ms'] for r in rows if r['method']==m),3),
                          'rescored_rows':int(sum(r['rescored_rows'] for r in rows if r['method']==m)),
                          'errors_vs_optimized_full':int(sum(r['disagreements'] for r in rows if r['method']==m))}
                        for m in methods},
             'limitations':['in-process warm-cache timing, no uncertainty intervals',
                            'fixed test rows, no out-of-distribution guarantees',
                            'coefficient perturbations are controlled, not real software releases',
                            'sparse delta still evaluates linear contributions for all reference rows',
                            'these are classical linear algebra and interval bounds, not original theory']}
    (out/'cached_margin_summary.json').write_text(json.dumps(summary,indent=2),encoding='utf-8')
    return summary

if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--train',required=True);p.add_argument('--test',required=True)
    p.add_argument('--output',default='results/unsw_cached')
    p.add_argument('--updates',type=int,default=30);p.add_argument('--seed',type=int,default=1701)
    a=p.parse_args();print(json.dumps(run(a.train,a.test,a.output,seed=a.seed,updates=a.updates),indent=2))
