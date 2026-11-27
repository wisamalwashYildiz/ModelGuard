"""Official-split UNSW-NB15 benchmark of the v0.5 margin envelopes.

Requires the original UNSW_NB15_training-set.csv and UNSW_NB15_testing-set.csv
on disk; neither file is supplied with ModelGuard. Training is restricted to
the official training set; evaluation uses the official test set. This is a
numeric-feature logistic-regression baseline, NOT a full UNSW IDS comparison.
"""
from __future__ import annotations
import argparse,csv,json,time
from copy import deepcopy
from pathlib import Path
import numpy as np
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.linear_model import LogisticRegression
from modelguard.margin_envelopes import ambiguous_rows


def run(train_file, test_file, out='results/unsw_real', seed=1701, updates=30):
    try:import pandas as pd
    except ImportError as e:raise RuntimeError('Install real-data extras: pip install -e ".[real,test]"') from e
    out=Path(out);out.mkdir(parents=True,exist_ok=True)
    train_file=Path(train_file);test_file=Path(test_file)
    if not train_file.is_file() or not test_file.is_file():
        raise FileNotFoundError('Supply both original UNSW-NB15 training and testing CSV files')
    train=pd.read_csv(train_file, low_memory=False)
    test=pd.read_csv(test_file, low_memory=False)
    if not ('label' in train and 'label' in test):raise ValueError('Both files require label column')
    if train_file.resolve()==test_file.resolve():raise ValueError('Train and test must be separate files')
    excluded={'id','label','attack_cat','proto','service','state'}
    columns=[c for c in train.columns if c not in excluded and c in test.columns
             and pd.api.types.is_numeric_dtype(train[c]) and pd.api.types.is_numeric_dtype(test[c])]
    if not columns:raise ValueError('No common numeric features')
    tr=train[columns].apply(pd.to_numeric, errors='coerce').replace([np.inf,-np.inf],np.nan)
    te=test[columns].apply(pd.to_numeric, errors='coerce').replace([np.inf,-np.inf],np.nan)
    med=tr.median().fillna(0.0)
    x_train=tr.fillna(med).to_numpy(dtype=np.float64)
    x_test=te.fillna(med).to_numpy(dtype=np.float64)
    y_train=pd.to_numeric(train.label,errors='raise').to_numpy(dtype=np.int8)
    y_test=pd.to_numeric(test.label,errors='raise').to_numpy(dtype=np.int8)
    if not np.all(np.isin(y_train,[0,1])) or not np.all(np.isin(y_test,[0,1])):
        raise ValueError('Binary label column expected')
    if len(np.unique(y_train))!=2 or len(np.unique(y_test))!=2:
        raise ValueError('Both classes required in each official split')
    model=Pipeline([('scale',StandardScaler()),('clf',LogisticRegression(max_iter=350,random_state=seed))])
    model.fit(x_train,y_train)
    z=model.named_steps['scale'].transform(x_test)
    clf=model.named_steps['clf']
    old_logits=z@clf.coef_[0]+float(clf.intercept_[0])
    rng=np.random.default_rng(seed+41)
    methods={'global':0,'partial_4':min(4,z.shape[1]),'partial_8':min(8,z.shape[1])}
    rows=[]
    for i in range(updates):
        intensity=('tiny','moderate','large')[i%3]
        amp={'tiny':.00001,'moderate':.02,'large':.3}[intensity]
        newer=deepcopy(model);newclf=newer.named_steps['clf']
        newclf.coef_ += rng.normal(size=newclf.coef_.shape)*amp
        newclf.intercept_ +=rng.normal(size=newclf.intercept_.shape)*amp
        dw=newclf.coef_[0]-clf.coef_[0];db=float(newclf.intercept_[0]-clf.intercept_[0])
        tic=time.perf_counter();full=(newer.predict_proba(x_test)[:,1]>=.5)
        full_ms=(time.perf_counter()-tic)*1000
        rows.append({'update':i,'intensity':intensity,'method':'full','rescored':len(x_test),
                     'errors':0,'elapsed_ms':full_ms})
        for method,k in methods.items():
            tic=time.perf_counter()
            ambiguous,labels,_=ambiguous_rows(old_logits,z,dw,db,.5,top_k=k)
            num=int(ambiguous.sum())
            if num:labels[ambiguous]=newer.predict_proba(x_test[ambiguous])[:,1]>=.5
            dt=(time.perf_counter()-tic)*1000
            rows.append({'update':i,'intensity':intensity,'method':method,'rescored':num,
                         'errors':int(np.count_nonzero(labels!=full)),'elapsed_ms':dt})
    with (out/'real_margin_updates.csv').open('w',newline='',encoding='utf-8') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
    summary={'dataset':'UNSW-NB15 original public train/test CSV split',
       'train_rows':len(train),'test_rows':len(test),'numeric_features':len(columns),
       'feature_names':columns,'training_classes':np.bincount(y_train,minlength=2).tolist(),
       'testing_classes':np.bincount(y_test,minlength=2).tolist(),
       'updates':updates,'model':'StandardScaler + LogisticRegression trained on numeric-only features',
       'methods':{name:{'rescored_rows':int(sum(r['rescored'] for r in rows if r['method']==name)),
                        'errors_vs_full':int(sum(r['errors'] for r in rows if r['method']==name)),
                        'total_elapsed_ms':round(sum(r['elapsed_ms'] for r in rows if r['method']==name),2)}
                  for name in ['global','partial_4','partial_8','full']},
       'limitations':['numeric-only feature subset','no unseen-traffic guarantee',
                      'updates generated by controlled coefficient perturbations',
                      'no comparison to IVAN or Olive','not a novel theorem']}
    (out/'real_margin_summary.json').write_text(json.dumps(summary,indent=2),encoding='utf-8')
    return summary

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--train',required=True);p.add_argument('--test',required=True)
    p.add_argument('--output',default='results/unsw_real');p.add_argument('--updates',type=int,default=30)
    a=p.parse_args();print(json.dumps(run(a.train,a.test,a.output,updates=a.updates),indent=2))
