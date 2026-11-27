"""Optional *real* UNSW-NB15 experiment. No datasets are bundled.

Expected labeled CSV has 'label' and standard UNSW-NB15 feature columns.
No auto-download, no label leakage from 'attack_cat' or 'id'.
"""
from pathlib import Path
import json,sys
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import OneHotEncoder,StandardScaler
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.linear_model import LogisticRegression
from modelguard.contracts import Deployment,SecurityContract
from modelguard.ids_adapter import save_trusted_model
from modelguard.verifier import make_evidence,evaluate_evidence,verify_update


def run(csv_file: str,output='results/unsw_real',max_rows=100000):
    out=Path(output);out.mkdir(parents=True,exist_ok=True)
    d=pd.read_csv(csv_file,nrows=max_rows,low_memory=False)
    if 'label' not in d or len(d)<400:raise ValueError('requires labeled UNSW-NB15 CSV with >=400 rows')
    y=pd.to_numeric(d['label'],errors='coerce')
    keep=y.isin([0,1]);d=d.loc[keep].copy();y=y.loc[keep].astype(int)
    if y.nunique()!=2:raise ValueError('both classes required')
    x=d.drop(columns=[c for c in ('label','attack_cat','id') if c in d.columns])
    categorical=[c for c in x.columns if not pd.api.types.is_numeric_dtype(x[c])]
    numeric=[c for c in x.columns if c not in categorical]
    # No mixing or imputation of targets; all preprocessing learned on train only.
    prep=ColumnTransformer([
      ('num',Pipeline([('impute',SimpleImputer(strategy='median')),('scale',StandardScaler())]),numeric),
      ('cat',Pipeline([('impute',SimpleImputer(strategy='most_frequent')),
                      ('encode',OneHotEncoder(handle_unknown='ignore'))]),categorical)])
    model=Pipeline([('prep',prep),('classifier',LogisticRegression(max_iter=500))])
    Xtr,Xte,ytr,yte=train_test_split(x,y,test_size=.3,stratify=y,random_state=1701)
    model.fit(Xtr,ytr)
    artifact=save_trusted_model(model,out/'trusted_unsw_model.joblib')
    # convert evaluated reference anchors to a stable numeric representation;
    # the scoring callable explicitly reconstitutes column labels in the original order.
    feature_order=tuple(x.columns)
    anchor=Xte.to_numpy(dtype=object)
    def scorer(a):return model.predict_proba(pd.DataFrame(a,columns=feature_order))[:,1]
    dep=Deployment(.5,feature_order=feature_order,preprocess_tag='unsw-fit-1701')
    contract=SecurityContract(min_attack_recall=.75,max_false_positive_rate=.30,min_attack_cases=100,min_benign_cases=100)
    # object array is not byte-stable; use stable categorical encoding as Unicode bytes
    # solely for anchor identity, never as model input.
    import hashlib
    from modelguard.verifier import Evidence,dependencies_fingerprint
    anchor_id=hashlib.sha256(pd.util.hash_pandas_object(Xte, index=True).values.tobytes()+yte.to_numpy(dtype=np.int8).tobytes()).hexdigest()
    scores=scorer(anchor)
    ev=Evidence(artifact,anchor_id,dependencies_fingerprint(dep),
                tuple(sorted(map(float,scores[yte.to_numpy()==0]))),
                tuple(sorted(map(float,scores[yte.to_numpy()==1]))))
    rows=[]
    for t in np.linspace(.01,.99,99):
        z=evaluate_evidence(ev,float(t),contract)
        rows.append({'threshold':round(float(t),3),**z})
    (out/'threshold_curve.json').write_text(json.dumps(rows,indent=2))
    summary={'source_csv':str(Path(csv_file).resolve()),'rows':len(d),'train_rows':len(Xtr),'anchor_rows':len(Xte),
             'features':len(feature_order),'classes':{'normal':int(sum(yte==0)),'attack':int(sum(yte==1))},
             'safe_thresholds_on_anchor':[r['threshold'] for r in rows if r['verdict']=='ACCEPT'],
             'artifact_sha256':artifact,'scope':'fixed held-out labeled anchor only',
             'security_warning':'Do not unpickle untrusted model artifacts.'}
    (out/'summary.json').write_text(json.dumps(summary,indent=2))
    return summary
if __name__=='__main__':
    if len(sys.argv)<2:raise SystemExit('Usage: python -m experiments.unsw_nb15 PATH_TO_REAL_UNSW_CSV [output_dir]')
    print(json.dumps(run(sys.argv[1],sys.argv[2] if len(sys.argv)>2 else 'results/unsw_real'),indent=2))
