"""Repeatable experiment contrasting empirical contract with simultaneous IID bounds."""
import json,sys
from pathlib import Path
import numpy as np
from modelguard.verifier import make_evidence
from modelguard.contracts import Deployment, SecurityContract
from modelguard.statistical import audit_threshold,StatisticalContract,safe_threshold_intervals

def run(out_dir='results',seed=1701):
    rng=np.random.default_rng(seed)
    contract=SecurityContract(min_attack_recall=.85,max_false_positive_rate=.15,min_attack_cases=20,min_benign_cases=20)
    scenarios=[]
    for n in (50,200,1000,5000):
        y=np.r_[np.zeros(n,dtype=np.int8),np.ones(n,dtype=np.int8)]
        # Strong but not perfect separation; approximate 2% overlap.
        scores=np.r_[rng.beta(1,12,n),rng.beta(12,1,n)]
        e=make_evidence('trusted-demo-artifact',np.arange(len(y)).reshape(-1,1),y,Deployment(.5),lambda x:scores)
        a=audit_threshold(e,.5,contract,StatisticalContract(.95))
        intervals=safe_threshold_intervals(e,contract,StatisticalContract(.95))
        scenarios.append({'per_class_n':n,**a,'certified_threshold_intervals':intervals})
    out=Path(out_dir);out.mkdir(parents=True,exist_ok=True)
    (out/'statistical_audit.json').write_text(json.dumps({'seed':seed,'scenarios':scenarios},indent=2))
    return {'seed':seed,'scenarios':scenarios}

if __name__=='__main__':print(json.dumps(run(sys.argv[1] if len(sys.argv)>1 else 'results'),indent=2))
