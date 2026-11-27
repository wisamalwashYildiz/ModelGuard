"""Audit-size vs release-search-size stress test on illustrative synthetic scores.

This is a risk-bound stress test, NOT an end-to-end IDS or novelty benchmark.
"""
import json,sys
from pathlib import Path
import numpy as np
from modelguard.contracts import Deployment,SecurityContract
from modelguard.verifier import make_evidence
from modelguard.statistical import StatisticalContract,audit_threshold,dkw_epsilon


def run(out_dir='results', seed=1701):
    rng=np.random.default_rng(seed)
    n=200
    x=np.arange(n*2).reshape(-1,1)
    y=np.r_[np.zeros(n,dtype=np.int8),np.ones(n,dtype=np.int8)]
    scores=np.r_[rng.beta(1,18,n),rng.beta(18,1,n)]
    ev=make_evidence('demonstration-artifact-only',x,y,Deployment(.5),lambda _:scores)
    contract=SecurityContract(min_attack_recall=.85,max_false_positive_rate=.15,min_attack_cases=20,min_benign_cases=20)
    rows=[]
    for m in (1,2,10,100,1000,10000):
        audit=audit_threshold(ev,.5,contract,StatisticalContract(.95,m))
        rows.append({'predeclared_candidate_count':m,'epsilon_benign':audit['epsilon_benign'],
                     'epsilon_attack':audit['epsilon_attack'],
                     'lower_attack_recall':audit['lower_attack_recall'],
                     'upper_false_positive_rate':audit['upper_false_positive_rate'],
                     'verdict':audit['audit_verdict']})
    result={
       'seed':seed, 'audit_cases_per_class':n, 'confidence':0.95,
       'data_source':'illustrative independent synthetic scores',
       'model_candidates_actually_trained':1,
       'candidate_family_size_interpretation':'hypothetical upper bound on predeclared candidate family size; candidates must not be trained/changed using audit data',
       'validity_limits':['no adaptive training on audit data','no open-ended model search','no post-deployment shift','no claim of novelty or true-world IDS performance'],
       'rows':rows}
    out=Path(out_dir);out.mkdir(parents=True,exist_ok=True)
    (out/'release_family.json').write_text(json.dumps(result,indent=2),encoding='utf-8')
    return result
if __name__=='__main__': print(json.dumps(run(sys.argv[1] if len(sys.argv)>1 else 'results'),indent=2))
