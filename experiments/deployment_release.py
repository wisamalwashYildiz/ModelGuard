"""End-to-end release-semantics experiment, optionally on official UNSW-NB15.
The contract thresholds and deployment mutations are researcher-defined demonstrations,
not statements of UNSW network policy or authentic software-release histories.
"""
from __future__ import annotations
import argparse,csv,json
from pathlib import Path
import numpy as np
from modelguard.release_semantics import Release,Contract,evaluate_release,model_only_baseline


def campaign(z,w,b,y,output,*,origin='synthetic',policy=None):
    out=Path(output);out.mkdir(parents=True,exist_ok=True)
    c=policy or Contract(min_recall=.60,max_fpr=.40)
    baseline=Release()
    origin_result=evaluate_release(z,w,b,y,baseline,c)
    fingerprint=origin_result['fingerprint']
    n=z.shape[1];permuted=tuple([1,0]+list(range(2,n))) if n>=2 else ()
    releases={
      'unchanged':Release(),
      'threshold_very_high':Release(threshold=.999999),
      'threshold_very_low':Release(threshold=.000001),
      'invalid_threshold_nan':Release(threshold=float('nan')),
      'invalid_threshold_above_one':Release(threshold=1.1),
      'preprocessing_scale_large':Release(feature_scale=10.0),
      'preprocessing_scale_small':Release(feature_scale=.1),
      'feature_order_swap':Release(feature_order=permuted),
      'response_labels_swapped':Release(response_map=('attack','normal')),
      'inference_failure_fail_open':Release(fail_closed=False,bypass_on_error=True),
      'prediction_inversion':Release(invert_prediction=True),
      'threshold_moderate':Release(threshold=.6),
    }
    rows=[]
    for name,rel in releases.items():
        r=evaluate_release(z,w,b,y,rel,c,baseline_model_hash=fingerprint)
        # negative control models neither feature transformations nor policy configuration
        base=model_only_baseline(z,w,b,y,rel,c)
        rows.append({'release':name,'release_verdict':r['verdict'],'reason':r['reason'],
            'model_only_verdict':base,'model_only_false_approval':int(base=='ACCEPT' and r['verdict']=='REJECT'),
            'attack_recall':r.get('attack_recall'),'false_positive_rate':r.get('false_positive_rate'),
            'witness':json.dumps(r['witness']), 'model_unchanged':r['model_unchanged']})
    with (out/'deployment_releases.csv').open('w',newline='',encoding='utf-8') as f:
        writer=csv.DictWriter(f,fieldnames=list(rows[0]));writer.writeheader();writer.writerows(rows)
    summary={'origin':origin,'rows':len(y),'features':n,'release_scenarios':len(rows),
       'contract':{'min_recall':c.min_recall,'max_fpr':c.max_fpr,'minimum_per_class':c.min_class_cases},
       'baseline_original_verdict':origin_result['verdict'],
       'model_only_false_approvals':sum(x['model_only_false_approval'] for x in rows),
       'release_accepts':sum(x['release_verdict']=='ACCEPT' for x in rows),
       'all_models_unchanged':all(x['model_unchanged'] for x in rows),
       'nonperformance_violations':sum(x['reason'] in ('RESPONSE_CONTRACT_VIOLATED','FAIL_CLOSED_CONTRACT_VIOLATED','LABEL_DIRECTION_CONTRACT_VIOLATED') for x in rows),
       'limitations':['Fixed labeled rows; not a proof over all possible traffic',
          'Declared contract is illustrative, not an authentic IDS operator policy',
          'Synthetic release mutations, not actual code deployment history',
          'Model-only baseline is a negative control, not IVAN or Olive',
          'A source-code API integration and credible originality comparison are still required']}
    (out/'deployment_summary.json').write_text(json.dumps(summary,indent=2),encoding='utf-8')
    return summary


def main():
    p=argparse.ArgumentParser();p.add_argument('--train');p.add_argument('--test');p.add_argument('--output',default='results/deployment_release');p.add_argument('--seed',type=int,default=1701)
    a=p.parse_args()
    if bool(a.train)!=bool(a.test):p.error('--train and --test must both be provided')
    if a.train:
        from experiments.unsw_cached_real import train_official
        z,w,b,y,ntrain,columns=train_official(a.train,a.test,a.seed)
        origin='authentic UNSW-NB15 official split, trained numeric-feature logistic regression'
    else:
        from sklearn.datasets import make_classification
        from sklearn.linear_model import LogisticRegression
        from sklearn.preprocessing import StandardScaler
        x,y=make_classification(n_samples=2500,n_features=12,n_informative=7,random_state=a.seed)
        z=StandardScaler().fit_transform(x);clf=LogisticRegression(max_iter=500).fit(z,y)
        w=clf.coef_[0];b=float(clf.intercept_[0]);origin='synthetic CI fixture'
    print(json.dumps(campaign(z,w,b,y,a.output,origin=origin),indent=2))
if __name__=='__main__':main()
