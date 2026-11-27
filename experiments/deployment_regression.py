"""Diagnostic campaign: separate absolute compliance from relative degradation.

The only authentic part of the real-data run is its labeled test rows and trained
numeric classifier. All release mutations and the tolerance are researcher-defined.
"""
from __future__ import annotations
import argparse,csv,json
from pathlib import Path
import numpy as np
from modelguard.release_semantics import Release,Contract,evaluate_release
from modelguard.release_regression import RegressionContract,baseline_reference,verify_regression

def campaign(z,w,b,y,output,*,origin,regression=RegressionContract(),absolute=Contract(min_recall=.60,max_fpr=.40)):
    o=Path(output);o.mkdir(parents=True,exist_ok=True)
    baseline_abs=evaluate_release(z,w,b,y,Release(),absolute)
    baseline=baseline_reference(z,w,b,y,regression)
    n=z.shape[1];perm=tuple([1,0]+list(range(2,n)))
    releases={
        'unchanged':Release(),
        'threshold_very_high':Release(threshold=.999999),
        'threshold_very_low':Release(threshold=.000001),
        'invalid_threshold_nan':Release(threshold=float('nan')),
        'invalid_threshold_above_one':Release(threshold=1.1),
        'preprocessing_scale_large':Release(feature_scale=10.),
        'preprocessing_scale_small':Release(feature_scale=.1),
        'feature_order_swap':Release(feature_order=perm),
        'response_labels_swapped':Release(response_map=('attack','normal')),
        'inference_failure_fail_open':Release(fail_closed=False,bypass_on_error=True),
        'prediction_inversion':Release(invert_prediction=True),
        'threshold_moderate':Release(threshold=.6),
    }
    rows=[]
    for name,release in releases.items():
        a=evaluate_release(z,w,b,y,release,absolute)
        r=verify_regression(z,w,b,y,release,baseline,regression)
        rows.append({'release':name,'absolute_verdict':a['verdict'],'absolute_reason':a['reason'],
           'relative_verdict':r['verdict'],'relative_reason':r['reason'],
           'baseline_model_unchanged':True,
           'model_only_negative_control':'ACCEPT_UNCHANGED_MODEL',
           'relative_unsafe_model_only_approval':int(r['verdict']=='REJECT'),
           'recall':r.get('recall'),'fpr':r.get('fpr'),
           'witness':json.dumps(r['witness'])})
    with (o/'deployment_regression_releases.csv').open('w',newline='',encoding='utf-8') as f:
        writer=csv.DictWriter(f,fieldnames=rows[0].keys());writer.writeheader();writer.writerows(rows)
    summary={'origin':origin,'test_rows':len(y),'features':len(w),'release_scenarios':len(rows),
      'absolute_contract':{'min_recall':absolute.min_recall,'max_fpr':absolute.max_fpr},
      'baseline_absolute_verdict':baseline_abs['verdict'],
      'baseline_absolute_reason':baseline_abs['reason'],
      'baseline_metrics':baseline,
      'relative_contract':{'max_recall_drop':regression.max_recall_drop,'max_fpr_increase':regression.max_fpr_increase},
      'relative_rejected':sum(r['relative_verdict']=='REJECT' for r in rows),
      'relative_passed':sum(r['relative_verdict']=='PASS_RELATIVE_NONREGRESSION' for r in rows),
      'unchanged_relative_verdict':rows[0]['relative_verdict'],
      'negative_control_unsafe_approvals':sum(r['relative_unsafe_model_only_approval'] for r in rows),
      'limitations':['No guarantee on unseen network traffic','Baseline-relative PASS does not imply absolute security',
          'Regressions use fixed test set and declared 3 percentage-point tolerances',
          'All release mutations simulated, not deployed code','Model-only control is intentionally incomplete, not a published systems verifier',
          'No credible Q1 originality finding yet']}
    (o/'deployment_regression_summary.json').write_text(json.dumps(summary,indent=2),encoding='utf-8')
    return summary

def main():
    p=argparse.ArgumentParser()
    p.add_argument('--train');p.add_argument('--test');p.add_argument('--output',default='results/deployment_regression')
    p.add_argument('--seed',type=int,default=1701)
    a=p.parse_args()
    if bool(a.train)!=bool(a.test):p.error('train and test must be supplied together')
    if a.train:
        from experiments.unsw_cached_real import train_official
        z,w,b,y,_,_=train_official(a.train,a.test,a.seed)
        origin='authentic UNSW-NB15 official CSV split / researcher-generated release mutations'
    else:
        from sklearn.datasets import make_classification
        from sklearn.linear_model import LogisticRegression
        from sklearn.preprocessing import StandardScaler
        x,y=make_classification(n_samples=2500,n_features=12,n_informative=7,random_state=a.seed)
        z=StandardScaler().fit_transform(x); clf=LogisticRegression(max_iter=500).fit(z,y)
        w=clf.coef_[0]; b=float(clf.intercept_[0]);origin='synthetic CI fixture'
    print(json.dumps(campaign(z,w,b,y,a.output,origin=origin),indent=2))

if __name__=='__main__':main()
