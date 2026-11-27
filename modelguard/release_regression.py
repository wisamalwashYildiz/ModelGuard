"""Baseline-relative release assurance on the same labeled evaluation set.

Does not imply original baseline is secure, or guarantee performance on future data.
The regression tolerance is a user-defined allowance, not statistically calibrated.
"""
from __future__ import annotations
from dataclasses import dataclass
import numpy as np
from modelguard.release_semantics import Release, Contract, _validate, scores_for_release

@dataclass(frozen=True)
class RegressionContract:
    max_recall_drop: float = .03
    max_fpr_increase: float = .03
    min_class_cases: int = 20
    def __post_init__(self):
        if not (0 <= self.max_recall_drop <= 1 and 0 <= self.max_fpr_increase <= 1):
            raise ValueError('regression tolerances must be in [0, 1]')
        if self.min_class_cases < 1:
            raise ValueError('need at least one example per class')

def baseline_reference(z,w,b,y,contract=RegressionContract()):
    """Compute reference metrics once; no performance-policy acceptance implied."""
    y=np.asarray(y)
    if (y.ndim!=1 or len(y)!=len(z) or not np.all(np.isin(y,[0,1]))):
        raise ValueError('binary audit labels required')
    counts=np.bincount(y.astype(int),minlength=2)
    if min(counts) < contract.min_class_cases:raise ValueError('insufficient class support')
    pred=scores_for_release(z,w,b,Release())
    return {'recall':float(pred[y==1].mean()),'fpr':float(pred[y==0].mean())}

def verify_regression(z,w,b,y,release,reference,contract=RegressionContract()):
    z=np.asarray(z,dtype=np.float64);w=np.asarray(w,dtype=np.float64);y=np.asarray(y)
    if z.ndim!=2 or w.shape!=(z.shape[1],) or len(z)!=len(y):
        raise ValueError('shape mismatch')
    if not (np.all(np.isfinite(z)) and np.all(np.isfinite(w)) and np.isfinite(b)):
        raise ValueError('nonfinite baseline evidence')
    if not np.all(np.isin(y,[0,1])) or min(np.bincount(y.astype(int),minlength=2))<contract.min_class_cases:
        raise ValueError('invalid labels or insufficient support')
    if not (0 <= reference['recall'] <= 1 and 0 <= reference['fpr'] <= 1):
        raise ValueError('invalid reference metrics')
    semantic_contract=Contract(min_class_cases=contract.min_class_cases)
    error=_validate(release,semantic_contract,z.shape[1])
    if error:return {'verdict':'REJECT','reason':error,'witness':{'kind':'configuration','reason':error}}
    pred=scores_for_release(z,w,b,release)
    recall=float(pred[y==1].mean());fpr=float(pred[y==0].mean())
    rec_floor=reference['recall']-contract.max_recall_drop
    fpr_ceiling=reference['fpr']+contract.max_fpr_increase
    if recall < rec_floor-1e-12:
        old=scores_for_release(z,w,b,Release())
        changed=np.flatnonzero((y==1)&(old==1)&(pred==0))
        idx=int(changed[0]) if len(changed) else None
        return {'verdict':'REJECT','reason':'RECALL_REGRESSION','recall':recall,'fpr':fpr,'witness':{'kind':'new_false_negative','row':idx,'old_prediction':1,'new_prediction':0} if idx is not None else None}
    if fpr > fpr_ceiling+1e-12:
        old=scores_for_release(z,w,b,Release())
        changed=np.flatnonzero((y==0)&(old==0)&(pred==1))
        idx=int(changed[0]) if len(changed) else None
        return {'verdict':'REJECT','reason':'FPR_REGRESSION','recall':recall,'fpr':fpr,'witness':{'kind':'new_false_positive','row':idx,'old_prediction':0,'new_prediction':1} if idx is not None else None}
    return {'verdict':'PASS_RELATIVE_NONREGRESSION','reason':'WITHIN_BASELINE_TOLERANCE','recall':recall,'fpr':fpr,'witness':None}
