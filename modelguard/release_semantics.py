"""Empirical end-to-end IDS release contracts and concrete counterexamples.

This is *not* a formal proof over unseen traffic and not a production API audit.
It is a minimal compositional semantic regression engine for a declared pipeline.
"""
from __future__ import annotations
from dataclasses import dataclass, asdict
from hashlib import sha256
import json
import numpy as np

@dataclass(frozen=True)
class Release:
    threshold: float = .5
    feature_order: tuple[int, ...] = ()
    feature_scale: float = 1.0
    invert_prediction: bool = False
    response_map: tuple[str, str] = ("normal", "attack")
    fail_closed: bool = True
    bypass_on_error: bool = False

@dataclass(frozen=True)
class Contract:
    min_recall: float = .75
    max_fpr: float = .30
    min_class_cases: int = 20
    required_response_map: tuple[str,str] = ("normal", "attack")
    require_fail_closed: bool = True


def stable_hash(x):
    return sha256(json.dumps(x,sort_keys=True,allow_nan=False,separators=(',',':')).encode()).hexdigest()


def _validate(r:Release, c:Contract, nfeat:int):
    # fail closed for invalid configurations before model inference
    if not np.isfinite(r.threshold) or not 0 <= r.threshold <= 1:
        return 'INVALID_THRESHOLD'
    if not np.isfinite(r.feature_scale) or r.feature_scale <= 0:
        return 'INVALID_SCALE'
    if r.feature_order and (len(r.feature_order)!=nfeat or sorted(r.feature_order)!=list(range(nfeat))):
        return 'INVALID_FEATURE_ORDER'
    if len(r.response_map)!=2 or r.response_map!=c.required_response_map:
        return 'RESPONSE_CONTRACT_VIOLATED'
    if c.require_fail_closed and failure_decision(r)!="attack":
        return 'FAIL_CLOSED_CONTRACT_VIOLATED'
    if r.invert_prediction:
        return 'LABEL_DIRECTION_CONTRACT_VIOLATED'
    return None


def scores_for_release(z:np.ndarray,w:np.ndarray,b:float,r:Release):
    """Emulate trained linear IDS model after deployment feature mapping changes."""
    order=list(r.feature_order) if r.feature_order else list(range(z.shape[1]))
    x=z[:,order]*r.feature_scale
    logits=x@w+b
    return np.asarray(logits>=np.log(r.threshold/(1-r.threshold)) if 0<r.threshold<1 else (
        logits>=-np.inf if r.threshold==0 else logits>=np.inf),dtype=np.int8)


def failure_decision(release: Release) -> str:
    """Modeled external decision when the model raises an exception.

    An alert-on-error rule is a chosen reference contract, not a claim that
    a third-party IDS implements this exact exception behavior.
    """
    return "normal" if (release.bypass_on_error or not release.fail_closed) else "attack"


def evaluate_release(z,w,b,y,release:Release,contract:Contract,*,baseline_model_hash=None):
    z=np.asarray(z,dtype=np.float64);w=np.asarray(w,dtype=np.float64);y=np.asarray(y,dtype=np.int8)
    if z.ndim!=2 or w.shape!=(z.shape[1],) or len(y)!=len(z):raise ValueError('input dimensions do not agree')
    if not np.all(np.isfinite(z)) or not np.all(np.isfinite(w)) or not np.isfinite(b):raise ValueError('nonfinite trusted model or audit input')
    if not set(np.unique(y)).issubset({0,1}):raise ValueError('invalid labels')
    fingerprint=sha256(z.tobytes()+w.tobytes()+np.asarray([b],dtype=np.float64).tobytes()+y.tobytes()).hexdigest()
    failure=_validate(release,contract,z.shape[1])
    if failure:
        return {'verdict':'REJECT','reason':failure,'witness':{'kind':'configuration','reason':failure},'fingerprint':fingerprint,
                'model_unchanged':baseline_model_hash==fingerprint if baseline_model_hash else None}
    positives=np.flatnonzero(y==1);negatives=np.flatnonzero(y==0)
    if min(len(positives),len(negatives))<contract.min_class_cases:raise ValueError('insufficient class examples')
    pred=scores_for_release(z,w,b,release)
    recall=float(pred[positives].mean());fpr=float(pred[negatives].mean())
    bad_recall=recall<contract.min_recall;bad_fpr=fpr>contract.max_fpr
    witness=None
    if bad_recall:
        idx=next((int(i) for i in positives if pred[i]==0),None)
        witness={'kind':'false_negative','row':idx,'true_label':1,'deployment_prediction':0} if idx is not None else None
    elif bad_fpr:
        idx=next((int(i) for i in negatives if pred[i]==1),None)
        witness={'kind':'false_positive','row':idx,'true_label':0,'deployment_prediction':1} if idx is not None else None
    return {'verdict':'REJECT' if bad_recall or bad_fpr else 'ACCEPT',
            'reason':'RECALL_BELOW_CONTRACT' if bad_recall else 'FPR_ABOVE_CONTRACT' if bad_fpr else 'EMPIRICAL_CONTRACT_MET',
            'attack_recall':recall,'false_positive_rate':fpr,'witness':witness,'fingerprint':fingerprint,
            'model_unchanged':baseline_model_hash==fingerprint if baseline_model_hash else None}


def model_only_baseline(z,w,b,y,release,contract):
    """Deliberately insufficient negative control: checks unchanged model only."""
    return evaluate_release(z,w,b,y,Release(),contract)['verdict']
