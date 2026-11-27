"""Evidence-carrying, conservative verifier of an *empirical reference-set* IDS contract.

Explicit security scope: verifies labeled fixed-anchor predictions only. Not a formal
all-input certificate, not an end-to-end traffic authenticity guarantee.
"""
from __future__ import annotations
from dataclasses import dataclass
import bisect, hashlib, json, math
from typing import Callable
import numpy as np
from .contracts import SecurityContract, Deployment


def digest_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()

def digest_anchor(features: np.ndarray, labels: np.ndarray) -> str:
    x=np.ascontiguousarray(features)
    y=np.ascontiguousarray(labels)
    h=hashlib.sha256()
    for a in (x,y):
        h.update(str(a.shape).encode());h.update(str(a.dtype).encode());h.update(a.tobytes())
    return h.hexdigest()

@dataclass(frozen=True)
class Evidence:
    artifact_sha256: str
    anchor_sha256: str
    dependencies_sha256: str
    normal_scores: tuple[float,...]
    attack_scores: tuple[float,...]
    # Scores are sorted ascending; sorted evidence makes threshold queries logarithmic.

    def as_record(self) -> dict:
        return {'artifact_sha256':self.artifact_sha256,'anchor_sha256':self.anchor_sha256,
                'dependencies_sha256':self.dependencies_sha256,
                'normal_scores':list(self.normal_scores),'attack_scores':list(self.attack_scores)}


def dependencies_fingerprint(deployment: Deployment, *, include_threshold=False) -> str:
    # Any potentially behavior-changing element invalidates evidence, except threshold,
    # which can be checked exactly from cached scores for the bound artifact+anchor.
    o={'enabled':deployment.enabled,'label_map':deployment.label_map,
       'feature_order':deployment.feature_order,'preprocess_tag':deployment.preprocess_tag,
       'decision_tag':deployment.decision_tag,'environment_tag':deployment.environment_tag}
    if include_threshold:o['threshold']=deployment.threshold
    return digest_bytes(json.dumps(o,sort_keys=True).encode())

def make_evidence(artifact_sha: str, anchor_x: np.ndarray, anchor_y: np.ndarray,
                  deployment: Deployment, score_fn: Callable[[np.ndarray],np.ndarray]) -> Evidence:
    deployment.validate()
    y=np.asarray(anchor_y,dtype=np.int8)
    if y.ndim!=1 or len(y)!=len(anchor_x) or not np.all(np.isin(y,[0,1])):
        raise ValueError('binary labels and matching rows required')
    s=np.asarray(score_fn(anchor_x),dtype=np.float64)
    if s.shape!=(len(y),) or not np.all(np.isfinite(s)) or np.any((s<0)|(s>1)):
        raise ValueError('model scores must be finite probabilities in [0,1]')
    return Evidence(artifact_sha,digest_anchor(anchor_x,y),
                    dependencies_fingerprint(deployment),
                    tuple(sorted(map(float,s[y==0]))),tuple(sorted(map(float,s[y==1]))))

def evaluate_evidence(evidence: Evidence, threshold: float, contract: SecurityContract) -> dict:
    contract.validate()
    if not math.isfinite(threshold) or threshold<0 or threshold>1:
        return {'verdict':'REJECT','reason':'invalid threshold'}
    n0,n1=len(evidence.normal_scores),len(evidence.attack_scores)
    if n0<contract.min_benign_cases or n1<contract.min_attack_cases:
        return {'verdict':'REJECT','reason':'insufficient reference cases'}
    fp=n0-bisect.bisect_left(evidence.normal_scores,threshold)
    tp=n1-bisect.bisect_left(evidence.attack_scores,threshold)
    recall=tp/n1;fpr=fp/n0
    good=recall+1e-12>=contract.min_attack_recall and fpr<=contract.max_false_positive_rate+1e-12
    return {'verdict':'ACCEPT' if good else 'REJECT','reason':'anchor-set security metrics',
            'attack_recall':recall,'false_positive_rate':fpr,'tp':tp,'fp':fp,'attack_cases':n1,'benign_cases':n0}

def verify_update(evidence: Evidence, *, old_artifact_sha: str, new_artifact_sha: str,
                  anchor_x: np.ndarray, anchor_y: np.ndarray, new_deployment: Deployment,
                  contract: SecurityContract, fresh_score_fn: Callable[[np.ndarray],np.ndarray]) -> dict:
    try:new_deployment.validate(); contract.validate()
    except ValueError as exc:return {'verdict':'REJECT','path':'config_rejected','reason':str(exc),'scored_rows':0}
    matching=(old_artifact_sha==new_artifact_sha==evidence.artifact_sha256
              and digest_anchor(anchor_x,anchor_y)==evidence.anchor_sha256
              and dependencies_fingerprint(new_deployment)==evidence.dependencies_sha256)
    if matching:
        out=evaluate_evidence(evidence,new_deployment.threshold,contract)
        return {**out,'path':'reused_scores','scored_rows':0}
    # Fail closed: no reuse when artifact, preprocessing, decision logic, or anchor changes.
    # Must re-evaluate full pipeline. Any unsupported decision logic was rejected above.
    try:
        refreshed=make_evidence(new_artifact_sha,anchor_x,anchor_y,new_deployment,fresh_score_fn)
    except (ValueError,TypeError,RuntimeError) as exc:
        return {'verdict':'REJECT','path':'fresh_failed','reason':str(exc),'scored_rows':len(anchor_y)}
    out=evaluate_evidence(refreshed,new_deployment.threshold,contract)
    return {**out,'path':'fresh_scores','scored_rows':len(anchor_y)}
