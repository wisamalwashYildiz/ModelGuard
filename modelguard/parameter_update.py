"""Conservative selective rescoring for updates to binary LogisticRegression.

Scope: fixed labeled anchor matrix, unchanged trusted StandardScaler, same feature
order, same classifier structure, explicit artifact and dependency attestations.
Certifies decision agreement with full anchor-set evaluation, NOT unseen traffic.
The technique is established margin / norm-bound reasoning (not a novelty claim).
"""
from __future__ import annotations
from dataclasses import dataclass
import hashlib
import numpy as np
from sklearn.pipeline import Pipeline
from .contracts import Deployment, SecurityContract
from .verifier import digest_anchor, dependencies_fingerprint


@dataclass(frozen=True)
class ParameterEvidence:
    anchor_sha256: str
    dependencies_sha256: str
    baseline_artifact_sha256: str
    baseline_model_fingerprint: str
    baseline_scores: tuple[float, ...]
    feature_count: int


def _validated_pipeline(model: Pipeline):
    if not isinstance(model, Pipeline) or len(model.steps)!=2 or [n for n,_ in model.steps] != ['scale','clf']:
        raise ValueError('requires a trusted StandardScaler -> LogisticRegression pipeline')
    scaler=model.named_steps['scale']; clf=model.named_steps['clf']
    from sklearn.preprocessing import StandardScaler
    from sklearn.linear_model import LogisticRegression
    if not isinstance(scaler, StandardScaler) or not isinstance(clf, LogisticRegression):
        raise ValueError('unsupported components')
    if clf.classes_.tolist()!=[0,1] or clf.coef_.shape[0]!=1 or clf.intercept_.shape!=(1,):
        raise ValueError('only fitted binary classifier supported')
    return scaler, clf


def _validate_scores(scores, n):
    scores=np.asarray(scores,dtype=np.float64)
    if scores.shape!=(n,) or not np.all(np.isfinite(scores)) or np.any((scores<0)|(scores>1)):
        raise ValueError('invalid probabilities')
    return scores


def _model_fingerprint(model):
    scaler,clf=_validated_pipeline(model)
    h=hashlib.sha256()
    for name in ('mean_','scale_','var_'):
        v=np.ascontiguousarray(np.asarray(getattr(scaler,name),dtype=np.float64))
        h.update(name.encode());h.update(str(v.shape).encode());h.update(v.tobytes())
    for name in ('coef_','intercept_'):
        v=np.ascontiguousarray(np.asarray(getattr(clf,name),dtype=np.float64))
        h.update(name.encode());h.update(str(v.shape).encode());h.update(v.tobytes())
    h.update(str((scaler.with_mean,scaler.with_std,tuple(clf.classes_.tolist()))).encode())
    return h.hexdigest()


def create_parameter_evidence(old_model, x, y, deployment, baseline_artifact_sha256):
    _validated_pipeline(old_model)
    deployment.validate()
    x=np.asarray(x,dtype=np.float64)
    if x.ndim!=2 or not np.all(np.isfinite(x)) or x.shape[1]!=old_model.n_features_in_:
        raise ValueError('invalid input matrix')
    y=np.asarray(y)
    if y.shape!=(len(x),) or not np.all(np.isin(y,[0,1])):
        raise ValueError('invalid labels')
    s=_validate_scores(old_model.predict_proba(x)[:,1],len(x))
    return ParameterEvidence(digest_anchor(x,y),dependencies_fingerprint(deployment),baseline_artifact_sha256,
                             _model_fingerprint(old_model),tuple(map(float,s)),x.shape[1])


def verify_parameter_update(evidence, old_model, new_model, x, y, deployment, contract,
                            *, baseline_artifact_sha256, trusted_new_artifact=True):
    """Only permits shortcut with unchanged scaler and explicitly trusted artifact.

    For the logistic logit l(x)=w.T z(x)+b, we bound |l_new-l_old| by
    ||w_new-w_old||_infinity * ||z(x)||_1 + |b_new-b_old|.
    If l_old lies farther than this bound from the NEW threshold logit, its
    binary decision is invariant. Ambiguous rows are actually rescored.
    """
    try:
        deployment.validate(); contract.validate()
        oldscale,oldclf=_validated_pipeline(old_model)
        newscale,newclf=_validated_pipeline(new_model)
        x=np.asarray(x,dtype=np.float64);y=np.asarray(y,dtype=np.int8)
        if not trusted_new_artifact: raise ValueError('untrusted new artifact')
        if x.ndim!=2 or x.shape[1]!=evidence.feature_count or not np.all(np.isfinite(x)):
            raise ValueError('invalid anchor matrix')
        if y.shape!=(len(x),) or not np.all(np.isin(y,[0,1])):raise ValueError('invalid anchor labels')
        if digest_anchor(x,y)!=evidence.anchor_sha256:raise ValueError('anchor mismatch')
        if dependencies_fingerprint(deployment)!=evidence.dependencies_sha256:raise ValueError('dependency mismatch')
        if baseline_artifact_sha256!=evidence.baseline_artifact_sha256:raise ValueError('baseline artifact mismatch')
        if _model_fingerprint(old_model)!=evidence.baseline_model_fingerprint:raise ValueError('baseline model parameters mismatch')
        if old_model.n_features_in_ != new_model.n_features_in_:raise ValueError('feature count mismatch')
        for attr in ('mean_','scale_','var_'):
            if not np.array_equal(getattr(oldscale,attr),getattr(newscale,attr)):
                raise ValueError('changed preprocessing')
        for attr in ('with_mean','with_std'):
            if getattr(oldscale,attr)!=getattr(newscale,attr):raise ValueError('changed preprocessing setting')
        s=_validate_scores(evidence.baseline_scores,len(x))
        if deployment.threshold in (0.,1.):
            # Avoid logit +/- infinity and require full reference check.
            ambiguous=np.ones(len(x),dtype=bool)
        else:
            z=oldscale.transform(x)
            if not np.all(np.isfinite(z)):raise ValueError('nonfinite scaled inputs')
            dw=newclf.coef_[0]-oldclf.coef_[0]
            db=float(newclf.intercept_[0]-oldclf.intercept_[0])
            # For very large logit changes, still mathematically sound but
            # conservative; add a numerical guard for floating point error.
            bounds=np.max(np.abs(dw))*np.sum(np.abs(z),axis=1)+abs(db)+1e-9
            # Baseline logits computed directly, not inverse sigmoid, to avoid
            # probability saturation at 0/1.
            oldlogit=(z@oldclf.coef_[0])+float(oldclf.intercept_[0])
            threshold_logit=np.log(deployment.threshold/(1.-deployment.threshold))
            ambiguous=np.abs(oldlogit-threshold_logit)<=bounds
        previous=(s>=deployment.threshold)
        predicted=previous.copy()
        n_ambiguous=int(np.sum(ambiguous))
        if n_ambiguous:
            new_score=_validate_scores(new_model.predict_proba(x[ambiguous])[:,1],n_ambiguous)
            predicted[ambiguous]=(new_score>=deployment.threshold)
        fp=int(np.sum(predicted & (y==0)));tp=int(np.sum(predicted & (y==1)))
        n0=int(np.sum(y==0));n1=int(np.sum(y==1))
        if n0<contract.min_benign_cases or n1<contract.min_attack_cases:
            return {'verdict':'REJECT','reason':'insufficient reference cases','rescored_rows':n_ambiguous}
        recall=tp/n1;fpr=fp/n0
        good=recall>=contract.min_attack_recall-1e-12 and fpr<=contract.max_false_positive_rate+1e-12
        return {'verdict':'ACCEPT' if good else 'REJECT', 'path':'selective_parameter_update',
                'reason':'fixed-anchor exact classification under conservative bounds',
                'rescored_rows':n_ambiguous,'certified_unchanged_rows':len(x)-n_ambiguous,
                'attack_recall':recall,'false_positive_rate':fpr,'tp':tp,'fp':fp}
    except (ValueError,AttributeError,TypeError) as exc:
        # A real deployment must use a trusted full verifier for unsupported updates;
        # never silently accept or reuse old evidence.
        return {'verdict':'UNRESOLVED','path':'requires_full_verification','reason':str(exc),
                'rescored_rows':0,'certified_unchanged_rows':0}
