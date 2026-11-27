"""Bound-aware verification with baseline evidence cached for a fixed matrix.

Supported scope: binary linear logit classifiers, immutable finite standardized
reference matrix, unchanged decision operator, unchanged feature order, and
trusted baseline coefficients. No guarantee about unseen data.

The global envelope applies |z @ dw| <= ||dw||_infinity ||z||_1.
L1 row norms are cached once; the per-update check is O(N), not O(ND).
Near the bound or threshold we re-evaluate the new linear logit directly.
This is classical Holder/interval reasoning, NOT a novel theorem.
"""
from __future__ import annotations
from dataclasses import dataclass
import hashlib
import numpy as np


@dataclass(frozen=True)
class DecisionResult:
    labels: np.ndarray
    rescored: int
    certified: int
    method: str
    flips: int


class CachedMarginVerifier:
    def __init__(self, z, old_weights, old_bias, *, threshold=.5, guard=1e-9):
        z=np.array(z,dtype=np.float64,copy=True,order='C')
        w=np.array(old_weights,dtype=np.float64,copy=True)
        if z.ndim!=2 or w.shape!=(z.shape[1],) or not z.size:
            raise ValueError('expected a nonempty matrix and matching weight vector')
        if not (np.isfinite(z).all() and np.isfinite(w).all() and np.isfinite(old_bias)):
            raise ValueError('nonfinite baseline inputs')
        if not (np.isfinite(threshold) and 0<threshold<1) or guard<0 or not np.isfinite(guard):
            raise ValueError('invalid threshold or numerical guard')
        self.z=z;self.old_weights=w;self.old_bias=float(old_bias)
        self.threshold_logit=float(np.log(threshold/(1-threshold)))
        self.old_logits=z@w+self.old_bias
        self.old_labels=self.old_logits>=self.threshold_logit
        self.row_l1=np.abs(z).sum(axis=1)
        for a in (self.z,self.old_weights,self.old_logits,self.old_labels,self.row_l1):a.flags.writeable=False
        # Used for provenance, not cryptographic verification of executing code.
        h=hashlib.sha256()
        for a in (self.z,self.old_weights):
            h.update(np.asarray(a.shape,dtype='<i8').tobytes())
            h.update(a.tobytes())
        h.update(np.asarray([self.old_bias,self.threshold_logit],dtype='<f8').tobytes())
        self.evidence_sha256=h.hexdigest()
        self.guard=float(guard)

    def _validate(self,new_weights,new_bias):
        w=np.asarray(new_weights,dtype=np.float64)
        if w.shape!=self.old_weights.shape or not np.isfinite(w).all() or not np.isfinite(new_bias):
            raise ValueError('wrong shape or nonfinite updated parameters')
        return w,float(new_bias)

    def full(self,new_weights,new_bias):
        w,b=self._validate(new_weights,new_bias)
        labels=(self.z@w+b)>=self.threshold_logit
        return DecisionResult(labels,len(labels),0,'optimized_full',int(np.count_nonzero(labels!=self.old_labels)))

    def global_envelope(self,new_weights,new_bias):
        w,b=self._validate(new_weights,new_bias)
        dw=w-self.old_weights
        db=b-self.old_bias
        radius=float(np.max(np.abs(dw)))*self.row_l1
        center=self.old_logits+db
        tolerance=self.guard*(1+np.abs(center)+radius)
        low=center-radius-tolerance
        high=center+radius+tolerance
        # Use inclusive >= threshold for attack. Strict inequalities avoid
        # incorrect certification of uncertain points near equality.
        high_attack=low>self.threshold_logit
        low_benign=high<self.threshold_logit
        ambiguous=~(high_attack|low_benign)
        labels=np.array(high_attack,copy=True)
        count=int(np.count_nonzero(ambiguous))
        if count:
            # Exact model evaluation for uncertified rows. No assumption that
            # their updated prediction equals the previous prediction.
            labels[ambiguous]=(self.z[ambiguous]@w+b)>=self.threshold_logit
        return DecisionResult(labels,count,len(labels)-count,'cached_global',int(np.count_nonzero(labels!=self.old_labels)))

    def sparse_delta(self,new_weights,new_bias,*,zero_tolerance=0.0):
        w,b=self._validate(new_weights,new_bias)
        if zero_tolerance!=0.0:
            raise ValueError('sparse exact mode requires zero_tolerance=0')
        changed=np.flatnonzero(w!=self.old_weights)
        db=b-self.old_bias
        new_logits=self.old_logits.copy()
        if len(changed):new_logits+=self.z[:,changed]@(w[changed]-self.old_weights[changed])
        new_logits+=db
        # Discrepancies between (z@w) and (z@w_old+z@dw) are possible
        # near a decision boundary. Recalculate those rows directly.
        tol=self.guard*(1+np.abs(new_logits)+np.abs(self.old_logits))
        boundary=np.abs(new_logits-self.threshold_logit)<=tol
        labels=new_logits>=self.threshold_logit
        if np.any(boundary):labels[boundary]=(self.z[boundary]@w+b)>=self.threshold_logit
        return DecisionResult(labels,int(boundary.sum()),len(labels)-int(boundary.sum()),'sparse_exact_delta',int(np.count_nonzero(labels!=self.old_labels)))
