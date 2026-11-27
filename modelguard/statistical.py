"""Simultaneous distribution-free empirical security bounds for thresholded IDS.

DKW bound (two-sided): P(sup_t |F_n(t)-F(t)| > eps) <= 2 exp(-2*n*eps**2).
Apply union bound to independent-class empirical CDFs (n0, n1). This bound
is uniform over thresholds, including those selected after viewing evidence.
Assumptions: class-conditional IID sampling, stable deployment distributions,
and trustworthy labels and score generation. Not a formal operational guarantee.
"""
from __future__ import annotations
from dataclasses import dataclass
import bisect
import math
from .contracts import SecurityContract
from .verifier import Evidence, evaluate_evidence

@dataclass(frozen=True)
class StatisticalContract:
    confidence: float = 0.95
    # Finite number of candidates fixed without consulting the audit labels/scores.
    # Allows post-audit selection among those candidates by a union bound.
    candidate_models: int = 1

    def validate(self):
        if not math.isfinite(self.confidence) or not 0 < self.confidence < 1:
            raise ValueError('confidence must be strictly between 0 and 1')
        if isinstance(self.candidate_models, bool) or not isinstance(self.candidate_models, int) or self.candidate_models < 1:
            raise ValueError('candidate_models must be a positive integer')
        return self


def dkw_epsilon(n: int, confidence: float, candidate_models: int = 1) -> float:
    if n <= 0 or not 0 < confidence < 1:
        raise ValueError('invalid sample count/confidence')
    if isinstance(candidate_models,bool) or not isinstance(candidate_models,int) or candidate_models < 1:
        raise ValueError('candidate_models must be a positive integer')
    # Union bound over 2 classes x M fixed candidates. DKW is uniform over
    # thresholds within each candidate. This DOES NOT cover audit-trained
    # candidates or open-ended/adaptively expanded model searches.
    alpha = 1.0-confidence
    return math.sqrt(math.log(4.0*candidate_models/alpha)/(2.0*n))


def audit_threshold(evidence: Evidence, threshold: float, contract: SecurityContract,
                    stat: StatisticalContract = StatisticalContract()) -> dict:
    stat.validate(); contract.validate()
    exact = evaluate_evidence(evidence, threshold, contract)
    if exact.get('reason') != 'anchor-set security metrics':
        return {**exact, 'audit_verdict':'REJECT', 'confidence':stat.confidence}
    n0,n1=len(evidence.normal_scores),len(evidence.attack_scores)
    e0=dkw_epsilon(n0,stat.confidence,stat.candidate_models)
    e1=dkw_epsilon(n1,stat.confidence,stat.candidate_models)
    # The >= decision is 1-F(t-). Uniform DKW also controls left limits.
    lower_recall=max(0.0,exact['attack_recall']-e1)
    upper_fpr=min(1.0,exact['false_positive_rate']+e0)
    good=(lower_recall>=contract.min_attack_recall and upper_fpr<=contract.max_false_positive_rate)
    return {**exact,'audit_verdict':'CERTIFIED_ON_IID_ASSUMPTIONS' if good else 'NOT_CERTIFIED',
            'confidence':stat.confidence,'candidate_models':stat.candidate_models,
            'lower_attack_recall':lower_recall,
            'upper_false_positive_rate':upper_fpr,'epsilon_attack':e1,'epsilon_benign':e0,
            'assumptions':'IID class-conditional audit samples and correct labels; candidate models and transformations fixed independently of audit data; valid only for the predeclared finite candidate family; deployment distribution stationary'}


def safe_threshold_intervals(evidence: Evidence, contract: SecurityContract,
                             stat: StatisticalContract=StatisticalContract()) -> list[tuple[float,float]]:
    """Return half-open threshold cells [lo,hi) certified by DKW.

    Points at a score are included by >=; exact score boundaries are checked
    separately as singleton and adjacent intervals by audit_threshold.
    Returned pairs are conservative cells with lo included, hi excluded.
    An upper 1.0 endpoint is evaluated explicitly when needed.
    """
    vals=sorted(set([0.,1.,*evidence.normal_scores,*evidence.attack_scores]))
    # For each [a,b), behavior differs only if a is a score. Probe a and the
    # strict interior; represent intervals only when both have same result.
    out=[]
    for a,b in zip(vals,vals[1:]):
        if a>=b: continue
        va=audit_threshold(evidence,a,contract,stat)['audit_verdict']
        mid=(a+b)/2
        vm=audit_threshold(evidence,mid,contract,stat)['audit_verdict']
        if va=='CERTIFIED_ON_IID_ASSUMPTIONS' and vm==va:
            if out and out[-1][1]==a:
                out[-1]=(out[-1][0],b)
            else:out.append((a,b))
    return out
