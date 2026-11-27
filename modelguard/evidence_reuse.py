"""Proof-scoped, dependency-aware reuse of *approved* release evidence.

This is not an approval engine. A baseline policy owner must first approve
independently established evidence. A certificate of behavioral equivalence
then permits carrying the *same* claim to a candidate only if every dependency
bound to that claim is identical or discharged by the restricted source proof.

The source proof certifies a specific subset of pure expressions under its
sealed-code/environment assumptions. No proof is made of the baseline itself.
Conservative rejection (STALE or REVIEW_REQUIRED) is mandatory for other edits.
The untrusted JSON output is an audit artifact, not a signed attestation.
"""
from __future__ import annotations
from dataclasses import dataclass
from hashlib import sha256
import json
from typing import Mapping
from .compositional_certificate import compositional_certificate

# These are explicit independent obligations, not interchangeable claims.
OBLIGATIONS={
    'model_artifact_identity':('model_artifact','runtime'),
    'feature_input_integrity':('feature_schema','runtime'),
    'attack_decision_equivalence':('model_artifact','feature_schema','threshold','runtime'),
    'http_response_contract':('model_artifact','feature_schema','threshold','runtime','http_policy','error_policy'),
    'reference_set_security_metrics':('model_artifact','feature_schema','threshold','runtime','reference_set','label_policy'),
}
REQUIRED_CONTEXT=frozenset({key for deps in OBLIGATIONS.values() for key in deps})
SOURCE_DEPENDENT=frozenset(OBLIGATIONS)-{'model_artifact_identity'}


def _hash(obj)->str:
    return sha256(json.dumps(obj,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode('ascii')).hexdigest()


def _validate_context(ctx:Mapping[str,str])->dict[str,str]:
    if not isinstance(ctx,Mapping) or set(ctx)!=REQUIRED_CONTEXT:
        raise ValueError('Context must contain exactly the required dependency keys')
    if any(not isinstance(v,str) or not v.strip() for v in ctx.values()):
        raise ValueError('Context values must be nonblank, caller-verified identity strings')
    return dict(ctx)


@dataclass(frozen=True)
class ApprovedEvidence:
    anchor:str
    source_hash:str
    context_hash:str
    claims:tuple[str,...]
    # Keeping approvals explicit prevents accidental conversion of test PASS
    # into a security policy authorization.
    approvals:tuple[str,...]


def seal_approved_evidence(reference:Mapping[str,str],context:Mapping[str,str],
                           approvals:Mapping[str,bool])->ApprovedEvidence:
    ctx=_validate_context(context)
    if set(approvals)!=set(OBLIGATIONS) or any(type(x) is not bool for x in approvals.values()):
        raise ValueError('Explicit boolean approval required for every obligation')
    # A nonapproved evidence item MUST NOT be reused as if it had passed.
    claims=tuple(k for k in OBLIGATIONS if approvals[k])
    source_hash=_hash(dict(reference))
    context_hash=_hash(ctx)
    return ApprovedEvidence(_hash([source_hash,context_hash,claims]),source_hash,
                            context_hash,claims,tuple(k for k in OBLIGATIONS if approvals[k]))


def assess_reuse(reference:Mapping[str,str],candidate:Mapping[str,str],
                 reference_context:Mapping[str,str],candidate_context:Mapping[str,str],
                 approved:ApprovedEvidence)->dict:
    old=_validate_context(reference_context);new=_validate_context(candidate_context)
    if (not isinstance(approved,ApprovedEvidence) or approved.source_hash!=_hash(dict(reference))
        or approved.context_hash!=_hash(old)
        or approved.anchor!=_hash([approved.source_hash,approved.context_hash,approved.claims])
        or approved.claims!=approved.approvals
        or any(k not in OBLIGATIONS for k in approved.claims)):
        return {'status':'INVALID_EVIDENCE_BINDING','reused':0,'obligations':{},'source_proof':'NOT_RUN'}
    source=compositional_certificate(reference,candidate)
    source_valid=source['status']=='CERTIFIED_COMPOSITIONAL_RELATIVE'
    records={}
    for name,deps in OBLIGATIONS.items():
        changed=sorted(k for k in deps if old[k]!=new[k])
        if name not in approved.claims:
            result='NOT_APPROVED';reason='Baseline obligation was not approved'
        elif changed:
            result='INVALIDATED';reason='Changed claim dependency'
        elif name in SOURCE_DEPENDENT and not source_valid:
            result='REVIEW_REQUIRED';reason='Source behavior not certified for claim'
        else:
            result='REUSED';reason='All bound dependencies preserved and applicable proof valid'
        records[name]={'status':result,'changed_dependencies':changed,'reason':reason}
    return {'status':'COMPLETE','source_proof':source['status'],
            'source_witness':source.get('witness'),
            'reference_evidence_anchor':approved.anchor,
            'reference_context_hash':approved.context_hash,
            'candidate_context_hash':_hash(new),
            'reused':sum(v['status']=='REUSED' for v in records.values()),
            'invalidated':sum(v['status']=='INVALIDATED' for v in records.values()),
            'review_required':sum(v['status']=='REVIEW_REQUIRED' for v in records.values()),
            'not_approved':sum(v['status']=='NOT_APPROVED' for v in records.values()),
            'obligations':records,
            'limitations':['Relative to separately approved baseline evidence only',
                           'Context identities must be trusted, complete, and derived from effective deployed artifacts',
                           'No attestation/signature; JSON is not a trust anchor',
                           'Restricted source equivalence excludes configuration and dependency changes',
                           'Reuse means identical scoped claim, not universal IDS safety']}
