"""Conservative multi-component relative certificate for one pinned IDS service.

A certificate is issued only if (a) the complete non-target application AST is
sealed, (b) the pure decision/label slice is proved by the v1.2.1 exhaustive
ordering grammar, and (c) a supported feature-copy rewrite preserves a plain
mapping produced by Pydantic BaseModel.model_dump().  No arbitrary Python
program equivalence is claimed.  Unrecognized change fails closed.

Trust: the approved reference, model artifact, Pydantic BaseModel.model_dump()
returning a standard dict of immutable/scalar values, Python builtins and no
monkey-patching/reflection, frozen dependencies, and resource sufficiency.
The feature transformations introduce an extra shallow dict allocation and are
not equivalent in allocation failure/identity-observation contexts; the frozen
remaining source must not observe intermediate dictionary identity.
"""
from __future__ import annotations
import ast
from hashlib import sha256
import json
from typing import Mapping
from .source_certificate import FILES,normalized_tree
from .semantic_certificate import (_predict_nodes,_decision_signature,
    _SENTINEL_PRED,_SENTINEL_LABEL,UnsupportedExpression)

_FEATURE_SENTINEL='__MG_PROVEN_FEATURE_MAPPING__'


def _is_model_dump(node:ast.AST)->bool:
    return (isinstance(node,ast.Call) and not node.args and not node.keywords
            and isinstance(node.func,ast.Attribute) and node.func.attr=='model_dump'
            and isinstance(node.func.value,ast.Name) and node.func.value.id=='payload')


def _feature_pattern(node:ast.AST)->str:
    if _is_model_dump(node):return 'DIRECT_DUMP'
    if (isinstance(node,ast.Dict) and len(node.keys)==1 and node.keys[0] is None
            and _is_model_dump(node.values[0])):
        return 'SHALLOW_DICT_UNPACK'
    if (isinstance(node,ast.Call) and not node.args and not node.keywords
            and isinstance(node.func,ast.Attribute) and node.func.attr=='copy'
            and _is_model_dump(node.func.value)):
        return 'SHALLOW_DICT_COPY'
    raise UnsupportedExpression('Unrecognized or potentially mutating feature mapping')


def _source_components(source:str):
    tree=ast.parse(source)
    method,decision,returned=_predict_nodes(tree)
    labels=[i for i,k in enumerate(returned.keys)
            if isinstance(k,ast.Constant) and k.value=='prediction_label']
    if len(labels)!=1:raise UnsupportedExpression('ambiguous prediction label')
    sig=_decision_signature(decision.value,returned.values[labels[0]])
    feature_assign=[n for n in method.body if isinstance(n,ast.Assign) and len(n.targets)==1
        and isinstance(n.targets[0],ast.Name) and n.targets[0].id=='features']
    if len(feature_assign)!=1:raise UnsupportedExpression('features assignment not unique and direct')
    feature=feature_assign[0]
    # There must be no other binding to the target in the method, including in nested code.
    if sum(isinstance(n,ast.Name) and n.id=='features' and isinstance(n.ctx,(ast.Store,ast.Del))
           for n in ast.walk(method))!=1:
        raise UnsupportedExpression('features has additional writes')
    pat=_feature_pattern(feature.value)
    # Extra dictionary allocations cannot be observed by the rest of this sealed code
    # except via values. The only permitted AST change is this exact expression.
    feature.value=ast.Constant(value=_FEATURE_SENTINEL)
    decision.value=ast.Constant(value=_SENTINEL_PRED)
    returned.values[labels[0]]=ast.Constant(value=_SENTINEL_LABEL)
    remainder=normalized_tree(ast.unparse(tree),'app/inference.py')
    return remainder,sig,pat


def compositional_certificate(reference:Mapping[str,str],subject:Mapping[str,str])->dict:
    if set(reference)!=set(FILES) or set(subject)!=set(FILES):
        return {'status':'REVIEW_REQUIRED','reason':'FILE_SET_MISMATCH'}
    try:
        b_ast,b_sig,b_feat=_source_components(reference['app/inference.py'])
        c_ast,c_sig,c_feat=_source_components(subject['app/inference.py'])
        other_same=all(normalized_tree(reference[p],p)==normalized_tree(subject[p],p)
                       for p in FILES if p!='app/inference.py')
    except (SyntaxError,ValueError,TypeError,UnsupportedExpression,OverflowError) as exc:
        return {'status':'REVIEW_REQUIRED','reason':'UNSUPPORTED_COMPONENT_SOURCE','detail':str(exc)[:180]}
    if b_ast!=c_ast or not other_same:
        return {'status':'REVIEW_REQUIRED','reason':'UNPROVEN_DEPENDENCY_OR_COMPONENT_CHANGE'}
    for idx,(old,new) in enumerate(zip(b_sig,c_sig)):
        if old!=new:
            p,t=((.25,.75),(.5,.5),(.75,.25))[idx]
            return {'status':'COUNTEREXAMPLE','reason':'DECISION_OR_LABEL_CHANGED',
                    'witness':{'attack_probability':p,'threshold':t,
                               'reference':{'prediction':old[0],'prediction_label':old[1]},
                               'candidate':{'prediction':new[0],'prediction_label':new[1]}}}
    digest=lambda files:sha256(json.dumps([(k,sha256(files[k].encode()).hexdigest())
                 for k in FILES],separators=(',',':')).encode()).hexdigest()
    # The components are explicitly coupled through the feature -> score ->
    # threshold -> decision -> label -> HTTP chain. Every source outside the
    # two normalized pure slices is fixed. Thus evidence reuse is conditional.
    return {'status':'CERTIFIED_COMPOSITIONAL_RELATIVE',
            'reason':'FEATURE_VALUE_PRESERVATION_AND_DECISION_ORDERING_EQUIVALENCE',
            'feature_reference':b_feat,'feature_candidate':c_feat,
            'ordering_signatures':[list(x) for x in c_sig],
            'verified_components':['feature_mapping','prediction','response_label'],
            'sealed_dependencies':['threshold_validation','model_call','feature_schema',
                'http_route','error_status','monitoring','remaining_source'],
            'reference_source_digest':digest(reference),
            'candidate_source_digest':digest(subject),
            'scope':'Relative application output equivalence for supported pure rewrites '
                    'and pinned source/dependencies; no general Python or unseen-traffic proof',
            'reference_is_secure':'NOT_ESTABLISHED'}
