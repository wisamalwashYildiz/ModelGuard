"""Conservative all-ordering certificate for a restricted Python IDS decision slice.

For finite attack_probability and finite threshold, comparison results depend on
one of three *exhaustive* orderings (<, =, >). This module certifies semantic
reformulations of the pure prediction and response-label expressions, while
requiring the entire surrounding source/feature mapping/error paths to remain
AST-identical to an approved reference (other than the v1.1 metadata exception).

No source is executed by this analyzer. Unknown syntax or data dependencies
fail closed as REVIEW_REQUIRED. The trust boundary is the reference release,
model, environment, inputs, dependencies, and Python numeric semantics.
"""
from __future__ import annotations
import ast
import copy
from typing import Mapping, Any
from .source_certificate import FILES, normalized_tree, certificate

class UnsupportedExpression(Exception):
    pass

_SENTINEL_PRED = '__MG_PURE_PREDICTION_EXPRESSION__'
_SENTINEL_LABEL = '__MG_PURE_LABEL_EXPRESSION__'


def _predict_nodes(tree: ast.Module) -> tuple[ast.FunctionDef, ast.Assign, ast.Dict]:
    classes=[n for n in tree.body if isinstance(n,ast.ClassDef) and n.name=='ModelService']
    if len(classes)!=1:raise UnsupportedExpression('ModelService class is ambiguous')
    methods=[n for n in classes[0].body if isinstance(n,ast.FunctionDef) and n.name=='predict']
    if len(methods)!=1:raise UnsupportedExpression('predict method is ambiguous')
    method=methods[0]
    assignments=[n for n in method.body if isinstance(n,ast.Assign) and len(n.targets)==1
                 and isinstance(n.targets[0],ast.Name) and n.targets[0].id=='prediction']
    returns=[n for n in method.body if isinstance(n,ast.Return) and isinstance(n.value,ast.Dict)]
    if len(assignments)!=1 or len(returns)!=1:raise UnsupportedExpression('noncanonical decision/return flow')
    d=returns[0].value
    keys=[k.value if isinstance(k,ast.Constant) and isinstance(k.value,str) else None for k in d.keys]
    if keys.count('prediction_label')!=1 or keys.count('prediction')!=1:
        raise UnsupportedExpression('response schema not canonical')
    index=keys.index('prediction')
    if not isinstance(d.values[index],ast.Name) or d.values[index].id!='prediction':
        raise UnsupportedExpression('response prediction not bound to local decision')
    return method,assignments[0],d


def _eval_expr(node: ast.AST, env: dict[str,Any]) -> Any:
    """No eval/exec: allowlisted total pure expression language."""
    if isinstance(node,ast.Constant):
        if type(node.value) in (bool,int,str):return node.value
        raise UnsupportedExpression('unsupported constant')
    if isinstance(node,ast.Name):
        if node.id in env:return env[node.id]
        raise UnsupportedExpression('unexpected name')
    if isinstance(node,ast.Attribute):
        if isinstance(node.value,ast.Name) and node.value.id=='self' and node.attr=='threshold':
            return env['threshold']
        raise UnsupportedExpression('unexpected attribute')
    if isinstance(node,ast.Call):
        if not isinstance(node.func,ast.Name) or node.func.id not in ('int','bool') or len(node.args)!=1 or node.keywords:
            raise UnsupportedExpression('non-whitelisted function call')
        val=_eval_expr(node.args[0],env)
        return int(val) if node.func.id=='int' else bool(val)
    if isinstance(node,ast.UnaryOp) and isinstance(node.op,ast.Not):
        return not bool(_eval_expr(node.operand,env))
    if isinstance(node,ast.BoolOp) and isinstance(node.op,(ast.And,ast.Or)):
        terms=[_eval_expr(n,env) for n in node.values]
        if any(type(x)!=bool for x in terms):raise UnsupportedExpression('nonboolean connective')
        return all(terms) if isinstance(node.op,ast.And) else any(terms)
    if isinstance(node,ast.Compare) and len(node.ops)==1 and len(node.comparators)==1:
        lhs=_eval_expr(node.left,env);rhs=_eval_expr(node.comparators[0],env)
        if type(lhs) not in (bool,int,float) or type(rhs) not in (bool,int,float):
            raise UnsupportedExpression('non-numeric comparison')
        op=node.ops[0]
        if isinstance(op,ast.GtE):return lhs>=rhs
        if isinstance(op,ast.Gt):return lhs>rhs
        if isinstance(op,ast.LtE):return lhs<=rhs
        if isinstance(op,ast.Lt):return lhs<rhs
        if isinstance(op,ast.Eq):return lhs==rhs
        if isinstance(op,ast.NotEq):return lhs!=rhs
        raise UnsupportedExpression('comparison operator unsupported')
    if isinstance(node,ast.IfExp):
        cond=_eval_expr(node.test,env)
        if type(cond)!=bool:raise UnsupportedExpression('conditional test nonboolean')
        return _eval_expr(node.body if cond else node.orelse,env)
    raise UnsupportedExpression('impure or unsupported expression: '+type(node).__name__)


def _typed_region_expr(node: ast.AST, *, allow_prediction: bool) -> str:
    """Type-check the exact region-invariant expression grammar.

    Every accepted expression has the same result for *every* pair (p,t) in
    each of p<t, p==t, p>t. Direct numeric coercions, comparisons to 0/1,
    float-to-prediction comparisons, and truthiness of scores are forbidden.
    This checker runs on Python AST without executing candidate source.
    """
    if isinstance(node, ast.Constant):
        if type(node.value) is bool: return 'bool'
        if type(node.value) is int and node.value in (0,1): return 'bit'
        if type(node.value) is str and node.value in ('normal','attack'): return 'label'
        raise UnsupportedExpression('unsupported literal')
    if isinstance(node, ast.Name):
        if node.id == 'attack_probability': return 'score'
        if node.id == 'prediction' and allow_prediction: return 'bit'
        raise UnsupportedExpression('unsupported identifier')
    if isinstance(node, ast.Attribute):
        if isinstance(node.value, ast.Name) and node.value.id=='self' and node.attr=='threshold':
            return 'threshold'
        raise UnsupportedExpression('unsupported attribute')
    if isinstance(node, ast.Compare):
        if len(node.ops)!=1 or len(node.comparators)!=1:
            raise UnsupportedExpression('chained comparisons unsupported')
        left=_typed_region_expr(node.left,allow_prediction=allow_prediction)
        right=_typed_region_expr(node.comparators[0],allow_prediction=allow_prediction)
        if not ((left=='score' and right=='threshold') or
                (left=='threshold' and right=='score') or
                (left=='bit' and right=='bit')):
            raise UnsupportedExpression('comparison introduces unrepresented numeric boundary')
        if not isinstance(node.ops[0], (ast.Lt,ast.LtE,ast.Gt,ast.GtE,ast.Eq,ast.NotEq)):
            raise UnsupportedExpression('unsupported comparison operator')
        return 'bool'
    if isinstance(node, ast.UnaryOp) and isinstance(node.op,ast.Not):
        if _typed_region_expr(node.operand,allow_prediction=allow_prediction)!='bool':
            raise UnsupportedExpression('not requires boolean')
        return 'bool'
    if isinstance(node,ast.BoolOp) and isinstance(node.op,(ast.And,ast.Or)):
        if len(node.values)<2 or any(_typed_region_expr(x,allow_prediction=allow_prediction)!='bool' for x in node.values):
            raise UnsupportedExpression('logical operation requires booleans')
        return 'bool'
    if isinstance(node,ast.IfExp):
        if _typed_region_expr(node.test,allow_prediction=allow_prediction)!='bool':
            raise UnsupportedExpression('conditional requires boolean')
        yes=_typed_region_expr(node.body,allow_prediction=allow_prediction)
        no=_typed_region_expr(node.orelse,allow_prediction=allow_prediction)
        if yes!=no or yes not in ('bit','bool','label'):
            raise UnsupportedExpression('conditional branches have incompatible types')
        return yes
    if isinstance(node,ast.Call):
        if not isinstance(node.func,ast.Name) or node.func.id not in ('int','bool') or len(node.args)!=1 or node.keywords:
            raise UnsupportedExpression('unsupported function call')
        arg_type=_typed_region_expr(node.args[0],allow_prediction=allow_prediction)
        if arg_type not in ('bit','bool'):
            raise UnsupportedExpression('numeric score/threshold cannot be coerced')
        return 'bit' if node.func.id=='int' else 'bool'
    raise UnsupportedExpression('unsupported AST expression: '+type(node).__name__)


def _check_expr_vocabulary(node: ast.AST, *, label: bool=False) -> None:
    expected='label' if label else 'bit'
    if _typed_region_expr(node,allow_prediction=label)!=expected:
        raise UnsupportedExpression('expression result has wrong type')

def _decision_signature(expr:ast.AST,label:ast.AST) -> tuple[tuple[int,str],...]:
    _check_expr_vocabulary(expr);_check_expr_vocabulary(label,label=True)
    res=[]
    for p,t in ((0.25,0.75),(0.5,0.5),(0.75,0.25)):
        pred=_eval_expr(expr,{'attack_probability':p,'threshold':t})
        if type(pred)!=int or pred not in (0,1):raise UnsupportedExpression('prediction not binary integer')
        lab=_eval_expr(label,{'attack_probability':p,'threshold':t,'prediction':pred})
        if type(lab)!=str or lab not in ('normal','attack'):
            raise UnsupportedExpression('label not in allowed string domain')
        res.append((pred,lab))
    return tuple(res)


def _masked_normalized(source:str)->tuple[str,tuple[tuple[int,str],...]]:
    tree=ast.parse(source)
    _,assignment,returned=_predict_nodes(tree)
    label_idx=next(i for i,k in enumerate(returned.keys) if isinstance(k,ast.Constant) and k.value=='prediction_label')
    signature=_decision_signature(assignment.value,returned.values[label_idx])
    assignment.value=ast.Constant(value=_SENTINEL_PRED)
    returned.values[label_idx]=ast.Constant(value=_SENTINEL_LABEL)
    # v1.1's isolated service-version exception is still enforced by normalized_tree.
    normalized=normalized_tree(ast.unparse(tree),'app/inference.py')
    return normalized, signature


def semantic_certificate(reference:Mapping[str,str], subject:Mapping[str,str])->dict:
    """Proof for *supported pure decision-expression rewrites only*.

    If the entire rest of the application is unchanged modulo the v1.1 metadata
    exception, the three exhaustive finite real-orderings witness the outcome
    over all finite model probabilities and thresholds in [0,1] for the allowed
    expression grammar. This is a relative proof, not an absolute IDS guarantee.
    """
    if set(reference)!=set(FILES) or set(subject)!=set(FILES):
        return {'status':'REVIEW_REQUIRED','reason':'FILE_SET_MISMATCH'}
    try:
        base_sig, bvec = _masked_normalized(reference['app/inference.py'])
        new_sig, cvec = _masked_normalized(subject['app/inference.py'])
        remainder_same=all(normalized_tree(reference[p],p)==normalized_tree(subject[p],p)
                           for p in FILES if p!='app/inference.py')
    except (UnsupportedExpression,SyntaxError,ValueError,TypeError,OverflowError) as exc:
        return {'status':'REVIEW_REQUIRED','reason':'UNSUPPORTED_DECISION_SOURCE','detail':str(exc)[:200]}
    if base_sig != new_sig or not remainder_same:
        return {'status':'REVIEW_REQUIRED','reason':'NON_DECISION_SOURCE_CHANGE'}
    examples=((.25,.75),(.5,.5),(.75,.25))
    for i,(old,new) in enumerate(zip(bvec,cvec)):
        if old!=new:
            return {'status':'COUNTEREXAMPLE','reason':'DECISION_SEMANTICS_CHANGED',
                    'witness':{'attack_probability':examples[i][0],'threshold':examples[i][1],
                               'reference':{'prediction':old[0],'prediction_label':old[1]},
                               'candidate':{'prediction':new[0],'prediction_label':new[1]}},
                    'scope':'Supported pure decision expressions; all finite probability/threshold orderings'}
    return {'status':'CERTIFIED_SEMANTIC_RELATIVE','reason':'COMPLETE_THREE_WAY_ORDERING_EQUIVALENCE',
            'ordering_signatures':[list(x) for x in cvec],
            'scope':'Only supported pure prediction and label expressions; finite scores and thresholds; sealed remaining source and frozen dependencies',
            'reference_is_secure':'NOT_ESTABLISHED'}
