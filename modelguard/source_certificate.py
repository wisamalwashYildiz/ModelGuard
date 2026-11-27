"""Restricted AST-relative certificate for one pinned IDS service.

Only assert equivalence to a separately approved baseline, never absolute safety.
This is an intentionally conservative syntactic proof, not arbitrary Python verification.

Safety condition: parsed module ASTs must be identical after removing the single
preauthorized, contract-excluded metadata version literal in ModelService.metadata_summary.
The caller must bind the approved baseline digest and the subject digest in the
result. Any other mutation, including imports, decorators, globals, annotations,
methods and class attributes, returns REVIEW_REQUIRED.

Trusted execution assumptions: unchanged Python interpreter, imported dependencies,
model artifact, configuration, feature schema and runtime environment; no runtime
monkey-patching or reflection-based modification. We do not certify the approval
of the reference implementation or its universal behavior.
"""
from __future__ import annotations
import ast
from hashlib import sha256
import json
from typing import Mapping

FILES=("app/inference.py","app/schemas.py","app/main.py","app/monitoring.py")


def normalized_tree(source:str, relative:str)->str:
    tree=ast.parse(source, filename=relative)
    if relative == "app/inference.py":
        for class_node in tree.body:
            if isinstance(class_node,ast.ClassDef) and class_node.name=="ModelService":
                for method in class_node.body:
                    if isinstance(method,(ast.FunctionDef,ast.AsyncFunctionDef)) and method.name=="metadata_summary":
                        # Normalize ONLY a direct, literal, single return-key value.
                        # Everything else in the method remains unchanged.
                        if len(method.body)!=1 or not isinstance(method.body[0],ast.Return):
                            continue
                        value=method.body[0].value
                        if not isinstance(value,ast.Dict):continue
                        slots=[i for i,k in enumerate(value.keys) if isinstance(k,ast.Constant) and k.value=="service_version"]
                        if len(slots)!=1:continue
                        ix=slots[0]
                        if isinstance(value.values[ix],ast.Constant) and isinstance(value.values[ix].value,str):
                            value.values[ix].value="<CONTRACT_EXCLUDED_METADATA_VERSION>"
    return ast.dump(tree,annotate_fields=True,include_attributes=False)


def certificate(reference: Mapping[str,str], subject: Mapping[str,str])->dict:
    """Source-relative syntactic noninterference certificate for the sealed files."""
    if set(reference)!=set(FILES) or set(subject)!=set(FILES):
        return {'status':'REVIEW_REQUIRED','reason':'FILE_SET_MISMATCH'}
    try:
        base={p:normalized_tree(reference[p],p) for p in FILES}
        candidate={p:normalized_tree(subject[p],p) for p in FILES}
    except (SyntaxError,ValueError,TypeError):
        return {'status':'REVIEW_REQUIRED','reason':'UNPARSEABLE_SOURCE'}
    changed=[p for p in FILES if base[p]!=candidate[p]]
    digest=lambda fs:sha256(json.dumps([(p,sha256(fs[p].encode('utf-8')).hexdigest()) for p in FILES],separators=(',',':')).encode()).hexdigest()
    return {'status':'CERTIFIED_RELATIVE' if not changed else 'REVIEW_REQUIRED',
            'reason':'RESTRICTED_AST_EQUIVALENCE' if not changed else 'SECURITY_RELEVANT_OR_UNKNOWN_AST_CHANGE',
            'unresolved_files':changed,'baseline_source_digest':digest(reference),
            'candidate_source_digest':digest(subject),
            'claim':'Same AST, except ignored Python comments and an isolated, explicitly excluded metadata version literal; behavioral equivalence only under frozen dependencies and runtime assumptions.'}
