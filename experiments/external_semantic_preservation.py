"""Restricted cross-application preservation; no claim of universal coverage."""
import ast
import copy
import hashlib
import json
from pathlib import Path


def dump(node):
    return ast.dump(node, include_attributes=False)


def certificate(old, new, allowed_inversion=False):
    """Exactly one inverted conditional expression in a named authorized file.

    AST equality excludes positions and comments. Source introspection, tracing
    dependent behavior, resource exhaustion and timing are outside the contract.
    """
    try:
        a, b = ast.parse(old), ast.parse(new)
    except (SyntaxError, ValueError, TypeError):
        return None
    if dump(a) == dump(b):
        return 'AST_EQUAL'
    if not allowed_inversion:
        return None
    # A targeted rewrite, not arbitrary canonicalization of a whole module.
    aa = [x for x in ast.walk(a) if isinstance(x, ast.IfExp)]
    bb = [x for x in ast.walk(b) if isinstance(x, ast.IfExp)]
    if len(aa) != len(bb):
        return None
    differences = [(x,y) for x,y in zip(aa,bb) if dump(x)!=dump(y)]
    if len(differences) != 1:
        return None
    x,y = differences[0]
    if not (isinstance(y.test, ast.UnaryOp) and isinstance(y.test.op, ast.Not)
            and dump(y.test.operand)==dump(x.test)
            and dump(y.body)==dump(x.orelse) and dump(y.orelse)==dump(x.body)):
        return None
    # Explicitly restore the changed expression and require entire module equality.
    class Restore(ast.NodeTransformer):
        def visit_IfExp(self, n):
            if n is y:
                return copy.deepcopy(x)
            return self.generic_visit(n)
    return 'CONDITIONAL_BRANCH_INVERSION' if dump(Restore().visit(b))==dump(a) else None


def digest_object(x):
    return hashlib.sha256(json.dumps(x,sort_keys=True,separators=(',',':')).encode()).hexdigest()


def decision(*, approved, binding, context, boundary, repo_delta, certificates):
    if not approved:
        return 'NOT_APPROVED'
    if not binding:
        return 'INVALID_EVIDENCE_BINDING'
    if not context or not boundary:
        return 'REVIEW_REQUIRED'
    if not all(certificates.get(p) in {'AST_EQUAL','CONDITIONAL_BRANCH_INVERSION','DOCUMENTATION_ONLY'} for p in repo_delta):
        return 'REVIEW_REQUIRED'
    return 'REUSED_CONDITIONAL'


def imported_closure(root, files, known):
    """Approximate static local import closure for diagnostic selection only."""
    seen=set(files); pending=list(files); unresolved=set()
    while pending:
        rel=pending.pop()
        if not rel.endswith('.py') or rel not in known:
            continue
        try:
            tree=ast.parse((root/rel).read_text(encoding='utf-8'))
        except (OSError,UnicodeError,SyntaxError):
            unresolved.add(rel); continue
        parts=rel.removesuffix('.py').split('/')
        if parts[0]=='src': parts=parts[1:]
        package=parts[:-1]
        for n in ast.walk(tree):
            names=[]
            if isinstance(n,ast.Import): names=[x.name for x in n.names]
            elif isinstance(n,ast.ImportFrom):
                if n.level:
                    if n.level>len(package): unresolved.add(rel); continue
                    base=package[:len(package)-n.level+1]
                    mod='.'.join(base+([n.module] if n.module else []))
                else: mod=n.module or ''
                names=[mod]+[mod+'.'+x.name for x in n.names if x.name!='*']
            for name in names:
                if not name: continue
                bits=name.split('.')
                for i in range(1,len(bits)+1):
                    stem='/'.join(bits[:i])
                    for prefix in ('','src/'):
                        for suffix in ('.py','/__init__.py'):
                            path=prefix+stem+suffix
                            if path in known and path not in seen:
                                seen.add(path); pending.append(path)
    return sorted(seen),sorted(unresolved)
