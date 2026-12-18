"""Bounded, non-executing Python source discovery. No soundness certificate."""
import ast
import hashlib
from pathlib import Path


def analyze(root: Path, entry: str) -> dict:
    root = root.resolve()
    modules = {}
    for p in sorted((root / 'app').rglob('*.py')):
        if p.is_symlink() or not p.resolve().is_relative_to(root):
            raise ValueError(f'Unsafe source path: {p}')
        rel = p.relative_to(root).as_posix()
        raw = p.read_bytes()
        key = rel[:-3].replace('/', '.')
        if key.endswith('.__init__'):
            key = key[:-9]
        if key in modules:
            raise ValueError(f'Ambiguous module: {key}')
        modules[key] = (rel, ast.parse(raw, filename=rel), hashlib.sha256(raw).hexdigest())
    start, symbol = entry.split(':', 1)
    if start not in modules:
        raise ValueError(f'Missing entry module {start}')
    def find_symbol(tree, name):
        scope = tree.body
        for part in name.split('.'):
            found = [n for n in scope if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and n.name == part]
            if len(found) != 1:
                raise ValueError(f'Missing or ambiguous entry: {name}')
            scope = found[0].body
        return found[0]
    entry_node = find_symbol(modules[start][1], symbol)
    pending, seen, edges, unresolved, external = [start], set(), set(), set(), set()
    while pending:
        mod = pending.pop()
        if mod in seen:
            continue
        seen.add(mod)
        rel, tree, _ = modules[mod]
        parent = mod.rpartition('.')[0]
        if parent in modules:
            pending.append(parent)
            edges.add((mod, parent))
        for n in ast.walk(tree):
            targets = []
            if isinstance(n, ast.Import):
                targets = [a.name for a in n.names]
            elif isinstance(n, ast.ImportFrom):
                if n.level:
                    pkg = mod if rel.endswith('/__init__.py') else parent
                    parts = pkg.split('.')
                    if n.level > len(parts):
                        unresolved.add(f'{rel}:{n.lineno}: relative import outside package')
                        continue
                    base = '.'.join(parts[:len(parts)-n.level+1] + ([n.module] if n.module else []))
                else:
                    base = n.module or ''
                targets = [base] + [base+'.'+a.name for a in n.names if base+'.'+a.name in modules]
                if any(a.name == '*' for a in n.names):
                    unresolved.add(f'{rel}:{n.lineno}: star import')
            for target in targets:
                if target in modules:
                    pending.append(target)
                    edges.add((mod, target))
                elif target == 'app' or target.startswith('app.'):
                    unresolved.add(f'{rel}:{n.lineno}: missing local import {target}')
                else:
                    external.add(target)
            if isinstance(n, ast.Call):
                call = ast.unparse(n.func)
                if call in {'eval','exec','getattr','setattr','delattr','__import__','globals','locals','vars'} or call.endswith(('.import_module', '.__getattribute__')):
                    unresolved.add(f'{rel}:{n.lineno}: dynamic operation {call}')
    # Diagnostic only: direct calls in the selected endpoint, not a resolved call graph.
    calls = sorted({ast.unparse(n.func) for n in ast.walk(entry_node) if isinstance(n, ast.Call)})
    return {'entry': entry, 'files': {modules[m][0]: modules[m][2] for m in sorted(seen)},
            'import_edges': sorted(edges), 'external_imports': sorted(external),
            'entry_calls': calls, 'unresolved': sorted(unresolved),
            'coverage_established': False,
            'limitations': ['module-level closure, not a sound Python call graph', 'dynamic dispatch, framework callbacks, state and external context require review']}
