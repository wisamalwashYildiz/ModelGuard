"""Conservative AST study of genuine source-changing commits in frozen ModelGuard v1.5.

Requires verified historical snapshots made by independent_history_audit.py.
AST identity is narrowly scoped to parsed Python module structure. It is NOT
an end-to-end behavioral equivalence, deployment security, or threshold proof.
"""
from __future__ import annotations
import argparse, ast, csv, hashlib, json, zipfile
from pathlib import Path
from experiments.independent_history_audit import CORE, COMMIT_SEQUENCE, audit_history, verified_snapshot


def read_verified_source(commit: str, name: str, cache: Path, expected_digest: str) -> str:
    """Extract a file from the verified historical zip with an additional sha256 check."""
    zpath = cache / (commit + '.zip')
    with zipfile.ZipFile(zpath) as z:
        names = [n for n in z.namelist() if n.endswith('/' + name)]
        if len(names) != 1:
            raise ValueError('Ambiguous or missing historical source: ' + name)
        payload = z.read(names[0])
    if hashlib.sha256(payload).hexdigest() != expected_digest:
        raise ValueError('Cached source digest mismatch: ' + name)
    return payload.decode('utf-8')


def compare_scoped_ast(before: str, after: str) -> str:
    """Python syntax-tree equality, including literals, expressions and docstrings."""
    try:
        a = ast.dump(ast.parse(before), annotate_fields=True, include_attributes=False)
        b = ast.dump(ast.parse(after), annotate_fields=True, include_attributes=False)
    except (SyntaxError, ValueError, UnicodeError):
        return 'REVIEW_REQUIRED_UNPARSEABLE'
    return 'SAME_PYTHON_AST' if a == b else 'REVIEW_REQUIRED_AST_CHANGED'


def audit_real_history(cache: Path, output: Path, offline: bool = True) -> dict:
    output.mkdir(parents=True, exist_ok=True)
    snapshots = {sha: verified_snapshot(sha, cache, offline) for sha, _ in COMMIT_SEQUENCE}
    earlier = audit_history(snapshots)
    rows = []
    for rec in earlier['records']:
        changed = rec['changed_core_files']
        detail = {}
        for name in changed:
            prev = read_verified_source(rec['from'], name, cache, snapshots[rec['from']][name])
            curr = read_verified_source(rec['to'], name, cache, snapshots[rec['to']][name])
            detail[name] = compare_scoped_ast(prev, curr)
        if not changed:
            source_status = 'CORE_BYTES_IDENTICAL'
        elif detail and all(v == 'SAME_PYTHON_AST' for v in detail.values()):
            source_status = 'CORE_AST_IDENTICAL_AFTER_SOURCE_EDIT'
        else:
            source_status = 'REVIEW_REQUIRED_CORE_AST_CHANGED'
        # Dependency-source changes are NOT cleared simply by unchanged AST of core modules.
        dependency_changes = rec['changed_effective_dependency_files']
        deployment_status = ('SCOPED_DEPENDENCY_BYTES_IDENTICAL' if not dependency_changes
                             else 'REVIEW_REQUIRED_DEPENDENCY_CHANGE')
        rows.append({
            'from': rec['from'], 'to': rec['to'], 'message': rec['to_message'],
            'changed_core_files': changed, 'changed_effective_dependency_files': dependency_changes,
            'core_ast_comparison': detail, 'core_source_status': source_status,
            'deployment_dependency_status': deployment_status,
            'behavioral_equivalence': 'NOT_ESTABLISHED',
            'approved_end_to_end_security_claim': False,
        })
    summary = {
        'repository': earlier['repository'],
        'upstream_author_transitions': len(rows),
        'core_unchanged_byte_transitions': sum(r['core_source_status'] == 'CORE_BYTES_IDENTICAL' for r in rows),
        'real_core_changed_ast_identical_transitions': sum(r['core_source_status'] == 'CORE_AST_IDENTICAL_AFTER_SOURCE_EDIT' for r in rows),
        'real_core_changed_ast_modified_transitions': sum(r['core_source_status'] == 'REVIEW_REQUIRED_CORE_AST_CHANGED' for r in rows),
        'full_deployment_equivalence_certificates': 0,
        'approved_security_claims': 0,
        'records': rows,
        'limitations': [
            'AST equality ignores whitespace and comments, not changes in external dependencies',
            'Same AST is not general runtime equivalence: comments used by tooling and environmental differences may matter',
            'No approved baseline security contract or signed deployment attestation exists',
            'The two core-changing commits are from one upstream author/repository',
            'This is standard AST comparison, not a novel formal verification algorithm',
            'Research literature remains frozen',
        ],
    }
    (output / 'real_commit_ast_summary.json').write_text(json.dumps(summary, indent=2), encoding='utf-8')
    with (output / 'real_commit_ast_transitions.csv').open('w', newline='', encoding='utf-8') as f:
        keys = ['from', 'to', 'message', 'changed_core_files', 'core_source_status', 'deployment_dependency_status', 'behavioral_equivalence']
        w = csv.DictWriter(f, fieldnames=keys)
        w.writeheader()
        for row in rows:
            w.writerow({k: ';'.join(row[k]) if isinstance(row[k], list) else row[k] for k in keys})
    return summary


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--cache', default='results/upstream_commit_cache')
    p.add_argument('--output', default='results/real_commit_ast')
    a = p.parse_args()
    summary = audit_real_history(Path(a.cache), Path(a.output), offline=True)
    print(json.dumps({k:v for k,v in summary.items() if k!='records'}, indent=2))

if __name__ == '__main__':
    main()
