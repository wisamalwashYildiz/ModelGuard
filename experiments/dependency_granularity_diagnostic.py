"""Phase 3 diagnostic: locate unnecessary reassessment and changed Python units.

This is NOT a finer-grained evidence-transfer certifier. It uses an independently
recorded HTTP oracle only to evaluate potential opportunities, NEVER to decide
whether evidence can be reused. No new approvals are emitted.
"""
from __future__ import annotations

import argparse
import ast
import csv
import json
from pathlib import Path
import tempfile
from typing import Any

from experiments.decisive_obligation_transfer import (
    AFTER, BEFORE, PACKAGED, CLAIMS, SOURCE, _mutate
)
from experiments.real_hardening_differential import extract_verified

CASE_SOURCE = {
    'real_hardening_from_old': (BEFORE, 'unchanged'),
    'real_packaging_successor': (PACKAGED, 'unchanged'),
    'controlled_dashboard_change': (PACKAGED, 'dashboard_body_rewrite'),
    'controlled_http_status_bug': (PACKAGED, 'wrong_http_status'),
    'controlled_health_state_bug': (PACKAGED, 'false_health_state'),
    'controlled_error_code_bug': (PACKAGED, 'hide_missing_model_error'),
}


def _anatomy(source: bytes) -> tuple[str, dict[str, str]]:
    """AST structure and function/method bodies, for diagnostics only.

    Preserve signatures/decorators and class/module setup in the skeleton;
    replace only function bodies. This categorization is NOT a safety proof.
    """
    tree = ast.parse(source.decode('utf-8'))
    tree_copy = ast.parse(source.decode('utf-8'))
    funcs: dict[str, str] = {}

    def extract(nodes: list[ast.stmt], clean_nodes: list[ast.stmt], prefix: str = '') -> None:
        for node, clean in zip(nodes, clean_nodes):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                key = prefix + node.name
                funcs[key] = ast.dump(node, include_attributes=False)
                clean.body = [ast.Pass()]
            elif isinstance(node, ast.ClassDef):
                extract(node.body, clean.body, prefix + node.name + '.')
    extract(tree.body, tree_copy.body)
    return ast.dump(tree_copy, include_attributes=False), funcs


def source_changes(reference: Path, candidate: Path) -> list[dict[str, Any]]:
    results = []
    for path in SOURCE:
        a, b = (reference/path).read_bytes(), (candidate/path).read_bytes()
        if a == b:
            results.append({'module':path, 'byte_changed':False, 'skeleton_changed':False,
                            'changed_functions':[], 'ast_parse_error':False})
            continue
        try:
            a_skeleton, a_funcs = _anatomy(a)
            b_skeleton, b_funcs = _anatomy(b)
            changed = sorted(name for name in a_funcs.keys() | b_funcs.keys()
                             if a_funcs.get(name) != b_funcs.get(name))
            results.append({'module':path, 'byte_changed':True,
                            'skeleton_changed':a_skeleton != b_skeleton,
                            'changed_functions':changed, 'ast_parse_error':False})
        except (SyntaxError, UnicodeDecodeError):
            results.append({'module':path, 'byte_changed':True, 'skeleton_changed':None,
                            'changed_functions':[], 'ast_parse_error':True})
    return results


def analyze(summary: dict, source_differences: dict[str, list[dict]]) -> dict:
    if summary.get('total_claim_decisions') != 24 or summary.get('scenarios') != 6:
        raise ValueError('Expected original six-case, 24-decision campaign')
    records = summary.get('records')
    if not isinstance(records, list) or {r['case'] for r in records} != set(CASE_SOURCE) or len(records) != 6:
        raise ValueError('Wrong scenario set or duplicate cases')
    if set(source_differences) != set(CASE_SOURCE):
        raise ValueError('Source differences are incomplete')
    rows = []
    for record in records:
        name = record['case']
        if set(record['claims']) != set(CLAIMS):
            raise ValueError('Missing or unexpected obligation in '+name)
        diffs = source_differences[name]
        changed = [d['module'] for d in diffs if d['byte_changed']]
        fn = [d['module']+'::'+f for d in diffs for f in d['changed_functions']]
        for claim in CLAIMS:
            item = record['claims'][claim]
            observed = item['independent_observed_pass']
            is_reuse = item['transfer'] == 'REUSED_SCOPED'
            if not isinstance(observed,bool) or item['transfer'] not in ('REUSED_SCOPED','NO_REUSE'):
                raise ValueError('Invalid decision record')
            rows.append({'case':name, 'origin':record['origin'], 'claim':claim,
                         'observed_pass':observed, 'original_reused':is_reuse,
                         'unnecessary_reassessment':observed and not is_reuse,
                         'unsafe_reuse':is_reuse and not observed,
                         'changed_modules':';'.join(changed),
                         'changed_functions':';'.join(fn),
                         'nonfunction_ast_changed':any(d['skeleton_changed'] is True for d in diffs),
                         'ast_parse_error':any(d['ast_parse_error'] for d in diffs)})
    if len(rows) != 24: raise AssertionError('Unexpected number of results')
    metrics = {'total':len(rows), 'oracle_pass':sum(r['observed_pass'] for r in rows),
               'oracle_fail':sum(not r['observed_pass'] for r in rows),
               'reused':sum(r['original_reused'] for r in rows),
               'unsafe_reuses':sum(r['unsafe_reuse'] for r in rows),
               'withheld_passing':sum(r['unnecessary_reassessment'] for r in rows),
               'withheld_failing':sum(not r['observed_pass'] and not r['original_reused'] for r in rows)}
    if metrics != {'total':24,'oracle_pass':17,'oracle_fail':7,'reused':8,
                   'unsafe_reuses':0,'withheld_passing':9,'withheld_failing':7}:
        raise RuntimeError('Original frozen campaign changed; do not publish old counts: '+str(metrics))
    opportunity = [{'case':r['case'],'claim':r['claim'],'changed_modules':r['changed_modules'],
                    'changed_functions':r['changed_functions'],
                    'nonfunction_ast_changed':r['nonfunction_ast_changed']}
                   for r in rows if r['unnecessary_reassessment']]
    return {
        'phase':'dependency-granularity-diagnostic-only',
        'basis':'replay of original 24 HTTP-obligation records; source AST changes reconstructed offline',
        'metrics':metrics, 'case_source_differences':source_differences,
        'withheld_passing_opportunities':opportunity, 'rows':rows,
        'limitations':[
            'Recorded oracle outcomes are used for evaluation only; no transfer policy uses oracle labels',
            'AST function-body changes and nonfunction changes do not constitute semantic equivalence',
            'A finer-grained certifier requires sound dependency/assumption validation and a new independent HTTP campaign',
            'Upper bound of nine recoverable passing obligations is hindsight, NOT newly reusable evidence',
            'All tests derive from one pinned upstream repository and three controlled regressions',
        ]}


def diagnostic(cache:Path, summary_file:Path, output:Path) -> dict:
    data = json.loads(summary_file.read_text(encoding='utf-8'))
    diffs = {}
    mismatches = []
    with tempfile.TemporaryDirectory(prefix='mg_dependency_diagnostic_') as temp:
        root = Path(temp)
        baseline = root/'baseline';baseline.mkdir()
        extract_verified(AFTER,cache,baseline)
        for name,(commit,mutation) in CASE_SOURCE.items():
            dest=root/name;dest.mkdir()
            extract_verified(commit,cache,dest)
            if mutation != 'unchanged': _mutate(mutation,dest)
            original = next(r for r in data['records'] if r['case']==name)
            import hashlib
            for path in SOURCE:
                digest = hashlib.sha256((dest/path).read_bytes()).hexdigest()
                if digest != original['source_sha256'][path]:
                    mismatches.append({'case':name, 'module':path,
                                       'archived_sha256':original['source_sha256'][path],
                                       'reconstructed_sha256':digest})
            # Never present AST differences as verified if the source snapshot
            # cannot reproduce the exact historical source identity.
            diffs[name] = [] if any(m['case']==name for m in mismatches) else source_changes(baseline,dest)
    result = analyze(data,diffs)
    result['source_reconstruction_mismatches'] = mismatches
    result['fully_verified_source_reconstruction'] = not bool(mismatches)
    output.mkdir(parents=True,exist_ok=True)
    (output/'dependency_granularity_diagnostic.json').write_text(json.dumps(result,indent=2),encoding='utf-8')
    with (output/'dependency_granularity_matrix.csv').open('w',newline='',encoding='utf-8') as f:
        writer=csv.DictWriter(f,fieldnames=list(result['rows'][0]));writer.writeheader();writer.writerows(result['rows'])
    lines=['# Dependency granularity diagnostic','',
           '**No new reusable evidence is certified in this diagnostic.**','',
           'Original 24 claims: 8 reused, 9 independently passing but withheld, 7 failing and withheld.','',
           'The 9 withheld passing claims are an oracle-based *upper bound* on extra reuse opportunities, not an achieved improvement.','',
           f'Source reconstruction verified for every case: **{not bool(mismatches)}**.',
           'Any mismatched cases have their AST-difference fields withheld, not inferred.','',
           '| Scenario | Changed Python functions | Withheld passing claims |',
           '|---|---|---:|']
    for name in CASE_SOURCE:
        changed=[d['module']+'::'+f for d in diffs[name] for f in d['changed_functions']]
        if any(m['case']==name for m in mismatches):
            changed=['UNVERIFIED: source fingerprint mismatch']
        passing=sum(r['unnecessary_reassessment'] for r in result['rows'] if r['case']==name)
        lines.append(f'| {name} | {", ".join(changed) or "none"} | {passing} |')
    if mismatches:
        lines += ['', '## Source fingerprint mismatches']
        lines += [f"- {m['case']}: {m['module']} (stored {m['archived_sha256']}, reconstructed {m['reconstructed_sha256']})" for m in mismatches]
    lines += ['', '## Next scientific step',
              'Validate obligation-to-function dependencies with a conservative closure analysis,',
              'an explicit runtime/side-effect trust model, and independently executed HTTP oracles.',
              'Do not use observed pass labels to authorize reuse.']
    (output/'dependency_granularity_diagnostic.md').write_text('\n'.join(lines)+'\n',encoding='utf-8')
    return result


def main()->None:
    p=argparse.ArgumentParser()
    p.add_argument('--cache',type=Path,default=Path('results/upstream_commit_cache'))
    p.add_argument('--summary',type=Path,default=Path('results/decisive_obligation_transfer/decisive_obligation_transfer_summary.json'))
    p.add_argument('--output',type=Path,default=Path('results/dependency_granularity_phase3'))
    args=p.parse_args()
    result=diagnostic(args.cache,args.summary,args.output)
    print(json.dumps({'metrics':result['metrics'],
                      'fully_verified_source_reconstruction':result['fully_verified_source_reconstruction'],
                      'source_reconstruction_mismatches':len(result['source_reconstruction_mismatches'])},indent=2))

if __name__=='__main__': main()
