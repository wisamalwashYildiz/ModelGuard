"""Fail-closed, reproducible audit of the ten-variant upstream release gate.

Reads the original full JSON and compact CSV, independently reconstructs
comparison matrices, and validates the result records against pinned source
mutations.  By default this is a *record audit*, not a fresh HTTP execution.
Run upstream_release_gate --offline separately to regenerate fresh observations.

Usage:
    python -m experiments.audit_release_gate --verify-sources
    python -m experiments.upstream_release_gate --offline --output results/upstream_release_gate_recheck
    python -m experiments.audit_release_gate --input results/upstream_release_gate_recheck --verify-sources
"""
from __future__ import annotations

import argparse
import csv
from hashlib import sha256
import json
from pathlib import Path
from typing import Any

from experiments.upstream_api_contract import COMMIT, PINNED, REPOSITORY, verify_source
from experiments.upstream_release_gate import release_sources

GATES = {
    'security_contract_gate': 'verdict',
    'model_identity_only': 'model_only_control',
    'source_hash_only': 'source_hash_only_control',
}
VALID_VERDICTS = {'ACCEPT', 'REJECT'}
CSV_COLUMNS = ('release', 'verdict', 'requests', 'violations',
               'model_only_control', 'source_hash_only_control', 'witness_count')


class AuditError(ValueError):
    """Integrity or internal-consistency failure: do not publish aggregates."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AuditError(message)


def matrix(rows: list[dict[str, Any]], key: str) -> dict[str, int]:
    """Oracle is the observed security-contract verdict; gate is a classifier."""
    output = {'safe_approvals': 0, 'unsafe_approvals': 0,
              'correct_rejections': 0, 'unnecessary_rejections': 0}
    for row in rows:
        oracle, decision = row['verdict'], row[key]
        if oracle == 'ACCEPT':
            output['safe_approvals' if decision == 'ACCEPT' else 'unnecessary_rejections'] += 1
        else:
            output['unsafe_approvals' if decision == 'ACCEPT' else 'correct_rejections'] += 1
    return output


def validate_witnesses(row: dict[str, Any]) -> None:
    witnesses = row['witnesses']
    require(isinstance(witnesses, list), f"{row['release']}: witnesses must be list")
    require(len(witnesses) <= 12, f"{row['release']}: unexpected witness limit")
    for ix, witness in enumerate(witnesses):
        require(isinstance(witness, dict), f"{row['release']}: witness {ix} malformed")
        reasons = witness.get('violations', [])
        require(isinstance(reasons, list) and bool(reasons),
                f"{row['release']}: witness {ix} lacks violation")
        require(set(reasons).issubset(set(row['violations'])),
                f"{row['release']}: witness {ix} not reflected in reported violations")
        require(isinstance(witness.get('status'), int),
                f"{row['release']}: witness {ix} lacks HTTP status")
        if 'expected_prediction' in witness:
            require(witness['expected_prediction'] in (0, 1),
                    f"{row['release']}: invalid expected prediction")
            require(witness.get('probe') in (0, 1, 2),
                    f"{row['release']}: invalid probe index")


def verify_sources(rows: list[dict[str, Any]], source_dir: Path) -> dict[str, str]:
    upstream_blobs = verify_source(source_dir)
    generated = release_sources(source_dir)
    require(set(generated) == {r['release'] for r in rows},
            'Generated source-variant set disagrees with recorded releases')
    for row in rows:
        expected_hashes = {
            rel: sha256(text.encode('utf-8')).hexdigest()
            for rel, text in generated[row['release']].items()
        }
        require(row['source_sha256'] == expected_hashes,
                f"{row['release']}: source hashes differ from reproducible mutation")
    return upstream_blobs


def audit(input_dir: Path, output_dir: Path, *, source_dir: Path | None = None) -> dict[str, Any]:
    summary_path = input_dir / 'release_gate_summary.json'
    cases_path = input_dir / 'release_gate_results.csv'
    require(summary_path.is_file() and cases_path.is_file(),
            f'Missing complete release-gate records in {input_dir}')
    summary = json.loads(summary_path.read_text(encoding='utf-8'))
    rows = summary.get('results')
    require(isinstance(rows, list) and len(rows) == 10,
            'Expected ten detailed experimental records')
    require(summary.get('upstream_repository') == REPOSITORY and
            summary.get('pinned_commit') == COMMIT,
            'Results refer to an unexpected upstream repository or commit')
    require(summary.get('release_variants') == len(rows), 'Variant count differs')

    with cases_path.open(newline='', encoding='utf-8-sig') as handle:
        reader = csv.DictReader(handle)
        require(tuple(reader.fieldnames or ()) == CSV_COLUMNS, 'CSV schema mismatch')
        compact = list(reader)
    require(len(compact) == len(rows), 'CSV and JSON row counts differ')
    csv_by_name = {r['release']: r for r in compact}
    require(len(csv_by_name) == len(compact), 'Duplicate releases in CSV')
    require(len({r['release'] for r in rows}) == len(rows), 'Duplicate releases in JSON')
    require(set(csv_by_name) == {r['release'] for r in rows}, 'CSV and JSON release sets differ')

    model_hashes: set[str] = set()
    per_case = []
    for row in rows:
        name = row['release']
        compact_row = csv_by_name[name]
        require(row['verdict'] in VALID_VERDICTS, f'{name}: unsupported oracle verdict')
        require(all(row.get(k) in VALID_VERDICTS for k in GATES.values()),
                f'{name}: unsupported gate verdict')
        require(row['requests'] == 13, f'{name}: unexpected probe count')
        require(isinstance(row['violations'], list), f'{name}: invalid violation list')
        require(len(row['violations']) == len(set(row['violations'])),
                f'{name}: duplicate violation categories')
        require((not row['violations']) == (row['verdict'] == 'ACCEPT'),
                f'{name}: decision disagrees with recorded failures')
        validate_witnesses(row)
        require(isinstance(row['source_sha256'], dict) and
                set(row['source_sha256']) == set(PINNED),
                f'{name}: incomplete source-identity mapping')
        require(all(len(h) == 64 for h in row['source_sha256'].values()),
                f'{name}: malformed SHA-256 source value')
        require(isinstance(row['model_fingerprint'], str) and
                len(row['model_fingerprint']) == 64, f'{name}: invalid model fingerprint')
        model_hashes.add(row['model_fingerprint'])
        for key in ('release', 'verdict', 'model_only_control', 'source_hash_only_control'):
            require(str(row[key]) == compact_row[key], f'{name}: CSV/JSON disagreement in {key}')
        for key, actual in [('requests', row['requests']),
                            ('witness_count', len(row['witnesses']))]:
            require(str(actual) == compact_row[key], f'{name}: CSV/JSON disagreement in {key}')
        require(';'.join(row['violations']) == compact_row['violations'],
                f'{name}: CSV/JSON violation list disagrees')
        per_case.append({
            'release': name, 'observed_oracle': row['verdict'],
            'model_only': row['model_only_control'],
            'source_hash_only': row['source_hash_only_control'],
            'requests': row['requests'], 'violations': ';'.join(row['violations']),
            'witnesses': len(row['witnesses']),
        })

    require(len(model_hashes) == 1, 'Different model bytes: model-only comparison is invalid')
    counts = {k: matrix(rows, v) for k, v in GATES.items()}
    require(sum(r['requests'] for r in rows) == 130, 'Incorrect total probe count')
    accepted = sum(r['verdict'] == 'ACCEPT' for r in rows)
    rejected = len(rows) - accepted
    require(accepted == summary.get('accepted') and rejected == summary.get('rejected'),
            'Summary oracle totals disagree')
    require(counts['model_identity_only']['unsafe_approvals'] ==
            summary.get('model_only_unsafe_approvals'),
            'Summary unsafe-model approvals disagree')
    require(counts['source_hash_only']['unnecessary_rejections'] ==
            summary.get('hash_only_safe_rejections'),
            'Summary hash-only unnecessary rejections disagree')
    for gate, values in counts.items():
        require(sum(values.values()) == len(rows), f'{gate}: confusion matrix does not sum')

    source_blobs = None
    if source_dir is not None:
        try:
            source_blobs = verify_sources(rows, source_dir)
        except (ValueError, KeyError, FileNotFoundError) as exc:
            raise AuditError(f'Source verification failed: {exc}') from exc
        require(summary.get('verified_original_git_blobs') == source_blobs,
                'Recorded Git blob identities differ from current pinned source')

    report = {
        'audit_kind': 'stored-record integrity and cross-classification; not fresh HTTP execution',
        'input_json_sha256': sha256(summary_path.read_bytes()).hexdigest(),
        'input_csv_sha256': sha256(cases_path.read_bytes()).hexdigest(),
        'upstream_repository': REPOSITORY, 'pinned_commit': COMMIT,
        'pinned_git_blobs_verified': source_blobs,
        'n_variants': len(rows), 'n_http_requests': 130,
        'oracle_accepted': accepted, 'oracle_rejected': rejected,
        'confusion_matrices': counts,
        'release_rows': per_case,
        'caveats': [
            'Security gate is the finite HTTP probe oracle, not universal application correctness.',
            'Same stored records are used to derive all baseline confusion matrices.',
            'Source verification checks Git blobs and controlled mutations but does not rerun HTTP.',
            'All variants use a deterministic proxy rather than the original trained model.',
        ],
    }
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / 'release_gate_audit.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    with (output_dir / 'release_gate_confusion.csv').open('w', newline='', encoding='utf-8') as handle:
        writer = csv.writer(handle)
        writer.writerow(['gate', 'safe_approvals', 'unsafe_approvals', 'correct_rejections',
                         'unnecessary_rejections'])
        for gate, cells in counts.items():
            writer.writerow([gate, *cells.values()])
    with (output_dir / 'release_gate_case_matrix.csv').open('w', newline='', encoding='utf-8') as handle:
        writer = csv.DictWriter(handle, fieldnames=list(per_case[0]))
        writer.writeheader()
        writer.writerows(per_case)
    lines = ['# Release-gate cross-classification audit', '',
             f'Pinned upstream revision: `{COMMIT}`',
             f'Source/mutation verified: **{"yes" if source_blobs else "not requested"}**',
             'This audit reconstructs the original stored results; it does not rerun HTTP.', '',
             '| Gate | Safe approvals | Unsafe approvals | Correct rejections | Unnecessary rejections |',
             '|---|---:|---:|---:|---:|']
    for gate, vals in counts.items():
        lines.append(f"| {gate} | {vals['safe_approvals']} | {vals['unsafe_approvals']} | "
                     f"{vals['correct_rejections']} | {vals['unnecessary_rejections']} |")
    lines.extend(['', '## Interpretation',
                  'The source-hash-only policy approved the failing original upstream release '
                  'and rejected the three passing changes. All seven failing variants were '
                  'rejected by the security-contract gate under its finite HTTP oracle.', '',
                  '## Scope', *[f'- {item}' for item in report['caveats']], ''])
    (output_dir / 'release_gate_audit.md').write_text('\n'.join(lines), encoding='utf-8')
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', default='results/upstream_release_gate')
    parser.add_argument('--output', default='results/release_gate_audit')
    parser.add_argument('--verify-sources', action='store_true')
    parser.add_argument('--source-dir', default='upstream/network-anomaly-detector-pinned')
    args = parser.parse_args()
    try:
        report = audit(Path(args.input), Path(args.output),
                       source_dir=Path(args.source_dir) if args.verify_sources else None)
    except (AuditError, OSError, json.JSONDecodeError) as exc:
        parser.exit(2, f'AUDIT FAILED: {exc}\n')
    print(json.dumps({k: report[k] for k in
                      ('n_variants', 'n_http_requests', 'oracle_accepted',
                       'oracle_rejected', 'confusion_matrices')}, indent=2))


if __name__ == '__main__':
    main()
