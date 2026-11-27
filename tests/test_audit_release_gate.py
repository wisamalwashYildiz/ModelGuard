"""Regression checks for release-gate record reconciliation and fail-closed auditing."""
import copy
import csv
import json
from pathlib import Path

import pytest

from experiments.audit_release_gate import AuditError, audit, matrix


def _fixture(tmp_path: Path, source_dir: Path) -> Path:
    target = tmp_path / 'records'
    target.mkdir()
    for filename in ('release_gate_summary.json', 'release_gate_results.csv'):
        (target / filename).write_bytes((source_dir / filename).read_bytes())
    return target


def test_record_matrix_and_pinned_sources(tmp_path):
    root = Path(__file__).resolve().parents[1]
    source = root / 'results' / 'upstream_release_gate'
    upstream = root / 'upstream' / 'network-anomaly-detector-pinned'
    result = audit(source, tmp_path / 'audit', source_dir=upstream)
    assert (result['oracle_accepted'], result['oracle_rejected']) == (3, 7)
    assert result['confusion_matrices'] == {
        'security_contract_gate': dict(safe_approvals=3, unsafe_approvals=0,
                                       correct_rejections=7, unnecessary_rejections=0),
        'model_identity_only': dict(safe_approvals=3, unsafe_approvals=7,
                                    correct_rejections=0, unnecessary_rejections=0),
        'source_hash_only': dict(safe_approvals=0, unsafe_approvals=1,
                                 correct_rejections=6, unnecessary_rejections=3),
    }
    assert (tmp_path / 'audit' / 'release_gate_case_matrix.csv').is_file()


def test_mismatched_csv_is_rejected(tmp_path):
    root = Path(__file__).resolve().parents[1]
    records = _fixture(tmp_path, root / 'results' / 'upstream_release_gate')
    csv_file = records / 'release_gate_results.csv'
    with csv_file.open(newline='') as f:
        reader = csv.DictReader(f)
        rows = list(reader)
        fields = reader.fieldnames
    rows[0]['source_hash_only_control'] = 'REJECT'
    with csv_file.open('w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    with pytest.raises(AuditError, match='CSV/JSON disagreement'):
        audit(records, tmp_path / 'out')


def test_invalid_witness_oracle_is_rejected(tmp_path):
    root = Path(__file__).resolve().parents[1]
    records = _fixture(tmp_path, root / 'results' / 'upstream_release_gate')
    json_file = records / 'release_gate_summary.json'
    obj = json.loads(json_file.read_text())
    obj['results'][0]['witnesses'][0]['violations'] = ['INVENTED_VIOLATION']
    json_file.write_text(json.dumps(obj))
    with pytest.raises(AuditError, match='not reflected'):
        audit(records, tmp_path / 'out')


def test_matrix_independent_of_order():
    rows = [{'verdict': 'ACCEPT', 'gate': 'REJECT'},
            {'verdict': 'REJECT', 'gate': 'ACCEPT'},
            {'verdict': 'REJECT', 'gate': 'REJECT'},
            {'verdict': 'ACCEPT', 'gate': 'ACCEPT'}]
    assert matrix(list(reversed(rows)), 'gate') == dict(
        safe_approvals=1, unsafe_approvals=1,
        correct_rejections=1, unnecessary_rejections=1)
