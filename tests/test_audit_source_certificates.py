from pathlib import Path
import json
import pytest
from experiments.audit_source_certificates import audit

ROOT=Path(__file__).resolve().parents[1]

def test_reconstruct_source_certificates(tmp_path, monkeypatch):
    monkeypatch.chdir(ROOT)
    result=audit(output=str(tmp_path/'audit'))
    assert result['counts']=={'variants':20,'syntactic_certified':3,'semantic_certified':6,
                              'compositional_certified':9,'counterexamples':5,'review_required':6}
    assert result['certified_modified']==8
    rows=json.loads((tmp_path/'audit'/'source_certificate_audit.json').read_text())['rows']
    assert len([r for r in rows if r['witness']])==5
    assert len([r for r in rows if r['unresolved_category']])==6

def test_reject_tampered_record(tmp_path, monkeypatch):
    monkeypatch.chdir(ROOT)
    doc=json.loads(Path('results/compositional_certificate/compositional_certificate_summary.json').read_text())
    doc['results'][0]['status']='CERTIFIED_COMPOSITIONAL_RELATIVE'
    prior=tmp_path/'tampered.json';prior.write_text(json.dumps(doc))
    with pytest.raises(AssertionError, match='stored status'):
        audit(prior=str(prior),output=str(tmp_path/'audit'))

def test_reject_tampered_witness(tmp_path, monkeypatch):
    monkeypatch.chdir(ROOT)
    doc=json.loads(Path('results/compositional_certificate/compositional_certificate_summary.json').read_text())
    row=next(r for r in doc['results'] if r['status']=='COUNTEREXAMPLE')
    row['witness']['reference']['prediction']=9
    prior=tmp_path/'tampered.json';prior.write_text(json.dumps(doc))
    with pytest.raises(AssertionError, match='stored witness differs'):
        audit(prior=str(prior),output=str(tmp_path/'audit'))
