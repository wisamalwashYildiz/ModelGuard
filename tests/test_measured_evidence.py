import json
import pytest
from pathlib import Path
from modelguard.measured_evidence import (FILE_COMPONENTS,measure_release,verify_measurement,
    evidence_from_approval,transport_approved_claims,source_from_files)
from modelguard.evidence_reuse import OBLIGATIONS
from test_upstream_release_gate import make_fixture
from experiments.compositional_certificate_campaign import compositional_variants

@pytest.fixture
def prepared(tmp_path):
    paths={}
    for name in FILE_COMPONENTS:
        p=tmp_path/(name+'.txt');p.write_text(name+'=approved',encoding='utf-8');paths[name]=p
    return paths

def test_identity_and_effective_threshold(prepared):
    a=measure_release(prepared,threshold='0.550')
    b=measure_release(prepared,threshold=.55,runtime=a.runtime)
    assert a.context==b.context
    assert verify_measurement(a,prepared,threshold=.55,runtime=a.runtime)
    assert a.context['model_artifact'].startswith('sha256:')
    assert a.context['runtime'].startswith('sha256:')

def test_real_byte_change_invalidates(prepared):
    a=measure_release(prepared,threshold=.55)
    prepared['model_artifact'].write_text('retrained',encoding='utf-8')
    b=measure_release(prepared,threshold=.55,runtime=a.runtime)
    assert a.context['model_artifact']!=b.context['model_artifact']
    assert not verify_measurement(a,prepared,threshold=.55,runtime=a.runtime)
    assert a.context['runtime']==b.context['runtime']

@pytest.mark.parametrize('bad',[float('nan'),float('inf'),-1,1.01,True,'oops'])
def test_bad_threshold_fails_closed(prepared,bad):
    with pytest.raises(ValueError):measure_release(prepared,threshold=bad)

def test_exact_file_manifest_required(prepared):
    with pytest.raises(ValueError):measure_release({'model_artifact':prepared['model_artifact']},threshold=.5)
    missing=dict(prepared);missing['unknown']=prepared['model_artifact']
    with pytest.raises(ValueError):measure_release(missing,threshold=.5)

def test_symlinks_refused(tmp_path,prepared):
    p=tmp_path/'pointer';p.symlink_to(prepared['model_artifact'])
    prepared['model_artifact']=p
    with pytest.raises(ValueError):measure_release(prepared,threshold=.5)

def test_actual_source_and_approval_behavior(tmp_path,prepared):
    make_fixture(tmp_path/'source')
    variations=compositional_variants(tmp_path/'source')
    source=variations['hardened']
    a=measure_release(prepared,threshold=.55)
    only_model={k:k=='model_artifact_identity' for k in OBLIGATIONS}
    approved=evidence_from_approval(source,a,only_model)
    safe=transport_approved_claims(source,variations['harmless_comment'],a,a,approved)
    assert safe['reused']==1 and safe['not_approved']==4
    approved_all=evidence_from_approval(source,a,{k:True for k in OBLIGATIONS})
    full=transport_approved_claims(source,variations['feature_and_decision_rewrite'],a,a,approved_all)
    assert full['reused']==5
    altered=dict(prepared)
    changed=tmp_path/'changed_model.bin';changed.write_bytes(b'new model')
    altered['model_artifact']=changed
    updated=measure_release(altered,threshold=.55,runtime=a.runtime)
    change=transport_approved_claims(source,variations['feature_and_decision_rewrite'],a,updated,approved_all)
    assert change['invalidated']==4 and change['reused']==1

def test_source_path_traversal_refused(tmp_path):
    with pytest.raises((ValueError,FileNotFoundError)):
        source_from_files(tmp_path,('../secret.py',))

def test_local_campaign_measures_real_files(tmp_path,monkeypatch):
    from experiments import measured_release_campaign as c
    make_fixture(tmp_path/'source')
    monkeypatch.setattr(c,'obtain_upstream',lambda *args:{'verified_fixture':'yes'})
    x=c.run(str(tmp_path/'source'),str(tmp_path/'out'),offline=True)
    assert x['cases']==28
    assert x['claim_decisions']==140
    assert x['reused']>0 and x['invalidated']==2  # two changed model-byte scenarios invalidate approved identity
    assert x['not_approved']>0
    detail=json.loads((tmp_path/'out'/'measured_release_summary.json').read_text())
    model_change=next(r for r in detail['records'] if r['release']=='change_model_bytes')
    assert 'model_artifact' in model_change['changed_measured_dependencies']
    assert model_change['report']['obligations']['model_artifact_identity']['status']=='INVALIDATED'

def test_illustrative_approval_ablation(tmp_path,monkeypatch):
    from experiments import measured_release_campaign as c
    make_fixture(tmp_path/'source')
    monkeypatch.setattr(c,'obtain_upstream',lambda *args:{'verified_fixture':'yes'})
    x=c.run(str(tmp_path/'source'),str(tmp_path/'out'),offline=True,fixture_approvals=True)
    assert x['cases']==28
    assert x['invalidated']>0 and x['review_required']>0
    assert x['evidence_approval_mode']=='ILLUSTRATIVE_FIXTURE_NOT_OPERATOR_APPROVED'
