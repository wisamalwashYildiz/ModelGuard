import pytest
from test_upstream_release_gate import make_fixture
from experiments.compositional_certificate_campaign import compositional_variants
from experiments.evidence_reuse_campaign import CONTEXT
from modelguard.evidence_reuse import OBLIGATIONS,seal_approved_evidence,assess_reuse

@pytest.fixture
def s(tmp_path):
    make_fixture(tmp_path)
    x=compositional_variants(tmp_path)
    base=x['hardened']
    evidence=seal_approved_evidence(base,CONTEXT,{k:True for k in OBLIGATIONS})
    return x,base,evidence

def report(s,name,changes=None):
    x,b,e=s
    ctx=dict(CONTEXT);ctx.update(changes or {})
    return assess_reuse(b,x[name],CONTEXT,ctx,e)

@pytest.mark.parametrize('name',['hardened','harmless_comment','harmless_metadata','equivalent_ternary',
    'feature_dict_unpack','feature_dict_copy','feature_and_decision_rewrite'])
def test_supported_safe_source_reuses_all(s,name):
    r=report(s,name)
    assert r['reused']==len(OBLIGATIONS)
    assert r['invalidated']==r['review_required']==0

@pytest.mark.parametrize('name',['suppressed_attack','strict_greater_bug','feature_wrong_key','error_status_200'])
def test_unknown_or_bad_source_cannot_reuse_code_dependent_evidence(s,name):
    r=report(s,name)
    assert r['reused']==1
    assert r['obligations']['attack_decision_equivalence']['status']=='REVIEW_REQUIRED'
    assert r['obligations']['model_artifact_identity']['status']=='REUSED'

@pytest.mark.parametrize('key,expected',[
 ('model_artifact',4),('feature_schema',4),('threshold',3),('runtime',5),
 ('http_policy',1),('error_policy',1),('reference_set',1),('label_policy',1)])
def test_dependency_precise_invalidation(s,key,expected):
    r=report(s,'feature_and_decision_rewrite',{key:'changed'})
    assert r['invalidated']==expected
    assert r['reused']==len(OBLIGATIONS)-expected
    assert all(key in v['changed_dependencies'] for v in r['obligations'].values() if v['status']=='INVALIDATED')

def test_multiple_changes_union(s):
    r=report(s,'feature_dict_copy',{'model_artifact':'changed','threshold':'changed','reference_set':'changed'})
    assert r['invalidated']==4 and r['reused']==1

def test_baseline_not_approved_never_reused(s):
    x,b,e=s
    approvals={k:(k!='reference_set_security_metrics') for k in OBLIGATIONS}
    limited=seal_approved_evidence(b,CONTEXT,approvals)
    r=assess_reuse(b,x['harmless_comment'],CONTEXT,CONTEXT,limited)
    assert r['not_approved']==1 and r['reused']==4

def test_tampered_evidence_refused(s):
    from dataclasses import replace
    x,b,e=s
    assert assess_reuse(b,x['hardened'],CONTEXT,CONTEXT,replace(e,anchor='forged'))['status']=='INVALID_EVIDENCE_BINDING'
    altered=dict(b);altered['app/inference.py']+='\n# after approval\n'
    assert assess_reuse(altered,x['hardened'],CONTEXT,CONTEXT,e)['status']=='INVALID_EVIDENCE_BINDING'

def test_incomplete_context_never_approved(s):
    x,b,e=s
    with pytest.raises(ValueError):seal_approved_evidence(b,{'runtime':'x'}, {k:True for k in OBLIGATIONS})
    with pytest.raises(ValueError):assess_reuse(b,x['hardened'],CONTEXT,{'runtime':'x'},e)

def test_campaign_offline(s,tmp_path,monkeypatch):
    import experiments.evidence_reuse_campaign as c
    monkeypatch.setattr(c,'obtain_upstream',lambda *args:{'fixture':'pinned'})
    make_fixture(tmp_path/'src')
    r=c.run(str(tmp_path/'src'),str(tmp_path/'out'),True)
    assert r['cases']==29
    assert r['invalidated_evidence_claims']>0
    assert (tmp_path/'out'/'evidence_reuse_summary.json').exists()
