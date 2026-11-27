import hashlib
import zipfile
import pytest
from experiments import real_hardening_differential as mod

def test_narrow_positive_only():
    before={'startup':'FAILED','exception_type':'FileNotFoundError'}
    after={'startup':'STARTED','health_status':200,'health_model_loaded':False,
           'health_state':'degraded','predict_status':503,'predict_error':'model_not_loaded'}
    result=mod.classify_observation(before,after)
    assert result['genuine_hardening_behavior_observed']
    assert result['full_end_to_end_security_approved'] is False
    assert result['general_behavioral_equivalence'].startswith('NOT_CLAIMED')

@pytest.mark.parametrize('field,value', [('startup','FAILED'),('health_status',500),('health_model_loaded',True),
 ('health_state','ok'),('predict_status',200),('predict_error','wrong_error')])
def test_fail_closed_when_after_incorrect(field,value):
    after={'startup':'STARTED','health_status':200,'health_model_loaded':False,
           'health_state':'degraded','predict_status':503,'predict_error':'model_not_loaded'}
    after[field]=value
    result=mod.classify_observation({'startup':'FAILED','exception_type':'FileNotFoundError'},after)
    assert not result['genuine_hardening_behavior_observed']

def test_fail_closed_when_before_unexpected():
    assert not mod.classify_observation({'startup':'STARTED'},{'startup':'STARTED'})['genuine_hardening_behavior_observed']

def test_snapshot_byte_integrity_rejects_tampering(tmp_path,monkeypatch):
    commit=mod.BEFORE
    cache=tmp_path/'cache';cache.mkdir()
    with zipfile.ZipFile(cache/(commit+'.zip'),'w') as z:
        for p in mod.NEEDED:
            z.writestr('repository-'+commit+'/'+p,b'actual')
    digest=hashlib.sha256(b'expected').hexdigest()
    monkeypatch.setattr(mod,'verified_snapshot',lambda *args, **kwargs: {p:digest for p in mod.NEEDED})
    with pytest.raises(ValueError,match='Source changed'):
        mod.extract_verified(commit,cache,tmp_path/'destination')
