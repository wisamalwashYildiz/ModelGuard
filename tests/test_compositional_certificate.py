import pytest
from test_upstream_release_gate import make_fixture
from experiments.compositional_certificate_campaign import compositional_variants
from experiments.upstream_release_gate import mutate_file
from modelguard.compositional_certificate import compositional_certificate
from modelguard.semantic_certificate import semantic_certificate

@pytest.fixture
def v(tmp_path):
    make_fixture(tmp_path)
    return compositional_variants(tmp_path)

@pytest.mark.parametrize('name',['hardened','harmless_comment','harmless_metadata',
    'equivalent_ternary','equivalent_complement','equivalent_boundary',
    'feature_dict_unpack','feature_dict_copy','feature_and_decision_rewrite'])
def test_supported_certificates(v,name):
    r=compositional_certificate(v['hardened'],v[name]);assert r['status']=='CERTIFIED_COMPOSITIONAL_RELATIVE',r

@pytest.mark.parametrize('name',['upstream_original','feature_mapping_corruption','ignore_env_threshold',
    'error_status_200','feature_wrong_key','feature_substitute_value'])
def test_unproven_changes_never_certified(v,name):
    assert compositional_certificate(v['hardened'],v[name])['status']=='REVIEW_REQUIRED'

@pytest.mark.parametrize('name',['strict_greater_bug','suppressed_attack','force_attack',
    'flipped_response_label','feature_and_boundary_bug'])
def test_counterexamples(v,name):
    r=compositional_certificate(v['hardened'],v[name]);assert r['status']=='COUNTEREXAMPLE',r

@pytest.mark.parametrize('name',['feature_dict_unpack','feature_dict_copy','feature_and_decision_rewrite'])
def test_new_cross_component_certification_not_v12(v,name):
    assert semantic_certificate(v['hardened'],v[name])['status']=='REVIEW_REQUIRED'
    assert compositional_certificate(v['hardened'],v[name])['status']=='CERTIFIED_COMPOSITIONAL_RELATIVE'

def test_multiple_feature_bindings_fail_closed(v):
    x=mutate_file(v['hardened'],'app/inference.py','features = payload.model_dump()',
                  'features = payload.model_dump()\n        features = payload.model_dump()')
    assert compositional_certificate(v['hardened'],x)['status']=='REVIEW_REQUIRED'

def test_changed_schema_fail_closed(v):
    x=dict(v['hardened']);x['app/schemas.py']+='\nSOME_NEW_TYPE=1\n'
    assert compositional_certificate(v['hardened'],x)['status']=='REVIEW_REQUIRED'

def test_campaign_offline(tmp_path,monkeypatch):
    from experiments import compositional_certificate_campaign as c
    make_fixture(tmp_path/'src')
    monkeypatch.setattr(c,'obtain_upstream',lambda root,offline:{'fixture':'pinned'})
    r=c.run(str(tmp_path/'src'),str(tmp_path/'out'),True)
    assert r['variants']==20
    assert r['compositional_certified']>r['semantic_certified']
    assert (tmp_path/'out'/'compositional_certificate_summary.json').exists()

def test_value_preservation_for_realistic_flat_feature_maps():
    # Concrete sanity check of the Pydantic/standard-dict trust assumption.
    # Not substituted for a formal proof of arbitrary Python object identity.
    import random
    rng=random.Random(1701)
    class FlatPayload:
        def __init__(self,values):self.values=values
        def model_dump(self):return dict(self.values)
    for _ in range(200):
        original={f'feature_{i}':rng.uniform(-1000,1000) for i in range(39)}
        original.update({'proto':'tcp','service':'http','state':'FIN'})
        payload=FlatPayload(original)
        direct=payload.model_dump()
        unpack={**payload.model_dump()}
        copied=payload.model_dump().copy()
        assert direct==unpack==copied
        assert direct is not unpack and direct is not copied


def test_coordinated_rewrite_with_changed_http_route_not_certified(v):
    x=dict(v['feature_and_decision_rewrite'])
    x['app/main.py']=x['app/main.py'].replace('"/predict"','"/different"')
    assert compositional_certificate(v['hardened'],x)['status']=='REVIEW_REQUIRED'


def test_coordinated_rewrite_with_changed_threshold_not_certified(v):
    x=mutate_file(v['feature_and_decision_rewrite'],'app/inference.py',
        'return _modelguard_validate_threshold(float(env_threshold))',
        'return _modelguard_validate_threshold(0.1)')
    assert compositional_certificate(v['hardened'],x)['status']=='REVIEW_REQUIRED'
