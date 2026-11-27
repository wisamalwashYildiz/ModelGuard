import pytest
from test_upstream_release_gate import make_fixture
from experiments.semantic_certificate_campaign import semantic_variants
from modelguard.semantic_certificate import semantic_certificate
from modelguard.source_certificate import certificate
from experiments.upstream_release_gate import mutate_file

@pytest.fixture
def v(tmp_path):
    make_fixture(tmp_path)
    return semantic_variants(tmp_path)

@pytest.mark.parametrize('name',['hardened','harmless_comment','harmless_metadata','equivalent_ternary','equivalent_complement','equivalent_boundary'])
def test_safe_rewrites_certified(v,name):
    result=semantic_certificate(v['hardened'],v[name])
    assert result['status']=='CERTIFIED_SEMANTIC_RELATIVE',result

@pytest.mark.parametrize('name',['equivalent_ternary','equivalent_complement','equivalent_boundary'])
def test_nontrivial_rewrite_not_syntactic_equivalence(v,name):
    assert certificate(v['hardened'],v[name])['status']=='REVIEW_REQUIRED'

@pytest.mark.parametrize('name',['upstream_original','flipped_response_label','suppressed_attack','force_attack','feature_mapping_corruption','ignore_env_threshold','error_status_200'])
def test_never_certify_unsafe_source(v,name):
    assert semantic_certificate(v['hardened'],v[name])['status']!='CERTIFIED_SEMANTIC_RELATIVE'

def test_boundary_counterexample(v):
    x=semantic_certificate(v['hardened'],v['strict_greater_bug'])
    assert x['status']=='COUNTEREXAMPLE'
    assert x['witness']['attack_probability']==x['witness']['threshold']==.5
    assert x['witness']['reference']['prediction']==1
    assert x['witness']['candidate']['prediction']==0

def test_flipped_label_provides_counterexample(v):
    x=semantic_certificate(v['hardened'],v['flipped_response_label'])
    assert x['status']=='COUNTEREXAMPLE' and 'witness' in x

def test_unsafe_function_call_refused(v):
    x=mutate_file(v['hardened'],'app/inference.py',
        'prediction = int(attack_probability >= self.threshold)',
        'prediction = int(__import__("os").system("echo unsafe"))')
    assert semantic_certificate(v['hardened'],x)['status']=='REVIEW_REQUIRED'

def test_numeric_shift_refused(v):
    x=mutate_file(v['hardened'],'app/inference.py',
        'prediction = int(attack_probability >= self.threshold)',
        'prediction = int(attack_probability >= self.threshold - 0.01)')
    assert semantic_certificate(v['hardened'],x)['status']=='REVIEW_REQUIRED'

def test_schema_mutation_refused(v):
    x=dict(v['hardened']);x['app/schemas.py']+='\nX=1\n'
    assert semantic_certificate(v['hardened'],x)['status']=='REVIEW_REQUIRED'

def test_model_score_change_refused(v):
    x=mutate_file(v['hardened'],'app/inference.py',
       'attack_probability=float(self.model.predict_proba(row)[0,1])',
       'attack_probability=0.0')
    assert semantic_certificate(v['hardened'],x)['status']=='REVIEW_REQUIRED'

def test_bad_file_set_refused(v):
    x=dict(v['hardened']);x.pop('app/main.py')
    assert semantic_certificate(v['hardened'],x)['status']=='REVIEW_REQUIRED'

def test_campaign_fixture(tmp_path,monkeypatch):
    import experiments.semantic_certificate_campaign as campaign
    make_fixture(tmp_path/'src')
    monkeypatch.setattr(campaign,'obtain_upstream',lambda root,offline:{'fixture':'test'})
    s=campaign.run(str(tmp_path/'src'),str(tmp_path/'out'),True)
    assert s['variants']==14
    assert s['semantic_certified']==6
    assert s['syntactic_certified']==3
    assert s['semantic_counterexamples']>=3
    assert (tmp_path/'out'/'semantic_certificate_summary.json').is_file()

@pytest.mark.parametrize('replacement',[
    'prediction = int(attack_probability == 0)',
    'prediction = int(attack_probability == 1)',
    'prediction = int(attack_probability == prediction)',
    'prediction = int(attack_probability == self.threshold or attack_probability == 0)',
    'prediction = int(bool(attack_probability))',
    'prediction = int(attack_probability)',
    'prediction = int(self.threshold)',
    'prediction = int(attack_probability >= self.threshold and bool(attack_probability))',
    'prediction = int(attack_probability >= self.threshold and attack_probability == 1)',
    'prediction = int(attack_probability >= self.threshold or self.threshold == 0)',
])
def test_extra_numeric_partition_is_never_certified(v,replacement):
    # The original v1.2 grammar allowed some expressions for which the
    # three-ordering sample signature was not exhaustive. These must fail closed.
    x=mutate_file(v['hardened'],'app/inference.py',
       'prediction = int(attack_probability >= self.threshold)',replacement)
    assert semantic_certificate(v['hardened'],x)['status']=='REVIEW_REQUIRED'


def test_label_cannot_depend_on_numeric_score_truthiness(v):
    x=mutate_file(v['hardened'],'app/inference.py',
         '"attack" if prediction == 1 else "normal"',
         '"attack" if bool(attack_probability) else "normal"')
    assert semantic_certificate(v['hardened'],x)['status']=='REVIEW_REQUIRED'


def test_label_cannot_compare_prediction_against_score(v):
    x=mutate_file(v['hardened'],'app/inference.py',
         '"attack" if prediction == 1 else "normal"',
         '"attack" if prediction == attack_probability else "normal"')
    assert semantic_certificate(v['hardened'],x)['status']=='REVIEW_REQUIRED'


def test_v12_unsound_proof_regression_exact_zero_score(v):
    # At p=0 and t=0.5 the extra `not bool(p)` flips the prediction,
    # while all original three test points have p>0 and match the reference.
    # The v1.2 verifier allowed this expression and could falsely certify it.
    x=mutate_file(v['hardened'],'app/inference.py',
      'prediction = int(attack_probability >= self.threshold)',
      'prediction = int(attack_probability >= self.threshold or not bool(attack_probability))')
    assert semantic_certificate(v['hardened'],x)['status']=='REVIEW_REQUIRED'
    assert int(0.0 >= 0.5)==0
    assert int(0.0 >= 0.5 or not bool(0.0))==1
