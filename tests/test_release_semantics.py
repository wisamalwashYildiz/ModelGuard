import numpy as np
import pytest
from dataclasses import replace
from modelguard.release_semantics import Release,Contract,evaluate_release,scores_for_release
from experiments.deployment_release import campaign

@pytest.fixture
def fixture():
    rng=np.random.default_rng(19)
    z=np.vstack([rng.normal(-1,0.1,(70,3)),rng.normal(1,0.1,(70,3))]);y=np.r_[np.zeros(70,dtype=np.int8),np.ones(70,dtype=np.int8)]
    return z,np.ones(3),0.,y,Contract(min_recall=.9,max_fpr=.1)

def test_baseline(fixture):
    z,w,b,y,c=fixture
    assert evaluate_release(z,w,b,y,Release(),c)['verdict']=='ACCEPT'

@pytest.mark.parametrize('r,reason',[
    (Release(threshold=float('nan')),'INVALID_THRESHOLD'),(Release(threshold=float('inf')),'INVALID_THRESHOLD'),
    (Release(threshold=1.1),'INVALID_THRESHOLD'),(Release(feature_scale=-1),'INVALID_SCALE'),
    (Release(feature_order=(1,1,0)),'INVALID_FEATURE_ORDER'),
    (Release(response_map=('attack','normal')),'RESPONSE_CONTRACT_VIOLATED'),
    (Release(fail_closed=False),'FAIL_CLOSED_CONTRACT_VIOLATED'),
    (Release(bypass_on_error=True),'FAIL_CLOSED_CONTRACT_VIOLATED'),
    (Release(invert_prediction=True),'LABEL_DIRECTION_CONTRACT_VIOLATED')])
def test_mutations_rejected(fixture,r,reason):
    z,w,b,y,c=fixture
    got=evaluate_release(z,w,b,y,r,c)
    assert got['verdict']=='REJECT' and got['reason']==reason and got['witness']

def test_wrong_threshold_has_concrete_witness(fixture):
    z,w,b,y,c=fixture
    result=evaluate_release(z,w,b,y,Release(threshold=.9999999999),c)
    assert result['verdict']=='REJECT' and result['witness']['kind']=='false_negative'

def test_missing_class_rejected(fixture):
    z,w,b,y,c=fixture
    with pytest.raises(ValueError):evaluate_release(z,w,b,np.zeros(len(y),dtype=np.int8),Release(),c)

def test_fingerprint_changes_with_labels(fixture):
    z,w,b,y,c=fixture
    original=evaluate_release(z,w,b,y,Release(),c)['fingerprint']
    other=y.copy();other[0]=1
    assert original!=evaluate_release(z,w,b,other,Release(),c)['fingerprint']

def test_model_only_missing_semantic_breaks(fixture,tmp_path):
    z,w,b,y,c=fixture
    s=campaign(z,w,b,y,tmp_path,policy=c)
    assert s['all_models_unchanged'] and s['model_only_false_approvals']>=3
    assert (tmp_path/'deployment_releases.csv').exists()


def test_inference_error_response_semantics():
    from modelguard.release_semantics import failure_decision
    assert failure_decision(Release()) == 'attack'
    assert failure_decision(Release(fail_closed=False)) == 'normal'
    assert failure_decision(Release(bypass_on_error=True)) == 'normal'
