from copy import deepcopy
import numpy as np
from modelguard.ids_adapter import create_local_ids, FEATURES, score
from modelguard.contracts import Deployment, SecurityContract
from modelguard.parameter_update import create_parameter_evidence, verify_parameter_update


def fixture():
    model,x,y=create_local_ids(seed=60,n=600)
    dep=Deployment(.5,feature_order=FEATURES)
    contract=SecurityContract(.5,.5,10,10)
    ev=create_parameter_evidence(model,x,y,dep,'digest')
    return model,x,y,dep,contract,ev

def check(model,updated,x,y,dep,contract,evidence):
    a=verify_parameter_update(evidence,model,updated,x,y,dep,contract,baseline_artifact_sha256='digest')
    p=score(updated,x)>=dep.threshold
    assert a['verdict']!='UNRESOLVED'
    assert a['tp']==int(np.sum(p & (y==1)))
    assert a['fp']==int(np.sum(p & (y==0)))
    return a

def test_no_change_rescoring_zero():
    model,x,y,dep,c,e=fixture()
    a=check(model,deepcopy(model),x,y,dep,c,e)
    assert a['rescored_rows']==0

def test_parameter_small_change():
    model,x,y,dep,c,e=fixture()
    u=deepcopy(model);u.named_steps['clf'].coef_ += 0.00001
    check(model,u,x,y,dep,c,e)

def test_parameter_large_change():
    model,x,y,dep,c,e=fixture()
    u=deepcopy(model);u.named_steps['clf'].coef_ -= 4.
    check(model,u,x,y,dep,c,e)

def test_changed_preprocessing_requires_full_verification():
    model,x,y,dep,c,e=fixture()
    u=deepcopy(model);u.named_steps['scale'].mean_[0] += 2
    a=verify_parameter_update(e,model,u,x,y,dep,c,baseline_artifact_sha256='digest')
    assert a['verdict']=='UNRESOLVED'

def test_changed_anchor_requires_full_verification():
    model,x,y,dep,c,e=fixture()
    a=verify_parameter_update(e,model,deepcopy(model),x+1,y,dep,c,baseline_artifact_sha256='digest')
    assert a['verdict']=='UNRESOLVED'

def test_baseline_sha_mismatch_requires_full_verification():
    model,x,y,dep,c,e=fixture()
    a=verify_parameter_update(e,model,deepcopy(model),x,y,dep,c,baseline_artifact_sha256='wrong')
    assert a['verdict']=='UNRESOLVED'

def test_untrusted_artifact_requires_full_verification():
    model,x,y,dep,c,e=fixture()
    a=verify_parameter_update(e,model,deepcopy(model),x,y,dep,c,baseline_artifact_sha256='digest',trusted_new_artifact=False)
    assert a['verdict']=='UNRESOLVED'

def test_edge_thresholds():
    model,x,y,_,c,_=fixture()
    for t in (0.,1.):
        dep=Deployment(t,feature_order=FEATURES)
        e=create_parameter_evidence(model,x,y,dep,'digest')
        a=check(model,deepcopy(model),x,y,dep,c,e)
        assert a['rescored_rows']==len(x)

def test_mutated_baseline_refuses_cache():
    model,x,y,dep,c,e=fixture()
    model.named_steps['clf'].coef_[0,0] += .03
    a=verify_parameter_update(e,model,deepcopy(model),x,y,dep,c,baseline_artifact_sha256='digest')
    assert a['verdict']=='UNRESOLVED'
